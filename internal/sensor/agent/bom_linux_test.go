package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnesis/cli/internal/sensor/decide"
	"github.com/vulnesis/cli/internal/sensor/host"
	"github.com/vulnesis/cli/internal/sensor/uplink"
)

// bomSite is a site that stores lists, or an older one that does not.
type bomSite struct {
	mu     sync.Mutex
	calls  []string // in the order they came
	boms   []uplink.BomReport
	events []uplink.Event
	old    bool
	logs   []string
}

func (s *bomSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)

			return
		}
		body = z
	}
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch p := strings.TrimPrefix(r.URL.Path, "/v1/runtime/"); p {
	case "bom", "bom/current", "feeds/firmware":
		s.calls = append(s.calls, p)
		if s.old {
			w.WriteHeader(http.StatusNotFound)

			return
		}
		if p == "bom" {
			var b uplink.BomReport
			_ = json.NewDecoder(body).Decode(&b)
			s.boms = append(s.boms, b)
		}
		answer(map[string]any{"version": nil})
	case "events":
		var in struct{ Events []uplink.Event }
		_ = json.NewDecoder(body).Decode(&in)
		s.calls = append(s.calls, p)
		s.events = append(s.events, in.Events...)
		answer(map[string]any{"accepted": len(in.Events)})
	case "decisions":
		s.mu.Unlock()
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
		s.mu.Lock()
		answer(map[string]any{})
	default:
		answer(map[string]any{})
	}
}

func (s *bomSite) wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 400 {
		s.mu.Lock()
		done := ok()
		s.mu.Unlock()
		if done {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Fatalf("waited for %s; calls %v, log %q", what, s.calls, s.logs)
}

func runWithBom(t *testing.T, s *bomSite, kind string) (root string) {
	t.Helper()
	quiet := bomQuiet
	bomQuiet = 100 * time.Millisecond
	root = t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=13\n")
	write("var/lib/dpkg/status", dpkgEntry("bash"))
	write("sys/class/dmi/id/sys_vendor", "ACME")
	write("sys/class/dmi/id/product_name", "Box 1")
	srv := httptest.NewServer(s)
	a := New(Config{
		SensorKey: "k", Version: "t", Mode: decide.Monitor, Facts: host.Facts{Hostname: "web-1", ComputeKind: kind}, HostRoot: root,
		Uplink: &uplink.Client{Endpoint: srv.URL}, Bom: BomConfig{Software: true, Hardware: true, Dir: filepath.Join(t.TempDir(), "bom")},
		Notify: func(string) (bool, error) { return false, nil },
		Logf: func(f string, v ...any) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.logs = append(s.logs, f)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		srv.Close()
		bomQuiet = quiet
	})

	return root
}

func dpkgEntry(name string) string {
	return "Package: " + name + "\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n"
}

func TestInstallIsAnnouncedThenListed(t *testing.T) {
	s := &bomSite{}
	root := runWithBom(t, s, "host")
	s.wait(t, "both lists", func() bool { return len(s.boms) == 2 })
	s.mu.Lock()
	if s.boms[0].Kind != "sbom" || s.boms[1].Kind != "hbom" || len(s.events) != 0 {
		t.Errorf("the baseline: %s, %s, %d events", s.boms[0].Kind, s.boms[1].Kind, len(s.events))
	}
	s.mu.Unlock()

	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(dpkgEntry("bash")+dpkgEntry("nmap")), 0o644); err != nil {
		t.Fatal(err)
	}
	s.wait(t, "the new list", func() bool { return len(s.boms) == 3 })
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) != 1 {
		t.Fatalf("%d events", len(s.events))
	}
	e := s.events[0]
	if e.Lane != "new-software" || e.RuleTable != "host_inventory" || e.RuleUUID == "" || e.SubjectKind != "software" || e.Action != "allowed" || e.Detail["name"] != "nmap" || e.Detail["purl"] != "pkg:deb/debian/nmap@1.0?arch=amd64&distro=debian-13" || len(e.EventKey) > 128 {
		t.Errorf("event %+v", e)
	}
	if calls := strings.Join(s.calls, " "); !strings.HasSuffix(calls, "events bom") {
		t.Errorf("the event does not come before the list: %s", calls)
	}
	if !strings.Contains(string(s.boms[2].Document), "nmap") {
		t.Error("the list does not have it")
	}
}

func TestOlderSiteGetsNoLists(t *testing.T) {
	s := &bomSite{old: true}
	root := runWithBom(t, s, "host")
	s.wait(t, "the first try", func() bool { return len(s.calls) >= 2 })
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(dpkgEntry("nmap")), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) != 2 || len(s.events) != 0 {
		t.Errorf("calls %v, %d events", s.calls, len(s.events))
	}
	said := 0
	for _, l := range s.logs {
		if strings.Contains(l, "package inventory goes on") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("said %d times that the site does not store lists", said)
	}
}

// Fargate shows the hardware of a host that is not the customer's.
func TestNoHardwareListOnFargate(t *testing.T) {
	s := &bomSite{}
	runWithBom(t, s, "ecs-fargate")
	s.wait(t, "the software list", func() bool { return len(s.boms) == 1 })
	time.Sleep(200 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.boms) != 1 || s.boms[0].Kind != "sbom" {
		t.Errorf("%d lists", len(s.boms))
	}
}
