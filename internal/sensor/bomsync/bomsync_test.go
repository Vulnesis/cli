package bomsync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/sensor/bom"
	"github.com/vulnesis/cli/internal/sensor/hwinv"
	"github.com/vulnesis/cli/internal/sensor/uplink"
)

// site is the platform, with the parts of its rules that matter to a sensor.
type site struct {
	stored   map[string][]byte
	posts    []uplink.BomReport
	asked    int
	first    time.Time
	err      error
	firmware []uplink.FirmwareStatus
}

func (p *site) PostBom(_ context.Context, r uplink.BomReport) (uplink.BomResult, error) {
	if p.err != nil {
		return uplink.BomResult{}, p.err
	}
	p.posts = append(p.posts, r)
	if r.Complete {
		p.stored[r.Kind] = r.Document
	}

	return uplink.BomResult{Version: len(p.posts), Changed: true}, nil
}

func (p *site) CurrentBom(_ context.Context, _, kind string) ([]byte, time.Time, error) {
	p.asked++

	return p.stored[kind], p.first, p.err
}

func (p *site) FirmwareFeed(context.Context, string) ([]uplink.FirmwareStatus, error) {
	return p.firmware, p.err
}

func (p *site) last() uplink.BomReport { return p.posts[len(p.posts)-1] }

// machine is a host whose software the test decides.
type machine struct {
	*Syncer

	software map[string]string // name -> version; "dep:" and "part:" give a role
	complete bool
	now      time.Time
	events   []string
	dir      string
	site     *site
}

func newMachine(t *testing.T, p *site, dir string, software map[string]string) *machine {
	t.Helper()
	m := &machine{software: software, complete: true, now: time.Date(2027, 1, 4, 9, 0, 0, 0, time.Local), dir: dir, site: p}
	m.start(t.TempDir())

	return m
}

// start is a sensor that starts: it has what is on the disk and nothing else.
func (m *machine) start(root string) {
	m.Syncer = New(Config{
		Platform: m.site, SensorKey: "k", Hostname: "web-1", Version: "test", Root: root, Dir: m.dir, Software: true, Hardware: true,
		Emit: func(_ context.Context, events []uplink.Event) {
			for _, e := range events {
				m.events = append(m.events, e.Subject)
			}
		},
		now: func() time.Time { return m.now },
		software: func(o bom.Options) bom.Result {
			r := bom.Result{Complete: m.complete}
			if !m.complete {
				r.Warnings = []string{"var/lib/dpkg/status could not be read"}
			}
			var names []string
			for n := range m.software {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, n := range names {
				p := cyclonedx.SBOMPackage{Type: "library", Name: n, Version: m.software[n], Ecosystem: "deb"}
				if role, rest, ok := strings.Cut(n, ":"); ok {
					p.Name, p.Properties = rest, map[string]string{cyclonedx.PropHostRole: map[string]string{"dep": "dependency", "part": "part"}[role]}
				}
				p.Purl = "pkg:deb/debian/" + p.Name + "@" + p.Version
				p.BOMRef = p.Purl
				r.Inventory.Packages = append(r.Inventory.Packages, p)
			}

			return r
		},
		hardware: func(hwinv.Options) hwinv.Result {
			return hwinv.Result{Complete: true, Inventory: cyclonedx.HBOMInventory{Devices: []cyclonedx.HBOMDevice{{Key: "bios", Name: "BIOS", Firmware: &cyclonedx.HBOMFirmware{Version: "1.0"}}}}}
		},
	})
}

func (m *machine) read(t *testing.T) {
	t.Helper()
	if err := m.Software(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) wantEvents(t *testing.T, what string, want ...string) {
	t.Helper()
	if !slices.Equal(m.events, want) {
		t.Errorf("%s: events %q, want %q", what, m.events, want)
	}
	m.events = nil
}

func (m *machine) wantPosts(t *testing.T, what string, n int) {
	t.Helper()
	if len(m.site.posts) != n {
		t.Errorf("%s: %d lists sent, want %d", what, len(m.site.posts), n)
	}
}

func newSite() *site { return &site{stored: map[string][]byte{}} }

func TestADayOfChanges(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5", "curl": "8"})
	m.read(t)
	m.wantEvents(t, "the baseline")
	m.wantPosts(t, "the baseline", 1)
	if r := m.site.last(); r.Day != "2027-01-04" || !r.Complete || r.Kind != "sbom" || r.SensorKey != "k" {
		t.Errorf("%+v", r)
	}
	m.read(t)
	m.wantPosts(t, "nothing changed", 1)

	for i := range 6 {
		m.now = m.now.Add(time.Hour)
		m.software[fmt.Sprintf("tool-%d", i)] = "1"
		m.read(t)
		m.wantEvents(t, "an install", fmt.Sprintf("tool-%d 1", i))
	}
	m.wantPosts(t, "six installs", 7)
	if r := m.site.last(); r.Day != "2027-01-04" || strings.Count(string(r.Document), `"name": "tool-`) != 6 {
		t.Errorf("the last list of %s does not hold all six", r.Day)
	}

	m.software["curl"] = "9"
	m.read(t)
	m.wantEvents(t, "an update")
	m.wantPosts(t, "an update", 8)
	delete(m.software, "tool-1")
	m.read(t)
	m.wantEvents(t, "a removal")
	m.software["tool-1"] = "2"
	m.read(t)
	m.wantEvents(t, "what was there before comes back")
	m.wantPosts(t, "removed and back", 10)

	// An unchanged list goes out again within a day.
	m.now = m.now.Add(19 * time.Hour)
	m.read(t)
	m.wantPosts(t, "19 hours later", 10)
	m.now = m.now.Add(time.Hour)
	m.read(t)
	m.wantPosts(t, "20 hours later", 11)
	// A clock that was set back does not silence the sensor.
	m.now = m.now.Add(-72 * time.Hour)
	m.read(t)
	m.wantPosts(t, "a clock set back", 12)
}

func TestRestart(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5"})
	m.read(t)
	m.software["new"] = "1"
	m.start(t.TempDir())
	m.read(t)
	m.wantEvents(t, "installed while the sensor was stopped", "new 1")
	m.start(t.TempDir())
	m.read(t)
	m.wantEvents(t, "another restart")
	m.wantPosts(t, "two restarts and one change", 2)
	if m.site.asked != 1 {
		t.Errorf("asked for the stored list %d times, and only the first start needs it", m.site.asked)
	}
}

func TestLostCache(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, string){
		"gone": func(t *testing.T, dir string) { _ = os.Rename(dir, dir+".moved") },
		"damaged": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, stateFile), []byte(`{"format":1,"known":tr`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, newSite(), filepath.Join(t.TempDir(), "bom"), map[string]string{"bash": "5"})
			m.read(t)
			damage(t, m.dir)
			m.software["new"] = "1"

			// Without an answer nobody knows what is new, so nothing is said.
			m.site.err = errors.New("no network")
			m.start(t.TempDir())
			if m.Software(context.Background()) == nil {
				t.Error("no error without a network")
			}
			m.wantEvents(t, "no network")
			m.site.err = nil
			m.read(t)
			m.wantEvents(t, "the site's list is the one to compare with", "new 1")
		})
	}
}

func TestNetworkFailsAfterTheBaseline(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5"})
	m.read(t)
	m.site.err = errors.New("no network")
	m.software["new"] = "1"
	if m.Software(context.Background()) == nil {
		t.Error("no error")
	}
	m.wantEvents(t, "the event waits in the agent's queue", "new 1")
	m.start(t.TempDir())
	_ = m.Software(context.Background())
	m.wantEvents(t, "announced once")
	m.site.err = nil
	m.read(t)
	m.wantEvents(t, "announced once")
	m.wantPosts(t, "the list follows", 2)
}

func TestIncompleteRead(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5", "curl": "8"})
	m.read(t)
	before, err := Document(m.dir, uplink.BomSoftware)
	if err != nil {
		t.Fatal(err)
	}
	m.complete = false
	delete(m.software, "curl")
	m.software["new"] = "1"
	m.read(t)
	m.read(t)
	m.wantEvents(t, "new software counts also in part of a list", "new 1")
	m.wantPosts(t, "sent once", 2)
	if r := m.site.last(); r.Complete || len(r.Warnings) != 1 {
		t.Errorf("complete %v, warnings %v", r.Complete, r.Warnings)
	}
	if after, _ := Document(m.dir, uplink.BomSoftware); string(after) != string(before) {
		t.Error("part of a list replaced the full one on the device")
	}
	m.complete = true
	m.software["curl"] = "8"
	m.read(t)
	m.wantEvents(t, "readable again")
}

func TestRoles(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5"})
	m.read(t)
	m.software["dep:alib"], m.software["part:zlib"], m.software["nginx"] = "1", "1", "1"
	m.read(t)
	m.wantEvents(t, "what was asked for first, and no part of a program", "nginx 1", "alib 1")
}

func TestUnsupportedSite(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5"})
	m.site.err = &uplink.StatusError{Status: http.StatusNotFound}
	if err := m.Software(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("software: %v", err)
	}
	if err := m.Hardware(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("hardware: %v", err)
	}
	m.wantEvents(t, "an older site")
}

func TestFirmware(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), nil)
	ctx := context.Background()
	run := func() {
		t.Helper()
		if err := m.Hardware(ctx); err != nil {
			t.Fatal(err)
		}
	}
	m.site.firmware = []uplink.FirmwareStatus{{Ref: "firmware:bios", Name: "BIOS", Installed: "1.0", Newest: "1.0", Known: true}, {Ref: "firmware:disk", Name: "Disk", Installed: "A"}}
	run()
	m.wantEvents(t, "up to date, and not known")
	m.wantPosts(t, "the hardware list", 1)
	m.site.firmware[0].Newest, m.site.firmware[0].Newer = "1.1", true
	run()
	run()
	m.wantEvents(t, "a newer release, told once", "BIOS")
	m.start(t.TempDir())
	run()
	m.wantEvents(t, "after a restart")
	m.site.firmware[0].Newest = "1.2"
	run()
	m.wantEvents(t, "one more release", "BIOS")
	m.wantPosts(t, "the same hardware", 1)
	if k := m.site.last().Kind; k != "hbom" {
		t.Errorf("kind %q", k)
	}
}

func TestStartedPrograms(t *testing.T) {
	m := newMachine(t, newSite(), t.TempDir(), map[string]string{"bash": "5"})
	ctx, now := context.Background(), m.now
	p := bom.Program{Path: "memory:payload", RunsFrom: bom.RunsFromMemory, Name: "payload", LastSeen: now.UnixMilli()}
	if m.Started(ctx) {
		t.Error("without a baseline nothing is new")
	}
	m.read(t)
	if !m.observe(now, []bom.Program{p}) || m.observe(now, []bom.Program{p}) {
		t.Error("a program is new once")
	}
	if len(m.state.programs()) != 1 {
		t.Error("the program is not kept for the list")
	}
	m.observe(now.Add(8*24*time.Hour), nil)
	if len(m.state.programs()) != 0 {
		t.Error("a program that did not run for a week is still listed")
	}
	if p.Key() != "file:memory:payload" {
		t.Errorf("key %q", p.Key())
	}
}

func TestFilesAreForTheSensorOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	m := newMachine(t, newSite(), filepath.Join(t.TempDir(), "bom"), map[string]string{"bash": "5"})
	m.read(t)
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("%d files, want the list and the state", len(entries))
	}
	for _, e := range entries {
		if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), info.Mode())
		}
	}
}

// A list over the limit loses the libraries inside programs, and says so.
func TestTooLarge(t *testing.T) {
	big := strings.Repeat("x", 1<<10)
	res := bom.Result{Complete: true}
	add := func(name, role string, refs int) {
		p := cyclonedx.SBOMPackage{Type: "library", Name: name, Version: "1", Purl: "pkg:golang/" + name + "@1", BOMRef: name, Properties: map[string]string{cyclonedx.PropHostRole: role}}
		for i := range refs {
			p.Properties[fmt.Sprintf("x%d", i)] = big
		}
		res.Inventory.Packages = append(res.Inventory.Packages, p)
	}
	add("app", "", 0)
	add("lib", cyclonedx.HostRolePart, 26)
	doc, err := render(&res, "h", "v", "2027-01-01T00:00:00Z", 24<<10)
	if err != nil || len(doc) > 24<<10 || !res.Complete || !strings.Contains(string(doc), `"lib"`) {
		t.Errorf("shortened: %d bytes, complete %v, %v", len(doc), res.Complete, err)
	}
	res.Inventory.Packages[1].Name = strings.Repeat(big, 25)
	doc, err = render(&res, "h", "v", "2027-01-01T00:00:00Z", 24<<10)
	if err != nil || len(doc) > 24<<10 || res.Complete || len(res.Warnings) != 1 {
		t.Errorf("dropped: %d bytes, complete %v, warnings %v, %v", len(doc), res.Complete, res.Warnings, err)
	}
	add("huge", "", 26)
	if _, err = render(&res, "h", "v", "2027-01-01T00:00:00Z", 24<<10); err == nil {
		t.Error("a list that stays too large is sent")
	}
}
