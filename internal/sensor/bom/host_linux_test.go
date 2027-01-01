package bom

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
	"golang.org/x/sys/unix"
)

// TestThisHost reads the computer it runs on, which is how the readers are tested
// against real distributions: build this package's test program without cgo and
// run it in a container with SENSOR_BOM_OUT=<file>. It starts a program from
// memory, and the list must be the same when it is read again.
func TestThisHost(t *testing.T) {
	out := os.Getenv("SENSOR_BOM_OUT")
	if os.Getenv("SENSOR_BOM_SLEEP") != "" {
		time.Sleep(20 * time.Second)

		return
	}
	if out == "" {
		t.Skip("SENSOR_BOM_OUT is not set")
	}
	fd, err := unix.MemfdCreate("payload", 0)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	mem := os.NewFile(uintptr(fd), "payload")
	if _, err := mem.Write(self); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), "-test.run", "TestThisHost")
	cmd.Env = []string{"SENSOR_BOM_SLEEP=1"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(200 * time.Millisecond)

	w := &Watcher{Root: "/"}
	programs := w.Scan(time.Now())
	if again := w.Scan(time.Now()); len(again) > 3 {
		t.Errorf("%d programs are new on the second look", len(again))
	}
	hashes := NewHashCache(nil)
	var sums [2]string
	var checks map[string]string
	for i := range sums {
		start := time.Now()
		r := Collect(Options{Root: "/", UserPrograms: true, Hashes: hashes, Programs: programs, Checks: checks})
		checks = r.Checks
		hashes.Next()
		doc, err := Render(r, "host", "test", "2027-01-01T00:00:00Z")
		if err != nil {
			t.Fatal(err)
		}
		if sums[i], err = cyclonedx.ContentHash(doc); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, doc, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("read %d: %d components, %d bytes, %s, complete %v, warnings %v", i+1, len(r.Inventory.Packages), len(doc), time.Since(start).Round(time.Millisecond), r.Complete, r.Warnings)
	}
	if sums[0] != sums[1] {
		t.Error("the same host gave two different lists")
	}
}
