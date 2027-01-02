package hwinv

import (
	"os"
	"testing"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
)

// TestThisHost reads the computer it runs on and writes the document to
// SENSOR_HBOM_OUT.
func TestThisHost(t *testing.T) {
	out := os.Getenv("SENSOR_HBOM_OUT")
	if out == "" {
		t.Skip("SENSOR_HBOM_OUT is not set")
	}
	var docs [2][]byte
	var sums [2]string
	for i := range docs {
		r := Collect(Options{})
		t.Logf("%d devices, virtual %v, complete %v, warnings %v", len(r.Inventory.Devices), r.Virtual, r.Complete, r.Warnings)
		var err error
		if docs[i], err = Render(r, "host", "test", "2027-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		if sums[i], err = cyclonedx.ContentHash(docs[i]); err != nil {
			t.Fatal(err)
		}
	}
	if sums[0] != sums[1] {
		t.Error("the same hardware gave two documents")
	}
	if err := os.WriteFile(out, docs[0], 0o600); err != nil {
		t.Fatal(err)
	}
}
