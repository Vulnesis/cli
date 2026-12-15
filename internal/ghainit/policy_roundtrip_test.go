package ghainit

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// gha init writes the policy with yaml.Marshal and every later run reads it
// with LoadPolicy; the two must agree, for a mode and for a list of names.
func TestPolicyRoundTrips(t *testing.T) {
	named := DefaultPolicy()
	named.SAST = Selection{Names: []string{"go", "typescript"}}
	named.SCA = Selection{Mode: "high"}
	for name, p := range map[string]*Policy{"default": DefaultPolicy(), "names": named} {
		t.Run(name, func(t *testing.T) {
			raw, err := yaml.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "mode:") {
				t.Errorf("selection written as a map:\n%s", raw)
			}
			root := t.TempDir()
			path := filepath.Join(root, PolicyPath)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := LoadPolicy(root)
			if err != nil {
				t.Fatalf("LoadPolicy of what was written: %v\n%s", err, raw)
			}
			if !reflect.DeepEqual(got.SAST, p.SAST) || !reflect.DeepEqual(got.SCA, p.SCA) {
				t.Errorf("round trip: sast %+v sca %+v, want %+v %+v", got.SAST, got.SCA, p.SAST, p.SCA)
			}
		})
	}
}
