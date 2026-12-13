package sast

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// VNX-SEC-945 matches API followed by 10-32 alphanumerics, which Go
// identifiers such as APIRegionOrDefault also are. Its exclude_identifiers
// option drops tokens made only of capitalised words; a random key still fires.
func TestLiveKitKeyIgnoresCodeIdentifiers(t *testing.T) {
	modules := map[string]string{}
	for _, name := range []string{"lib_secrets.rego", "vnx-sec-945.rego"} {
		b, err := DefaultRulesFS.ReadFile("rules/" + name)
		require.NoError(t, err)
		modules[name] = string(b)
	}

	root := t.TempDir()
	write := func(name, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(body), 0o600))
	}
	write("ident.go", "package x\n\n// APIRegionOrDefault returns the api region.\nvar apiPrefix = APIVersionPrefix\n")
	write("key.env", "LIVEKIT_API_KEY=APIq7Xf2LmR9tKw3\n")

	rep, err := NewEngine(modules, root).Evaluate(EvalOptions{MaxDepth: 2})
	require.NoError(t, err)

	var paths []string
	for _, f := range rep.Findings {
		if f.RuleID == "VNX-SEC-945" {
			paths = append(paths, filepath.Base(f.ArtifactURI))
		}
	}
	require.Equal(t, []string{"key.env"}, paths)
}
