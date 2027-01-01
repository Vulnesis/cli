package bomsync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/sensor/bom"
)

// stateFormat changes when an older state can no longer be read. The sensor then
// starts as if it had none, and asks the site for its last list.
const stateFormat = 1

// state is what the sensor has to remember between two reads.
type state struct {
	Format int `json:"format"`
	// Known is true once the site accepted a list of this host, or gave one back.
	Known bool `json:"known"`
	// Seen is the key of all software that was ever on this host, sorted.
	Seen []string `json:"seen"`
	// FirstAt is when the first list of this host was read, in ms. Existing is the key
	// of the programs that were there by then and that only a later list has, sorted.
	FirstAt  int64    `json:"firstAt,omitempty"`
	Existing []string `json:"existing,omitempty"`
	// Programs are the programs seen running that no folder read holds.
	Programs map[string]bom.Program  `json:"programs,omitempty"`
	Hashes   map[string]bom.FileHash `json:"hashes,omitempty"`
	Checks   map[string]string       `json:"checks,omitempty"`
	Posted   map[string]posted       `json:"posted,omitempty"`
	// Firmware is the update last announced for each device.
	Firmware map[string]string `json:"firmware,omitempty"`
}

// posted is the last list the site accepted.
type posted struct {
	Hash    string `json:"hash"`
	At      int64  `json:"at"`
	Version int    `json:"version,omitempty"`
}

func (s *state) seen(key string) bool {
	_, ok := slices.BinarySearch(s.Seen, key)

	return ok
}

func (s *state) see(list []cyclonedx.HostSoftware) {
	for _, p := range list {
		if p.Key != "" {
			s.Seen = append(s.Seen, p.Key)
		}
	}
	slices.Sort(s.Seen)
	s.Seen = slices.Clip(slices.Compact(s.Seen))
}

func (s *state) programs() []bom.Program {
	out := make([]bom.Program, 0, len(s.Programs))
	for _, p := range s.Programs {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b bom.Program) int {
		if a.Path < b.Path {
			return -1
		}

		return 1
	})

	return out
}

const stateFile = "state.json"

// readState reads the state. One that is missing or damaged is no state: what it
// said is then asked from the site.
func readState(dir string) state {
	var s state
	if dir == "" {
		return s
	}
	raw, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil || json.Unmarshal(raw, &s) != nil || s.Format != stateFormat {
		return state{}
	}
	slices.Sort(s.Seen)
	slices.Sort(s.Existing)

	return s
}

func (s *state) write(dir string) error {
	if dir == "" {
		return nil
	}
	s.Format = stateFormat
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}

	return writeFile(filepath.Join(dir, stateFile), raw)
}

// writeFile replaces a file in one step: a sensor that is stopped while it writes
// leaves the old file.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	// CreateTemp makes the file readable by its owner only.
	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()

		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	return os.Rename(f.Name(), path)
}
