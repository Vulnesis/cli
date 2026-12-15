package cmd

import "testing"

// The help said <YYYY-MM> and the API takes YYYY-MM-DD: a month is its second
// Tuesday.
func TestMsrcReleaseDate(t *testing.T) {
	for in, want := range map[string]string{
		"2026-04":    "2026-04-14",
		"2026-12":    "2026-12-08",
		"2025-07":    "2025-07-08", // the 1st is a Tuesday
		"2024-10":    "2024-10-08",
		"2026-04-15": "2026-04-15",
		" 2026-04 ":  "2026-04-14",
	} {
		if got, err := msrcReleaseDate(in); err != nil || got != want {
			t.Errorf("msrcReleaseDate(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"2026-13", "bogus", "2026-04-31", ""} {
		if _, err := msrcReleaseDate(bad); err == nil {
			t.Errorf("msrcReleaseDate(%q) accepted", bad)
		}
	}
}
