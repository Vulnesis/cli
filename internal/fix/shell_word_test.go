package fix

import "testing"

func TestPrintedNamesCanBeCopied(t *testing.T) {
	for in, want := range map[string]string{
		"services/api": "services/api",
		"my app":       "'my app'",
		"a$(b)":        "'a$(b)'",
		"it's":         `'it'\''s'`,
		"-x":           "'./-x'",
		"a\nb":         "'a?b'",
		"a\u202eb":     "'a?b'",
		"":             "''",
	} {
		if got := ShellWord(in); got != want {
			t.Errorf("ShellWord(%q) = %s, want %s", in, got, want)
		}
	}
}
