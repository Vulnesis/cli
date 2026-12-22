package notice

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestPlainKeepsTheShapeScriptsMatch(t *testing.T) {
	if got := plain(KindWarning, "could not write x", nil); got != "  warning: could not write x\n" {
		t.Errorf("warning = %q", got)
	}
	if got := plain(KindError, "bad path", []string{"Check it."}); got != "Error: bad path\n  Check it.\n" {
		t.Errorf("error = %q", got)
	}
}

func TestStyledWrapsInAHangingIndent(t *testing.T) {
	msg := strings.Repeat("word ", 40) + "https://docs.vulnes.is/a/very/long/path/that/must/stay/whole/so/it/can/be/copied/out"
	got := styled(KindWarning, msg, []string{"hint"}, 60, true)
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if !strings.HasPrefix(lines[0], "  ! warning  word") {
		t.Errorf("first line = %q", lines[0])
	}
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, strings.Repeat(" ", textColumn)) {
			t.Errorf("line is not indented: %q", l)
		}
		if lipgloss.Width(l) > 60 && !strings.Contains(l, "https://") {
			t.Errorf("line is %d columns: %q", lipgloss.Width(l), l)
		}
	}
	if !strings.Contains(got, "/so/it/can/be/copied/out") {
		t.Error("the URL was broken")
	}
}

func TestEveryNoticeStartsItsTextInOneColumn(t *testing.T) {
	for k := range looks {
		line := styled(k, "X", nil, 80, true)
		if at := lipgloss.Width(line[:strings.Index(line, "X")]); at != textColumn {
			t.Errorf("kind %d text starts at %d, want %d", k, at, textColumn)
		}
	}
}

func TestErrorPrintsTheHintItCarries(t *testing.T) {
	var b strings.Builder
	err := fmt.Errorf("scan: %w", WithHint(errors.New("no such directory"), "Check the path."))
	Error(&b, err)
	if got := b.String(); !strings.Contains(got, "no such directory") || !strings.Contains(got, "Check the path.") {
		t.Errorf("error = %q", got)
	}
}
