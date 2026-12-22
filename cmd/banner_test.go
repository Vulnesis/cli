package cmd

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/muesli/termenv"
	"github.com/vulnesis/cli/internal/display"
)

func plainTerminal() *display.Terminal {
	return &display.Terminal{Width: 80, ColorProfile: termenv.Ascii}
}

func TestBannerArtRowsAlign(t *testing.T) {
	if len(bannerMark) != len(bannerWord) {
		t.Fatalf("mark has %d rows, wordmark has %d", len(bannerMark), len(bannerWord))
	}
	for name, art := range map[string][]string{"mark": bannerMark, "wordmark": bannerWord} {
		width := utf8.RuneCountInString(art[0])
		for i, row := range art {
			if n := utf8.RuneCountInString(row); n != width {
				t.Errorf("%s row %d is %d columns, want %d", name, i, n, width)
			}
		}
	}
}

func TestBannerFullFitsItsMinimumWidth(t *testing.T) {
	s := bannerStatus{Version: "0.3.1"}
	lines := bannerLines(plainTerminal(), bannerFullWidth, true, s)
	if len(lines) != len(bannerMark)+2 {
		t.Fatalf("got %d lines, want the art, a blank line and the status", len(lines))
	}
	for i, line := range lines[:len(bannerMark)] {
		if n := utf8.RuneCountInString(line); n > bannerFullWidth {
			t.Errorf("art row %d is %d columns, want at most %d", i, n, bannerFullWidth)
		}
	}
	if got, want := lines[len(lines)-1], "  v0.3.1 · community · package firewall off"; got != want {
		t.Errorf("status line = %q, want %q", got, want)
	}
}

func TestBannerStatusLine(t *testing.T) {
	s := bannerStatus{Version: "v0.3.1", SignedIn: true, Firewall: []string{"npm", "Go"}}
	lines := bannerLines(plainTerminal(), 80, true, s)
	if got, want := lines[len(lines)-1], "  v0.3.1 · signed in · package firewall: npm, Go"; got != want {
		t.Errorf("status line = %q, want %q", got, want)
	}
}

func TestBannerNarrowTerminalDropsTheWordmark(t *testing.T) {
	lines := bannerLines(plainTerminal(), bannerFullWidth-1, true, bannerStatus{Version: "0.3.1"})
	if len(lines) != len(bannerMark) {
		t.Fatalf("got %d lines, want the %d rows of the mark", len(lines), len(bannerMark))
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, bannerWord[1]) {
		t.Error("the wordmark is drawn on a narrow terminal")
	}
	if !strings.Contains(joined, "vulnesis v0.3.1") || !strings.Contains(joined, "community") {
		t.Errorf("narrow banner is missing the name, version or account:\n%s", joined)
	}
	for i, line := range lines {
		if n := utf8.RuneCountInString(line); n > 40 {
			t.Errorf("row %d is %d columns, want at most 40", i, n)
		}
	}
}

func TestBannerWithoutUnicodeIsOnePlainLine(t *testing.T) {
	lines := bannerLines(plainTerminal(), 80, false, bannerStatus{Version: "v0.3.1"})
	if len(lines) != 1 || lines[0] != "  vulnesis 0.3.1 (community)" {
		t.Fatalf("got %q", lines)
	}
	for _, r := range lines[0] {
		if r > 127 {
			t.Errorf("non-ASCII rune %q in the plain banner", r)
		}
	}
}

func TestBannerUnicodeDetection(t *testing.T) {
	cases := []struct {
		term, lcAll, lang string
		want              bool
	}{
		{"xterm-256color", "", "en_AU.UTF-8", true},
		{"xterm-256color", "", "en_AU.utf8", true},
		{"xterm-256color", "", "C", false},
		{"xterm-256color", "", "", false},
		{"xterm-256color", "C", "en_AU.UTF-8", false},
		{"dumb", "", "en_AU.UTF-8", false},
	}
	for _, c := range cases {
		t.Setenv("TERM", c.term)
		t.Setenv("LC_ALL", c.lcAll)
		t.Setenv("LC_CTYPE", "")
		t.Setenv("LANG", c.lang)
		if got := bannerUnicode(); got != c.want {
			t.Errorf("TERM=%q LC_ALL=%q LANG=%q: got %v, want %v", c.term, c.lcAll, c.lang, got, c.want)
		}
	}
}
