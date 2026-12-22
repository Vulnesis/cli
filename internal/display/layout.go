package display

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// ContentWidth is the right edge the layout helpers align to: the terminal's
// width, and never more than 80 columns, past which a line is hard to follow.
func ContentWidth(t *Terminal) int {
	if t == nil || t.Width <= 0 {
		return 80
	}
	return min(t.Width, 80)
}

// Ends puts left at the start of a line and right at its end. When both do not
// fit, right goes on a line of its own under left's text.
func Ends(t *Terminal, left, right string) string {
	if right == "" {
		return left
	}
	gap := ContentWidth(t) - 2 - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 2 {
		return left + "\n    " + right
	}
	return left + strings.Repeat(" ", gap) + right
}

// Headline is a result's first line: the mark, the outcome in bold, and a
// muted total at the right edge.
func Headline(t *Terminal, mark, text, right string) string {
	return Ends(t, "  "+mark+" "+Bold(t, text), Muted(t, right))
}

// Field is one "key   value" row of a section. The value may be styled.
func Field(t *Terminal, key, value string, keyWidth int) string {
	return "    " + Muted(t, PadRight(key, keyWidth)) + "  " + value
}

// Flow joins items with " · " and wraps between items, never inside one.
func Flow(t *Terminal, items []string, indent string) string {
	limit := ContentWidth(t) - 2
	var lines []string
	line := ""
	for _, it := range items {
		switch {
		case line == "":
			line = it
		case Width(indent)+lipgloss.Width(line)+3+lipgloss.Width(it) > limit:
			lines = append(lines, indent+line)
			line = it
		default:
			line += " · " + it
		}
	}
	if line != "" {
		lines = append(lines, indent+line)
	}
	return strings.Join(lines, "\n")
}

// Wrote is the line that names a file this command produced.
func Wrote(t *Terminal, path, what string) string {
	line := "  " + CheckMark(t) + " " + PadRight("wrote", 8) + "  " + ShortPath(path)
	if what != "" {
		line += "  " + Muted(t, what)
	}
	return line
}

// ShortPath is path as you would type it from here: relative when it is under
// the working directory, and as given when it is not.
func ShortPath(path string) string {
	if filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return path
		}
		rel, err := filepath.Rel(wd, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return path
		}
		return rel
	}
	return strings.TrimPrefix(path, "."+string(filepath.Separator))
}

// MarkCell pads a mark so that text after it lines up down a list. The glyphs
// are all one column wide; the words that stand in for them without colour
// ([OK], [WARN], [FAIL]) are not.
func MarkCell(t *Terminal, mark string) string {
	if t.HasColor() {
		return mark
	}
	return PadRight(mark, len("[WARN]"))
}
