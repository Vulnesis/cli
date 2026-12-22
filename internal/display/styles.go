package display

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/vulnesis/cli/internal/tui"
)

// Style helpers that use the shared TUI color palette.
// All functions degrade gracefully when terminal has no color support.

// Header starts a section: its label in the brand gold, with a rule out to the
// right edge.
func Header(term *Terminal, text string) string {
	return "\n" + SectionHead(term, text, "") + "\n"
}

// SectionHead is a section's label, an optional muted note, and a rule that
// fills the rest of the line, up to 80 columns.
func SectionHead(term *Terminal, label, note string) string {
	label = strings.ToUpper(label)
	width := min(term.Width, 80) - 2
	used := 2 + Width(label)
	line := "  " + Brand(term, label)
	if term.HasColor() {
		line = "  " + lipgloss.NewStyle().Bold(true).Foreground(tui.ColorBrand).Render(label)
	}
	if note != "" {
		line += "  " + Muted(term, note)
		used += 2 + Width(note)
	}
	if room := width - used - 1; room >= 4 {
		line += " " + ShortDivider(term, room)
	}
	return line
}

// Subheader renders a bold label inside a section.
func Subheader(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Bold(true).Foreground(tui.ColorBrand).Render(text)
}

// Label renders dimmed label text.
func Label(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorMuted).Render(text)
}

// Muted renders dimmed text.
func Muted(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorMuted).Render(text)
}

// Bold renders bold text.
func Bold(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Bold(true).Render(text)
}

// Success renders green text.
func Success(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorSuccess).Render(text)
}

// ErrorStyle renders red text.
func ErrorStyle(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorError).Render(text)
}

// Accent renders accent-colored text.
func Accent(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorAccent).Render(text)
}

// Teal renders teal-colored text. Used to highlight file paths in scan output.
func Teal(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorTeal).Render(text)
}

// SeverityBadge renders an inline colored severity label.
func SeverityBadge(term *Terminal, level string) string {
	label := strings.ToUpper(level)
	if !term.HasColor() {
		return "[" + label + "]"
	}
	return tui.SeverityStyle(strings.ToLower(level)).Render(label)
}

// SeverityText renders severity text with the appropriate color (no background).
func SeverityText(term *Terminal, level string) string {
	if !term.HasColor() {
		return level
	}
	color := tui.SeverityColor(strings.ToLower(level))
	return lipgloss.NewStyle().Foreground(color).Render(level)
}

// Divider renders a subtle horizontal line.
func Divider(term *Terminal) string {
	width := term.Width
	if width > 80 {
		width = 80
	}
	if !term.HasColor() {
		return strings.Repeat("-", width)
	}
	return lipgloss.NewStyle().
		Foreground(tui.ColorMuted).
		Render(strings.Repeat("─", width))
}

// ShortDivider renders a shorter divider for subsections.
func ShortDivider(term *Terminal, width int) string {
	if !term.HasColor() {
		return strings.Repeat("-", width)
	}
	return lipgloss.NewStyle().
		Foreground(tui.ColorMuted).
		Render(strings.Repeat("─", width))
}

// Bar renders a thin bar such as ━━━━━━╸───, filled in the accent colour.
func Bar(term *Terminal, filled, total, width int) string {
	return ColorBar(term, filled, total, width, tui.ColorBrand)
}

// ColorBar is Bar with the fill in a colour of the caller's choosing.
func ColorBar(term *Terminal, filled, total, width int, fill lipgloss.TerminalColor) string {
	n := 0
	if total > 0 {
		n = max(0, min(width, filled*width/total))
	}
	if !term.HasColor() {
		return strings.Repeat("#", n) + strings.Repeat("-", width-n)
	}
	full := strings.Repeat("━", n)
	if n > 0 && n < width {
		full = strings.Repeat("━", n-1) + "╸"
	}
	return lipgloss.NewStyle().Foreground(fill).Render(full) + Muted(term, strings.Repeat("─", width-n))
}

// CheckMark renders a green checkmark.
func CheckMark(term *Terminal) string {
	if !term.HasColor() {
		return "[OK]"
	}
	return lipgloss.NewStyle().Foreground(tui.ColorSuccess).Render("✔")
}

// CrossMark renders a red cross.
func CrossMark(term *Terminal) string {
	if !term.HasColor() {
		return "[FAIL]"
	}
	return lipgloss.NewStyle().Foreground(tui.ColorError).Render("✖")
}

// WarningMark renders the warning mark.
func WarningMark(term *Terminal) string {
	if !term.HasColor() {
		return "[WARN]"
	}
	return lipgloss.NewStyle().Foreground(tui.ColorHigh).Render("!")
}

// Brand renders text in the Vulnesis brand gold: canary gold on a dark
// terminal, and the darker gold that stays readable on a light one.
func Brand(term *Terminal, text string) string {
	if !term.HasColor() {
		return text
	}
	return lipgloss.NewStyle().Foreground(tui.ColorBrand).Render(text)
}

// UnsetMark stands for something that is absent, which is not an error.
func UnsetMark(term *Terminal) string {
	if !term.HasColor() {
		return "-"
	}
	return Muted(term, "·")
}

// Severity renders a severity as its shape and its word, such as "▲ HIGH".
func Severity(term *Terminal, level string) string {
	word := strings.ToUpper(level)
	if !term.HasColor() {
		return "[" + word + "]"
	}
	glyph := "·"
	switch strings.ToLower(level) {
	case "critical":
		glyph = "◆"
	case "high":
		glyph = "▲"
	case "medium":
		glyph = "●"
	case "low":
		glyph = "○"
	}
	return lipgloss.NewStyle().Bold(true).Foreground(tui.SeverityColor(strings.ToLower(level))).Render(glyph + " " + word)
}

// Link renders a URL or a path that opens.
func Link(term *Terminal, url string) string {
	if !term.HasColor() {
		return url
	}
	return lipgloss.NewStyle().Foreground(tui.ColorAccent).Underline(true).Render(url)
}

// CommandRow is one line of a NEXT section: a command and what it does.
type CommandRow struct{ Command, Why string }

// Next renders the NEXT section, the commands worth running from here.
func Next(term *Terminal, rows []CommandRow) string {
	w := 0
	for _, r := range rows {
		w = max(w, Width(r.Command))
	}
	var b strings.Builder
	b.WriteString(SectionHead(term, "Next", "") + "\n\n")
	for _, r := range rows {
		line := "    " + Bold(term, PadRight(r.Command, w))
		if 4+w+3+Width(r.Why) < term.Width {
			line += "   " + Muted(term, r.Why)
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	return b.String()
}
