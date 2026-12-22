// Package notice prints the lines that are not a command's result: errors,
// warnings and notes. On a terminal each starts with a glyph and a word, and
// wraps in a hanging indent. Anywhere else (a pipe, a CI log) it keeps the
// "warning: ..." shape that scripts already match on.
package notice

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"github.com/vulnesis/cli/internal/palette"
	"golang.org/x/term"
)

// Kind is what a notice is.
type Kind int

const (
	KindError Kind = iota
	KindWarning
	KindNote
)

type look struct {
	glyph, word, plain string
	colour             lipgloss.TerminalColor
}

var looks = map[Kind]look{
	KindError:   {"✖", "error", "Error: ", palette.Error},
	KindWarning: {"!", "warning", "  warning: ", palette.High},
	KindNote:    {"›", "note", "  note: ", palette.Accent},
}

// textColumn is where the message starts: "  ! warning  ".
const textColumn = 13

// stderrTerminal reports whether stderr is a terminal, and its width.
func stderrTerminal() (int, bool) {
	fd := int(os.Stderr.Fd())
	if !term.IsTerminal(fd) || os.Getenv("TERM") == "dumb" {
		return 0, false
	}
	w, _, err := term.GetSize(fd)
	if err != nil || w <= 0 {
		w = 80
	}
	return w, true
}

// Warnf prints a warning: the command carried on without something.
func Warnf(w io.Writer, format string, args ...any) {
	emit(w, KindWarning, fmt.Sprintf(format, args...))
}

// Notef prints a note: worth knowing, nothing went wrong.
func Notef(w io.Writer, format string, args ...any) {
	emit(w, KindNote, fmt.Sprintf(format, args...))
}

// Error prints the error that ended the command, then what to do about it.
func Error(w io.Writer, err error, hints ...string) {
	var h *Hinted
	if errors.As(err, &h) {
		hints = append(hints, h.Hints...)
	}
	emit(w, KindError, err.Error(), hints...)
}

// NoteWith prints a note whose first line is msg and whose other lines are
// secondary.
func NoteWith(w io.Writer, msg string, hints ...string) {
	emit(w, KindNote, msg, hints...)
}

// Beside runs print clear of anything else drawing on the terminal. The display
// package sets it, so a notice does not land on a live progress row.
var Beside = func(print func()) { print() }

func emit(w io.Writer, k Kind, msg string, hints ...string) {
	width, tty := stderrTerminal()
	if !tty {
		fmt.Fprint(w, plain(k, msg, hints))
		return
	}
	out := styled(k, msg, hints, width, termenv.EnvNoColor() || lipgloss.ColorProfile() == termenv.Ascii)
	if w == io.Writer(os.Stderr) {
		Beside(func() { fmt.Fprint(w, out) })
		return
	}
	fmt.Fprint(w, out)
}

func plain(k Kind, msg string, hints []string) string {
	out := looks[k].plain + strings.TrimRight(msg, "\n") + "\n"
	for _, h := range hints {
		out += "  " + h + "\n"
	}
	return out
}

func styled(k Kind, msg string, hints []string, width int, mono bool) string {
	l := looks[k]
	paint := func(c lipgloss.TerminalColor, bold bool, s string) string {
		if mono {
			return s
		}
		return lipgloss.NewStyle().Foreground(c).Bold(bold).Render(s)
	}
	head := l.glyph + " " + l.word
	lead := "  " + paint(l.colour, true, head) + strings.Repeat(" ", textColumn-2-lipgloss.Width(head))
	indent := strings.Repeat(" ", textColumn)
	var b strings.Builder
	first := true
	for _, line := range wrap(msg, width-textColumn-1) {
		if first {
			b.WriteString(lead + line + "\n")
			first = false
			continue
		}
		b.WriteString(indent + line + "\n")
	}
	for _, h := range hints {
		for _, line := range wrap(h, width-textColumn-1) {
			b.WriteString(indent + paint(palette.Muted, false, line) + "\n")
		}
	}
	return b.String()
}

// wrap breaks text at spaces. A word longer than the line (a path, a URL) is
// left whole, so it can still be copied.
func wrap(text string, width int) []string {
	if width < 20 {
		width = 20
	}
	var lines []string
	for _, para := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			if line != "" && lipgloss.Width(line)+1+lipgloss.Width(word) > width {
				lines = append(lines, line)
				line = word
				continue
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		lines = append(lines, line)
	}
	return lines
}

// Hinted is an error that knows what to do about it.
type Hinted struct {
	Err   error
	Hints []string
}

func (e *Hinted) Error() string { return e.Err.Error() }
func (e *Hinted) Unwrap() error { return e.Err }

// WithHint attaches what to do next to an error. Error prints it.
func WithHint(err error, hints ...string) error {
	if err == nil {
		return nil
	}
	return &Hinted{Err: err, Hints: hints}
}
