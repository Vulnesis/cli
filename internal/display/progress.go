package display

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/tui"
)

// Progress renders one transparent activity line on stderr. A progress activity
// has a static title, a numeric done/total goal, and a stage title that can
// change while work proceeds inside the current stage.
type Progress struct {
	enabled     bool
	interactive bool
	term        *Terminal

	mu       sync.Mutex
	title    string
	stage    string
	done     int
	total    int
	finished bool
	failed   bool
	tick     int
	// suspended counts open Suspend calls. While it is non-zero the spinner
	// does not redraw, so a prompt written to the terminal stays visible.
	suspended int

	stop  chan struct{}
	donec chan struct{}

	writeMu sync.Mutex
}

// live is the progress activity drawing on the terminal now, if any.
var live atomic.Pointer[Progress]

// BesideProgress runs print with the live progress row cleared, then redraws
// the row. Without it a message lands on the end of the row.
func BesideProgress(print func()) {
	defer live.Load().Suspend()()
	print()
}

func init() { notice.Beside = BesideProgress }

// Progress creates and starts a progress activity. When progress is disabled,
// the returned object is a no-op and is safe to use unconditionally.
func (c *Context) Progress(title string, total int) *Progress {
	p := &Progress{
		enabled:     c != nil && !c.Silent && !c.NoProgress,
		interactive: c != nil && c.Term != nil && c.Term.StderrTTY,
		title:       strings.TrimSpace(title),
		total:       total,
		stop:        make(chan struct{}),
		donec:       make(chan struct{}),
	}
	if c != nil {
		p.term = c.Term
	}
	if !p.enabled {
		close(p.donec)
		return p
	}
	if p.title == "" {
		p.title = "Working"
	}
	if p.interactive {
		live.Store(p)
		go p.animate()
		p.render(false)
		return p
	}
	return p
}

// SetStage changes the current stage title without changing numeric progress.
func (p *Progress) SetStage(stage string) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	p.stage = strings.TrimSpace(stage)
	p.mu.Unlock()
	if !p.interactive {
		p.render(false)
	}
}

// Interactive reports whether progress is rendering as a live TTY line.
func (p *Progress) Interactive() bool {
	return p != nil && p.enabled && p.interactive
}

// Writer returns a writer that can be used for ordinary log output while this
// progress activity is active. On interactive terminals it clears the live
// progress row before writing and redraws it afterwards, so log lines do not
// leave behind duplicate progress bars.
func (p *Progress) Writer(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	if p == nil || !p.enabled || !p.interactive {
		return w
	}
	return progressWriter{progress: p, writer: w}
}

// Update sets the numeric progress and, when non-empty, the current stage.
func (p *Progress) Update(done int, stage string) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	p.done = done
	if p.total > 0 && p.done > p.total {
		p.done = p.total
	}
	if p.done < 0 {
		p.done = 0
	}
	if strings.TrimSpace(stage) != "" {
		p.stage = strings.TrimSpace(stage)
	}
	p.mu.Unlock()
	if !p.interactive {
		p.render(false)
	}
}

// Advance moves progress forward by one unit and updates the stage title.
func (p *Progress) Advance(stage string) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	p.done++
	if p.total > 0 && p.done > p.total {
		p.done = p.total
	}
	if strings.TrimSpace(stage) != "" {
		p.stage = strings.TrimSpace(stage)
	}
	p.mu.Unlock()
	if !p.interactive {
		p.render(false)
	}
}

// Complete finalizes the activity with a success line.
func (p *Progress) Complete(stage string) {
	p.finish(CheckMark, stage, false)
}

// Fail finalizes the activity with a failure line.
func (p *Progress) Fail(stage string) {
	p.finish(CrossMark, stage, true)
}

func (p *Progress) finish(mark func(*Terminal) string, stage string, failed bool) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	if p.finished {
		p.mu.Unlock()
		return
	}
	p.finished = true
	p.failed = failed
	// A failed activity keeps the bar where it got to.
	if p.total > 0 && !failed {
		p.done = p.total
	}
	if strings.TrimSpace(stage) != "" {
		p.stage = strings.TrimSpace(stage)
	}
	p.mu.Unlock()
	if p.interactive {
		close(p.stop)
		<-p.donec
		live.CompareAndSwap(p, nil)
	}
	p.renderWithMark(mark)
}

// Suspend clears the live progress row and stops it redrawing until the
// returned function is called, which redraws it. Use it around anything that
// asks the user a question: the spinner rewrites the current line every 120 ms
// ("\r\033[2K"), which erased a prompt left on that line and made a waiting
// read look like a hang (Vulnesis/cli#177). Calls nest; resuming twice is a no-op.
func (p *Progress) Suspend() (resume func()) {
	if p == nil || !p.enabled || !p.interactive {
		return func() {}
	}
	p.mu.Lock()
	p.suspended++
	p.mu.Unlock()
	p.writeMu.Lock()
	fmt.Fprint(os.Stderr, "\r\033[2K")
	p.writeMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			p.suspended--
			redraw := p.suspended == 0 && !p.finished
			p.mu.Unlock()
			if redraw {
				p.render(false)
			}
		})
	}
}

func (p *Progress) animate() {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	defer close(p.donec)
	for {
		select {
		case <-ticker.C:
			p.mu.Lock()
			p.tick++
			done := p.finished
			held := p.suspended > 0
			p.mu.Unlock()
			if done {
				return
			}
			if !held {
				p.render(false)
			}
		case <-p.stop:
			return
		}
	}
}

func (p *Progress) render(final bool) {
	p.mu.Lock()
	line := p.line(spinnerFrame(p.tick))
	p.mu.Unlock()
	p.write(line, final)
}

func (p *Progress) renderWithMark(mark func(*Terminal) string) {
	p.mu.Lock()
	line := p.line(mark(p.term))
	p.mu.Unlock()
	p.write(line, true)
}

// progressBar is the bar's width in columns.
const progressBar = 24

func (p *Progress) line(prefix string) string {
	fill := lipgloss.TerminalColor(tui.ColorBrand)
	stage := p.stage
	paintStage := func(s string) string { return Muted(p.term, s) }
	switch {
	case p.failed:
		fill = tui.ColorError
		paintStage = func(s string) string { return ErrorStyle(p.term, s) }
	case p.finished:
		fill = tui.ColorSuccess
	default:
		if p.term.HasColor() {
			prefix = Brand(p.term, prefix)
		}
	}
	line := "  " + prefix + " " + Bold(p.term, p.title)
	used := 2 + 1 + 1 + Width(p.title)
	// On a terminal the row is redrawn in place, so it must not wrap: a wrapped
	// row leaves its first half behind on every redraw. The bar gives way first,
	// then the stage.
	fit := p.interactive && p.term.Width > 0
	if p.total > 0 {
		count := fmt.Sprintf("%d of %d", p.done, p.total)
		bar := progressBar
		if fit {
			bar = min(bar, p.term.Width-1-used-4-Width(count))
		}
		if bar >= 6 {
			line += "  " + ColorBar(p.term, p.done, p.total, bar, fill)
			used += 2 + bar
		}
		line += "  " + Bold(p.term, count)
		used += 2 + Width(count)
	}
	if stage != "" && fit {
		room := p.term.Width - 1 - used - 2
		if room < 8 {
			stage = ""
		} else {
			stage = Truncate(stage, room)
		}
	}
	if stage != "" {
		line += "  " + paintStage(stage)
	}
	return line
}

func (p *Progress) write(line string, final bool) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.interactive {
		// Checked under writeMu, so a frame that was already on its way when
		// Suspend cleared the row cannot draw over what is printed next.
		if !final && p.isSuspended() {
			return
		}
		fmt.Fprint(os.Stderr, "\r\033[2K"+line)
		if final {
			fmt.Fprintln(os.Stderr)
		}
		return
	}
	fmt.Fprintln(os.Stderr, line)
}

type progressWriter struct {
	progress *Progress
	writer   io.Writer
}

func (w progressWriter) Write(b []byte) (int, error) {
	p := w.progress
	p.writeMu.Lock()
	defer p.writeMu.Unlock()

	fmt.Fprint(w.writer, "\r\033[2K")
	n, err := w.writer.Write(b)
	if err != nil {
		return n, err
	}
	if !p.isFinished() && !p.isSuspended() {
		if len(b) == 0 || b[len(b)-1] != '\n' {
			fmt.Fprintln(w.writer)
		}
		fmt.Fprint(w.writer, "\r\033[2K"+p.currentLine())
	}
	return n, nil
}

func (p *Progress) isFinished() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.finished
}

func (p *Progress) isSuspended() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.suspended > 0
}

func (p *Progress) currentLine() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.line(spinnerFrame(p.tick))
}

func spinnerFrame(i int) string {
	if os.Getenv("TERM") == "dumb" {
		frames := [...]string{"-", "\\", "|", "/"}
		return frames[i%len(frames)]
	}
	frames := [...]string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	return frames[i%len(frames)]
}
