package cmd

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/auth"
)

var noBanner bool

// The banner is drawn in half blocks, so one character cell holds two square
// pixels. bannerMark is the Vulnesis mark: six squares stepping into a V, on
// the logo's own grid. bannerWord is the wordmark, and bannerPixel is the one
// square that sits off the top right of its final s.
var bannerMark = []string{
	`         ▄`,
	`▄      ██ `,
	` ██  ██   `,
	`   ██     `,
}

var bannerWord = []string{
	`                                  `,
	`█   █ ▄  ▄ █ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▀ ▄▄▄▄`,
	`▀▄ ▄▀ █  █ █ █  █ █▄▄█ █▄▄▄ █ █▄▄▄`,
	` ▀▄▀  █▄▄█ █ █  █ █▄▄▄ ▄▄▄█ █ ▄▄▄█`,
}

const (
	bannerPixel    = "▀"
	bannerPixelRow = 1
	// bannerFullWidth is the narrowest terminal that takes the mark and the
	// wordmark side by side. A narrower one gets the mark and a text line.
	bannerFullWidth = 50
)

func init() {
	rootCmd.PersistentFlags().BoolVar(&noBanner, "no-banner", false, "Suppress the Vulnesis startup banner")
}

// bannerStatus is the one line under the banner.
type bannerStatus struct {
	Version  string
	SignedIn bool
	Firewall []string // display names of the configured ecosystems
}

func (s bannerStatus) account() string {
	if s.SignedIn {
		return "signed in"
	}
	return "community"
}

func (s bannerStatus) firewall() string {
	if len(s.Firewall) == 0 {
		return "package firewall off"
	}
	return "package firewall: " + strings.Join(s.Firewall, ", ")
}

func (s bannerStatus) version() string {
	return "v" + strings.TrimPrefix(s.Version, "v")
}

// bannerUnicode reports whether the terminal can be trusted to draw block
// characters. Without them the banner is one plain line.
func bannerUnicode() bool {
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(name); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

// bannerLines renders the banner for a terminal of the given width:
//   - no Unicode: one plain line, no art
//   - narrower than bannerFullWidth: the mark with the name beside it
//   - otherwise: the mark and the wordmark, then the status line
//
// Colour comes from t, so a terminal without colour gets the same shapes.
func bannerLines(t *display.Terminal, width int, unicode bool, s bannerStatus) []string {
	if !unicode {
		return []string{fmt.Sprintf("  vulnesis %s (%s)", strings.TrimPrefix(s.Version, "v"), s.account())}
	}
	if width < bannerFullWidth {
		lines := make([]string, len(bannerMark))
		for i, row := range bannerMark {
			lines[i] = "  " + display.Brand(t, row)
		}
		lines[2] += "   " + display.Bold(t, "vulnesis") + " " + display.Muted(t, s.version())
		lines[3] += "   " + display.Muted(t, s.account())
		return lines
	}
	lines := make([]string, 0, len(bannerMark)+2)
	for i, row := range bannerMark {
		line := "  " + display.Brand(t, row) + "   " + display.Bold(t, bannerWord[i])
		if i == bannerPixelRow {
			line += display.Brand(t, bannerPixel)
		}
		lines = append(lines, line)
	}
	lines = append(lines, "",
		"  "+display.Bold(t, s.version())+" "+display.Muted(t, "· "+s.account()+" · "+s.firewall()))
	return lines
}

// bannerHidden reports whether this run prints no banner.
func bannerHidden() bool {
	return noBanner || silent || AgentHookActive() || os.Getenv("CI") == "true" || os.Getenv("DO_NOT_TRACK") == "1"
}

func printBanner(cmd *cobra.Command) {
	if bannerHidden() {
		return
	}

	dc := display.FromCommand(cmd)
	if dc == nil || dc.Term == nil {
		return
	}
	t := dc.Term

	status := bannerStatus{Version: version, SignedIn: auth.CredentialSource() != "none"}
	if home, err := os.UserHomeDir(); err == nil {
		for _, e := range groupEcosystems(home, auth.PackageFirewallMachine()).Configured {
			status.Firewall = append(status.Firewall, e.Ecosystem.DisplayName)
		}
	}

	for _, line := range bannerLines(t, t.Width, bannerUnicode(), status) {
		fmt.Fprintln(os.Stderr, line)
	}
	fmt.Fprintln(os.Stderr)
}
