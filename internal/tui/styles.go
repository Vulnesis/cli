package tui

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/vulnesis/cli/internal/palette"
)

// Exported for use by other packages (e.g., internal/display). The values, and
// what each colour means, are in internal/palette.
var (
	ColorCritical = palette.Critical
	ColorHigh     = palette.High
	ColorMedium   = palette.Medium
	ColorLow      = palette.Low
	ColorInfo     = palette.Info
	ColorSuccess  = palette.Success
	ColorError    = palette.Error
	ColorMalware  = palette.Malware
	ColorMuted    = palette.Muted
	ColorAccent   = palette.Accent
	ColorTeal     = palette.Teal
	ColorBrand    = palette.Brand
	ColorOnFill   = palette.OnFill
	ColorWhite    = lipgloss.Color("#FFFFFF")
)

var (
	// Aliases for internal use
	colorCritical = ColorCritical
	colorHigh     = ColorHigh
	colorMedium   = ColorMedium
	colorLow      = ColorLow
	colorInfo     = ColorInfo
	colorError    = ColorError
	colorMuted    = ColorMuted
	colorAccent   = ColorAccent

	// Selected-row highlight (used by triage + resolve views)
	lipglossSelectedStyle = lipgloss.NewStyle().Bold(true).Background(lipgloss.AdaptiveColor{Light: "#EAEEF4", Dark: "#101824"})

	// Severity badge styles
	styleCritical = lipgloss.NewStyle().Foreground(ColorOnFill).Background(colorCritical).Bold(true).Padding(0, 1)
	styleHigh     = lipgloss.NewStyle().Foreground(ColorOnFill).Background(colorHigh).Bold(true).Padding(0, 1)
	styleMedium   = lipgloss.NewStyle().Foreground(ColorOnFill).Background(colorMedium).Bold(true).Padding(0, 1)
	styleLow      = lipgloss.NewStyle().Foreground(ColorOnFill).Background(colorLow).Padding(0, 1)
	styleUnknown  = lipgloss.NewStyle().Foreground(ColorOnFill).Background(colorInfo).Padding(0, 1)

	// Layout
	styleSummaryBar = lipgloss.NewStyle().
			Bold(true).
			Padding(0, 1).
			MarginBottom(1)

	styleStatusBar = lipgloss.NewStyle().
			Foreground(colorMuted).
			Padding(0, 1)

	styleDetailHeader = lipgloss.NewStyle().
				Bold(true).
				Foreground(colorAccent).
				MarginBottom(1)

	styleTabActive = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent).
			Underline(true)

	styleTabInactive = lipgloss.NewStyle().
				Foreground(colorMuted)

	styleDetailContent = lipgloss.NewStyle().
				Padding(0, 1)

	styleHelp = lipgloss.NewStyle().
			Foreground(colorMuted).
			Padding(0, 1)
)

// SeverityStyle returns the lipgloss style for a severity level.
func SeverityStyle(severity string) lipgloss.Style {
	switch severity {
	case "critical":
		return styleCritical
	case "high":
		return styleHigh
	case "medium":
		return styleMedium
	case "low":
		return styleLow
	default:
		return styleUnknown
	}
}

// SeverityColor returns the color for a severity level.
func SeverityColor(severity string) lipgloss.TerminalColor {
	switch severity {
	case "critical":
		return colorCritical
	case "high":
		return colorHigh
	case "medium":
		return colorMedium
	case "low":
		return colorLow
	default:
		return colorInfo
	}
}
