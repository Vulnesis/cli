package tui

import "github.com/charmbracelet/lipgloss"

// The palette is the Vulnesis one (the Keleustes colours). Every colour has a
// value for a dark terminal and a darker one that keeps 4.5:1 on a light
// terminal; lipgloss picks between them from the terminal's background.
// Exported for use by other packages (e.g., internal/display).
var (
	ColorCritical = lipgloss.AdaptiveColor{Light: "#B3121E", Dark: "#FF6B73"}
	ColorHigh     = lipgloss.AdaptiveColor{Light: "#B35F00", Dark: "#FF8A00"}
	ColorMedium   = lipgloss.AdaptiveColor{Light: "#7A5C00", Dark: "#D9B53F"}
	ColorLow      = lipgloss.AdaptiveColor{Light: "#1769D1", Dark: "#2188FF"}
	ColorInfo     = lipgloss.AdaptiveColor{Light: "#4F5D6D", Dark: "#8E9BAC"}
	ColorSuccess  = lipgloss.AdaptiveColor{Light: "#08734C", Dark: "#2BE39B"}
	ColorError    = lipgloss.AdaptiveColor{Light: "#B3121E", Dark: "#FF6B73"}
	ColorMalware  = lipgloss.AdaptiveColor{Light: "#6B4FD8", Dark: "#9D7CFF"}
	ColorMuted    = lipgloss.AdaptiveColor{Light: "#4F5D6D", Dark: "#8E9BAC"}
	// ColorAccent is links, paths and anything that opens.
	ColorAccent = lipgloss.AdaptiveColor{Light: "#076D7C", Dark: "#11D9F2"}
	ColorTeal   = ColorAccent
	// ColorBrand is the Vulnesis gold: the banner, section labels, progress.
	ColorBrand = lipgloss.AdaptiveColor{Light: "#8A5300", Dark: "#FFC400"}
	// ColorOnFill is text on a severity fill, which is light on a dark
	// terminal and dark on a light one.
	ColorOnFill = lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#05080D"}
	ColorWhite  = lipgloss.Color("#FFFFFF")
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
	colorWhite    = ColorWhite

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
