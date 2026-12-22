// Package palette holds the Vulnesis terminal colours (the Keleustes ones).
// It imports nothing of ours, so every package that prints can use it.
//
// Every colour has a value for a dark terminal and a darker one that keeps
// 4.5:1 on a light terminal; lipgloss picks between them from the terminal's
// background.
package palette

import "github.com/charmbracelet/lipgloss"

var (
	Critical = lipgloss.AdaptiveColor{Light: "#B3121E", Dark: "#FF6B73"}
	High     = lipgloss.AdaptiveColor{Light: "#B35F00", Dark: "#FF8A00"}
	Medium   = lipgloss.AdaptiveColor{Light: "#7A5C00", Dark: "#D9B53F"}
	Low      = lipgloss.AdaptiveColor{Light: "#1769D1", Dark: "#2188FF"}
	Info     = lipgloss.AdaptiveColor{Light: "#4F5D6D", Dark: "#8E9BAC"}
	Success  = lipgloss.AdaptiveColor{Light: "#08734C", Dark: "#2BE39B"}
	Error    = lipgloss.AdaptiveColor{Light: "#B3121E", Dark: "#FF6B73"}
	Malware  = lipgloss.AdaptiveColor{Light: "#6B4FD8", Dark: "#9D7CFF"}
	Muted    = lipgloss.AdaptiveColor{Light: "#4F5D6D", Dark: "#8E9BAC"}
	Accent   = lipgloss.AdaptiveColor{Light: "#076D7C", Dark: "#11D9F2"}
	Brand    = lipgloss.AdaptiveColor{Light: "#8A5300", Dark: "#FFC400"}
	OnFill   = lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#05080D"}
	// Teal is the older name for Accent: links, paths and anything that opens.
	Teal = Accent
)
