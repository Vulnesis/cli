package tui

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestSeverityStyle_KnownSeverities(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		_ = SeverityStyle(sev)
	}
}

func TestSeverityStyle_Unknown(t *testing.T) {
	_ = SeverityStyle("unknown")
	_ = SeverityStyle("")
}

func TestSeverityColor_KnownSeverities(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		c := SeverityColor(sev)
		if c == nil {
			t.Errorf("expected non-empty color for %q", sev)
		}
	}

	c := SeverityColor("unknown")
	if c == nil {
		t.Error("expected non-empty color for unknown")
	}
	if c != colorInfo {
		t.Errorf("expected info color for unknown, got %v", c)
	}
}

func TestColors_Exported(t *testing.T) {
	colors := []lipgloss.AdaptiveColor{
		ColorCritical,
		ColorHigh,
		ColorMedium,
		ColorLow,
		ColorInfo,
		ColorSuccess,
		ColorError,
		ColorMalware,
		ColorMuted,
		ColorAccent,
		ColorTeal,
		ColorBrand,
		ColorOnFill,
	}
	for _, c := range colors {
		if c.Light == "" || c.Dark == "" {
			t.Error("expected a light and a dark value for every exported color")
		}
	}
}
