package cmd

import "testing"

func TestBannerArtIsAlignedAndFitsTerminal(t *testing.T) {
	if len(bannerArt) == 0 {
		t.Fatal("banner art is empty")
	}
	width := len(bannerArt[0])
	if width+1 > 80 {
		t.Errorf("banner is %d columns with its indent, want at most 80", width+1)
	}
	for i, line := range bannerArt {
		if len(line) != width {
			t.Errorf("row %d is %d columns, want %d", i, len(line), width)
		}
	}
}
