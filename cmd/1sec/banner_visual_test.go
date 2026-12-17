package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestBannerRowsUseDeterministicASCIICells(t *testing.T) {
	plain := renderBanner(80, false)
	styled := renderBanner(80, true)
	sgr := regexp.MustCompile("\x1b\\[[0-9;]+m")
	if sgr.ReplaceAllString(styled, "") != plain || !strings.Contains(styled, "\x1b[36m") {
		t.Fatal("color changed displayed banner columns or omitted the frame accent")
	}
	lines := strings.Split(strings.Trim(plain, "\n"), "\n")
	if len(lines) < 8 || !strings.Contains(plain, "ALL-IN-ONE CYBER DEFENSE PLATFORM") {
		t.Fatal("framed banner lost its wordmark or tagline")
	}
	for i, line := range lines {
		if len(line) != bannerWidth {
			t.Fatalf("row %d = %d cells, want %d", i, len(line), bannerWidth)
		}
		for _, ch := range line {
			if ch < ' ' || ch > '~' {
				t.Fatalf("row %d contains a non-ASCII cell", i)
			}
		}
		want := byte('|')
		if i == 0 || i == len(lines)-1 {
			want = '+'
		}
		if line[len(bannerIndent)] != want || line[bannerWidth-1] != want {
			t.Fatalf("row %d left/right rails are not aligned", i)
		}
	}
}

func TestBannerFallsBackBeforeTerminalWrap(t *testing.T) {
	for _, cols := range []int{1, 4, 20, 32, 63, 64} {
		text := renderBanner(cols, true)
		if strings.Contains(text, "\x1b") || strings.Contains(text, "|") {
			t.Fatalf("width %d should use only the plain fallback", cols)
		}
		for _, line := range strings.Split(text, "\n") {
			if len(line) >= cols {
				t.Fatalf("width %d fallback reached the wrapping column", cols)
			}
		}
	}
	if !strings.Contains(renderBanner(32, false), "1-SEC") ||
		!strings.Contains(renderBanner(32, false), "CYBER DEFENSE PLATFORM") ||
		!strings.Contains(renderBanner(65, false), "|") {
		t.Fatal("compact identity or full-width boundary is missing")
	}
}

func TestUsageBufferStaysPlainWithAllCommandSections(t *testing.T) {
	var output bytes.Buffer
	printUsage(&output)
	text := output.String()
	for _, section := range []string{"ALL-IN-ONE CYBER DEFENSE PLATFORM", "USAGE", "COMMANDS", "GLOBAL FLAGS",
		"ENVIRONMENT VARIABLES", "EXAMPLES", "1sec setup --plan", "1sec doctor --plan"} {
		if !strings.Contains(text, section) {
			t.Errorf("plain usage lost %q", section)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Fatal("plain usage writer received terminal color instructions")
	}
}
