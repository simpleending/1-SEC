package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestHistoryHelpDisclosesExpiryWriting(t *testing.T) {
	var output bytes.Buffer
	plain := func(s string) string { return s }
	if !renderCommandHelp("correlator", func(format string, args ...any) (int, error) {
		return fmt.Fprintf(&output, format, args...)
	}, plain, plain) {
		t.Fatal("correlator help missing")
	}
	for _, expected := range []string{
		"1sec correlator history show <private-directory>",
		"When show observes an expired checkpoint, it attempts to replace the summary",
		"with a content-free local expiry marker. No background deletion.",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("CLI/console help is missing disclosure %q", expected)
		}
	}
}
