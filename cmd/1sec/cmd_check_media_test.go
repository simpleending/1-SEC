package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMedia(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.gif")
	mark := `<x:xmpmeta><rdf:Description Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/></x:xmpmeta>`
	for text, want := range map[string]string{"GIF89a": "No mark does not mean", "GIF89a" + mark: "XMP text, which anybody can write"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		o, err := checkMedia(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out, js bytes.Buffer
		writeMediaOrigin(&out, o, false)
		writeMediaOrigin(&js, o, true)
		if !strings.Contains(out.String(), want) || !json.Valid(js.Bytes()) {
			t.Errorf("%s %s", &out, &js)
		}
	}
	for _, wrong := range []string{t.TempDir(), filepath.Join(t.TempDir(), "none")} {
		if _, err := checkMedia(wrong, nil); err == nil {
			t.Errorf("%s was read", wrong)
		}
	}
	if _, err := checkMedia(path, map[string]any{"content_credentials": "x"}); err == nil {
		t.Error("a wrong setting was accepted")
	}
}
