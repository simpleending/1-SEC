package modelfile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func read(t *testing.T, name string, data []byte) Report {
	t.Helper()
	return Read(bytes.NewReader(data), int64(len(data)), name, FileLimits)
}

func want(t *testing.T, r Report, verdict string, words ...string) {
	t.Helper()
	text := fmt.Sprint(r.Findings)
	for _, word := range words {
		if !strings.Contains(text, word) {
			t.Errorf("%s: %q is not in %s", r.File, word, text)
		}
	}
	if r.Verdict != verdict {
		t.Errorf("%s (%s): %s, want %s: %s", r.File, r.Format, r.Verdict, verdict, text)
	}
}

func pickles(t *testing.T) map[string][]byte { return samples(t, "testdata/pickles.json") }

func samples(t *testing.T, file string) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var texts map[string]string
	if err := json.Unmarshal(raw, &texts); err != nil {
		t.Fatal(err)
	}
	all := map[string][]byte{}
	for name, text := range texts {
		if all[name], err = base64.StdEncoding.DecodeString(text); err != nil {
			t.Fatal(err)
		}
	}
	return all
}

// Every protocol of Python, written by Python.
func TestPicklesWrittenByPython(t *testing.T) {
	all := pickles(t)
	if len(all) < 100 {
		t.Fatal(len(all))
	}
	for name, data := range all {
		group, _, _ := strings.Cut(name, "/")
		verdict := map[string]string{"harmful": Harmful, "harmless": Clean, "unknown": Look}[group]
		file := "model.pkl"
		if strings.Contains(name, "npy") {
			file = "model.npy"
		}
		r := read(t, file, data)
		r.File = name
		want(t, r, verdict)
		if group == "unknown" {
			want(t, r, Look, "shop.models.Net")
		}
		// The name must not matter.
		r = read(t, "download", data)
		r.File = name + " without a name"
		want(t, r, verdict)
	}
}
