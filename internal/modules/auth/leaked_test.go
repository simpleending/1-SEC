package auth

import (
	"context"
	"crypto/sha1"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func sha(password string) string { return fmt.Sprintf("%X", sha1.Sum([]byte(password))) }

func TestLeakedPasswordFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	var hashes []string
	for i := range 5000 {
		hashes = append(hashes, sha(fmt.Sprint("password", i)))
	}
	slices.Sort(hashes)
	for _, end := range []string{"\r\n", "\n"} {
		lines := make([]string, len(hashes))
		for i, h := range hashes {
			lines[i] = fmt.Sprintf("%s:%d", h, i+1)
		}
		text := strings.Join(lines, end)
		if end == "\n" {
			text += end
		}
		l, err := NewLeakedPasswords(map[string]any{"leaked_passwords": map[string]any{"hash_file": write("list", text)}})
		if err != nil {
			t.Fatal(err)
		}
		for i, h := range hashes {
			if a, err := l.Check(t.Context(), strings.ToLower(h)); err != nil || a.Answer != "found" || a.Seen != i+1 || a.Source != "file" {
				t.Fatalf("%d: %+v %v", i, a, err)
			}
		}
		for i := range 500 {
			if a, _ := l.Check(t.Context(), sha(fmt.Sprint("a long and rare sentence ", i))); a.Answer != "not_found" {
				t.Fatalf("%+v", a)
			}
		}
		for _, edge := range []string{strings.Repeat("0", 40), strings.Repeat("F", 40)} {
			if a, _ := l.Check(t.Context(), edge); a.Answer != "not_found" {
				t.Errorf("%+v", a)
			}
		}
		if a, err := l.Check(t.Context(), strings.Repeat("A", 32)); err != nil || a.Answer != "unknown" || a.Reason == "" {
			t.Errorf("the other kind of hash: %+v %v", a, err)
		}
		if _, err := l.Check(t.Context(), "hunter2"); err != ErrNotAHash || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("a password was taken: %v", err)
		}
		if s := l.status(); s.Found != 5000 || s.NotFound != 502 || s.Unknown != 1 {
			t.Errorf("%+v", s)
		}
		if err := os.Remove(filepath.Join(dir, "list")); err != nil {
			t.Fatal(err)
		}
		if a, err := l.Check(t.Context(), hashes[0]); err != nil || a.Answer != "unknown" {
			t.Errorf("a missing file: %+v %v", a, err)
		}
	}

	slices.Reverse(hashes)
	for name, block := range map[string]any{
		"no block": "x", "unknown": map[string]any{"file": "x"}, "no bool": map[string]any{"online": "yes"}, "no path": map[string]any{"hash_file": ""},
		"no file":    map[string]any{"hash_file": filepath.Join(dir, "none")},
		"not sorted": map[string]any{"hash_file": write("reverse", strings.Join(hashes, "\n"))},
		"clear text": map[string]any{"hash_file": write("words", "password\n123456\n")},
		"empty":      map[string]any{"hash_file": write("empty", "")},
		"two kinds":  map[string]any{"hash_file": write("two", strings.Repeat("0", 40)+":1\n"+strings.Repeat("1", 32)+":1\n")},
		"long lines": map[string]any{"hash_file": write("long", strings.Repeat("0", 5000))},
	} {
		if _, err := NewLeakedPasswords(map[string]any{"leaked_passwords": block}); err == nil || !strings.Contains(err.Error(), "leaked_passwords") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if l, err := NewLeakedPasswords(map[string]any{"leaked_passwords": map[string]any{"online": false}}); l != nil || err != nil {
		t.Error("the check is on although nothing is set")
	}
}

func TestLeakedPasswordOnline(t *testing.T) {
	known, padded := sha("password"), sha("padding")
	status, body := 200, ""
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RequestURI())
		if r.Header.Get("Add-Padding") != "true" {
			t.Error("no padding was asked for")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer server.Close()
	l, err := NewLeakedPasswords(map[string]any{"leaked_passwords": map[string]any{"online": true}})
	if err != nil {
		t.Fatal(err)
	}
	l.ranges = server.URL + "/range/"
	other := strings.Repeat("0", 35) + ":4\r\n"
	for name, tc := range map[string]struct {
		hash, body string
		status     int
		want       string
	}{
		"found":          {known, other + known[5:] + ":99", 200, "found"},
		"not found":      {known, other, 200, "not_found"},
		"padding":        {padded, other + padded[5:] + ":0", 200, "not_found"},
		"busy":           {known, other, 429, "unknown"},
		"a login page":   {known, "<html>", 200, "unknown"},
		"empty":          {known, "", 200, "unknown"},
		"endless":        {known, strings.Repeat(other, 60000), 200, "unknown"},
		"ntlm not found": {strings.Repeat("A", 32), strings.Repeat("0", 27) + ":4", 200, "not_found"},
	} {
		asked, status, body = nil, tc.status, tc.body
		a, err := l.Check(context.Background(), tc.hash)
		if err != nil || a.Answer != tc.want {
			t.Errorf("%s: %+v %v", name, a, err)
		}
		want := "/range/" + tc.hash[:5]
		if len(tc.hash) == 32 {
			want += "?mode=ntlm"
		}
		if len(asked) != 1 || asked[0] != want {
			t.Errorf("%s: more than five characters left this computer: %q", name, asked)
		}
	}
}
