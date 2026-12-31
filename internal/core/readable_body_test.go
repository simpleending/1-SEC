package core

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestReadableBody(t *testing.T) {
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write([]byte("q=1' or 1=1--"))
	_ = w.Close()
	widened := []rune{}
	for _, b := range packed.Bytes() {
		widened = append(widened, rune(b))
	}
	noise := strings.Repeat("\x00\x01\x02ab'--\xff", 40)
	for name, c := range map[string]struct{ in, want string }{
		"plain text":           {"name=Zoë&note=tab\there", "name=Zoë&note=tab\there"},
		"other scripts":        {strings.Repeat("ordinary текст 日本語 ", 9), strings.Repeat("ordinary текст 日本語 ", 9)},
		"compressed":           {packed.String(), "q=1' or 1=1--"},
		"compressed, as text":  {string(widened), "q=1' or 1=1--"},
		"broken compression":   {"\x1f\x8b\x08 nothing", "\x1f\x8b\x08 nothing"},
		"noise":                {noise, ""},
		"an attack in a noise": {noise + "; cat /etc/passwd\x00" + noise, "; cat /etc/passwd\n"},
	} {
		if got := ReadableBody(c.in); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestWithoutReportedNumbers(t *testing.T) {
	for in, want := range map[string]string{
		`{"version":"127.0.6533.73","n":1}`:    `{"","n":1}`,
		`{\"prodversion\":\"10.0.20348.2\"}`:   `{\"prod\"}`,
		`app.js?ver=10.20.0.17-release&x=1`:    `app.js?&x=1`,
		`{"server_ip":"127.0.0.1:8888","a":1}`: `{"server","a":1}`,
		`url=http://127.0.0.1/admin`:           `url=http://127.0.0.1/admin`,
		`{"target":"127.0.0.1"}`:               `{"target":"127.0.0.1"}`,
	} {
		if got := WithoutReportedNumbers(in); got != want {
			t.Errorf("%s became %s", in, got)
		}
	}
}
