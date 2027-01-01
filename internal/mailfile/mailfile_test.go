package mailfile

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func lines(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

const letter = `Delivered-To: anna@harborline.example
Received: from a.example by mx.harborline.example with ESMTP
Authentication-Results: mx.harborline.example;
	spf=pass smtp.mailfrom=shop.example;
	dmarc=pass header.from=shop.example
From: =?utf-8?B?TcO8bGxlcg==?= <orders@shop.example>
To: Anna <anna@harborline.example>
Subject: =?iso-8859-1?Q?Rechnung_f=FCr_Mai?=
Message-ID: <1@shop.example>
In-Reply-To: <0@harborline.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: multipart/alternative; boundary=inner

--inner
Content-Type: text/plain; charset=windows-1252
Content-Transfer-Encoding: quoted-printable

Die Rechnung =FCber 12 =80 finden Sie im Anhang. Eine sehr lange Zeile, die=
 weitergeht.
--inner
Content-Type: text/html; charset=utf-8

<html><head><style>p { color: red }</style><title>x</title></head><body><!-- <a href="https://hidden.example"> -->
<p>Bitte <b>zahlen</b> &amp; <a href="HTTPS://pay.shop.example/i?a=1&amp;b=2">www.bank.example</a></p>
<script>var a = "<a href='https://script.example'>";</script><form action='https://form.example/x'></form></body></html>
--inner--
--outer
Content-Type: application/pdf; name="Rechnung.pdf"
Content-Disposition: attachment; filename="Rechnung.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK
--outer--
`

func TestParse(t *testing.T) {
	m, err := Parse(lines(letter))
	if err != nil || len(m.Gaps) != 0 {
		t.Fatal(err, m)
	}
	d := m.Event.Details
	for key, want := range map[string]any{
		"sender": "Müller <orders@shop.example>", "sender_domain": "shop.example", "recipient": "anna@harborline.example",
		"subject": "Rechnung für Mai", "message_id": "<1@shop.example>", "in_reply_to": "<0@harborline.example>", "mail_source": "file",
	} {
		if d[key] != want {
			t.Errorf("%s: %q", key, d[key])
		}
	}
	body := d["body"].(string)
	for _, want := range []string{"Rechnung über 12 € finden", "die weitergeht", "Bitte zahlen & ", "https://pay.shop.example/i?a=1&b=2", "www.bank.example", "https://form.example/x"} {
		if !strings.Contains(body, want) {
			t.Errorf("the text lacks %q: %q", want, body)
		}
	}
	for _, wrong := range []string{"hidden.example", "script.example", "color"} {
		if strings.Contains(body, wrong) {
			t.Errorf("the text has %q", wrong)
		}
	}
	file := d["attachment_details"].([]any)[0].(map[string]any)
	if d["attachments"].([]any)[0] != "Rechnung.pdf" || file["size"] != 9 || file["type"] != "application/pdf" {
		t.Errorf("attachment: %v", file)
	}
	if m.Event.Summary != "mail read from a file" {
		t.Errorf("the summary is shown in logs: %q", m.Event.Summary)
	}
}

// Broken mail is shown by mail programs all the same.
func TestParseBrokenMail(t *testing.T) {
	for name, tc := range map[string]struct{ raw, key, want string }{
		"no end of header":       {"From: a@b.example\nSubject: Hi", "subject", "Hi"},
		"junk in the header":     {"From: a@b.example\nnonsense\nSubject: Hi\n\nx", "subject", "Hi"},
		"no quotes":              {"From: a@b.example\nContent-Type: multipart/mixed; boundary=a b=c\n\n--a\n\nhello\n--a--", "body", "hello"},
		"wrong type":             {"From: a@b.example\nContent-Type: text/html; =;;\n\n<p>hello", "body", "hello"},
		"no last boundary":       {"From: a@b.example\nContent-Type: multipart/mixed; boundary=a\n\n--a\n\nhello", "body", "hello"},
		"dirty base64":           {"From: a@b.example\nContent-Transfer-Encoding: base64\n\n!aGVs*\nbG8", "body", "hello"},
		"wrong quoted printable": {"From: a@b.example\nContent-Transfer-Encoding: quoted-printable\n\na=ZZ h=65llo=", "body", "a=ZZ hello="},
		"split words":            {"From: a@b.example\nContent-Type: text/plain; charset=utf-8\n\npass\u200bword", "body", "password"},
		"two addresses":          {"From: \"ceo@bank.example\" <x@evil.example>\n\nx", "sender_domain", "evil.example"},
		"broken address":         {"From: Bank <<ceo@bank.example> x@evil.example\n\nx", "sender_domain", "evil.example"},
		"UTF-16":                 {"From: a@b.example\nContent-Type: text/plain; charset=utf-16\nContent-Transfer-Encoding: base64\n\n//5oAGkA", "body", "hi"},
		"Cyrillic":               {"From: a@b.example\nContent-Type: text/plain; charset=windows-1251\nContent-Transfer-Encoding: base64\n\nz/Do4uXy", "body", "Привет"},
		"forwarded as a file":    {"From: a@b.example\nContent-Type: message/rfc822\n\nFrom: c@d.example\nSubject: x\n\ninner", "body", "inner"},
		"text behind a quote":    {"From: a@b.example\nContent-Type: text/html\n\n<a title=\"x href=https://b.example>link</a> end", "body", "https://b.example link end"},
		"less than":              {"From: a@b.example\nContent-Type: text/html\n\n1 < 2", "body", "1 < 2"},
	} {
		m, err := Parse([]byte(tc.raw))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := m.Event.Details[tc.key]; got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for name, raw := range map[string]string{"empty": "", "picture": "\x89PNG\r\n\x1a\n", "text": "hello\n\nworld", "Outlook": "\xd0\xcf\x11\xe0\xa1\xb1"} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s was read as mail", name)
		}
	}
}

func TestLimits(t *testing.T) {
	nested := "From: a@b.example\n"
	for i := range 9 {
		nested += fmt.Sprintf("Content-Type: multipart/mixed; boundary=b%d\n\n--b%d\n", i, i)
	}
	for name, raw := range map[string]string{
		"deep":             nested + "\nx",
		"many parts":       "From: a@b.example\nContent-Type: multipart/mixed; boundary=b\n\n" + strings.Repeat("--b\n\nx\n", 500),
		"long header":      "From: a@b.example\nX: " + strings.Repeat("a", 300<<10) + "\n\nx",
		"long text":        "From: a@b.example\n\n" + strings.Repeat("word ", 50<<10),
		"long page":        "From: a@b.example\nContent-Type: text/html\n\n" + strings.Repeat("<b>", 1<<20),
		"large":            "From: a@b.example\n\n" + strings.Repeat("a", MaxMessage),
		"unknown letters":  "From: a@b.example\nContent-Type: text/plain; charset=gb18030\n\nabc \xc4\xe3",
		"without boundary": "From: a@b.example\nContent-Type: multipart/mixed\n\nx",
	} {
		start := time.Now()
		m, err := Parse([]byte(raw))
		if err != nil || len(m.Gaps) == 0 || m.Event.Details["mail_incomplete"] != true {
			t.Errorf("%s: the gap is not told: %v %v", name, m, err)
			continue
		}
		if data, err := m.Event.Marshal(); err != nil || len(data) > 900<<10 {
			t.Errorf("%s: the event has %d bytes: %v", name, len(data), err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
	// A long plain text must not hide what the page says.
	both := "From: a@b.example\nContent-Type: multipart/alternative; boundary=b\n\n--b\n\n" + strings.Repeat("filler ", 50<<10) +
		"\n--b\nContent-Type: text/html\n\n<a href=https://evil.example/x>go</a>\n--b--"
	if m, _ := Parse([]byte(both)); !strings.Contains(m.Event.Details["body"].(string), "https://evil.example/x") {
		t.Error("the link behind a long text was lost")
	}
	// Markup made to be slow.
	for _, piece := range []string{`<a "`, `<a ">"`, "<title>", "<!--", "<script ", "&#", "</a", "<style>"} {
		start := time.Now()
		htmlText(strings.Repeat(piece, maxHTML/len(piece)) + ">")
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%q took %v", piece, d)
		}
	}
}

func TestWalk(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	one := "From: a@b.example\nSubject: %s\n\nx\n"
	put("box/new/1700000000.M1.host", fmt.Sprintf(one, "new"))
	put("box/cur/1700000001.M2.host;2,S", fmt.Sprintf(one, "cur"))
	put("box/tmp/1700000002.M3.host", fmt.Sprintf(one, "tmp"))
	put("box/cur/.hidden", "x")
	put("box/dovecot.index", "x")
	put("a/one.EML", fmt.Sprintf(one, "eml"))
	put("a/readme.txt", fmt.Sprintf(one, "txt"))
	put("a/old.mbox", "From a@b.example Mon Jan  1 00:00:00 2027\n"+fmt.Sprintf(one, "m1")+"From here on, this is text.\n>From quoted\n\nFrom b@b.example Mon\n"+fmt.Sprintf(one, "m2")+"\nFrom c@b.example Mon\nno mail\n")
	before := listing(t, dir)
	got := map[string]int{}
	failed := 0
	if err := Walk(dir, func(r Result) bool {
		if r.Err != nil {
			failed++
			return true
		}
		got[r.Message.Event.Details["subject"].(string)] = r.Number
		if r.Number == 1 && !strings.Contains(r.Message.Event.Details["body"].(string), "this is text.\nFrom quoted") {
			t.Errorf("MBOX text: %q", r.Message.Event.Details["body"])
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "map[cur:0 eml:0 m1:1 m2:2 new:0]" || failed != 1 {
		t.Errorf("read %v, failed %d", got, failed)
	}
	if after := listing(t, dir); after != before {
		t.Errorf("the folder changed:\n%s\n%s", before, after)
	}
	n := 0
	_ = Walk(dir, func(Result) bool { n++; return false })
	if n != 1 {
		t.Errorf("did not stop: %d", n)
	}
	if err := Walk(filepath.Join(dir, "none"), nil); err == nil {
		t.Error("a missing folder is no error")
	}
}

func listing(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			fmt.Fprintln(&out, path, info.Size(), info.ModTime())
		}
		return nil
	})
	return out.String()
}

func FuzzParse(f *testing.F) {
	f.Add(lines(letter))
	f.Add([]byte("From: =?x?B?" + base64.StdEncoding.EncodeToString([]byte("a")) + "?= <a@b>\nContent-Type: text/html\n\n<a href='http:\\\\x'>"))
	f.Add([]byte("From x\nFrom: a@b.example\n\n>From\n\nFrom y\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		d := m.Event.Details
		if len(d["body"].(string)) > 2*maxText+8 || len(d["headers"].(string)) > maxHeaders || len(d["sender"].(string)) > maxShortField+8 {
			t.Errorf("over a limit")
		}
		if _, err := m.Event.Marshal(); err != nil {
			t.Error(err)
		}
	})
}

func TestAttachedFilesAreLookedInto(t *testing.T) {
	m, err := Parse([]byte("From: a@b.example\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/html; name=a.html\nContent-Disposition: attachment; filename=a.html\n\n<input type=password>\n--x\nContent-Type: application/zip; name=b.zip\n\nPK\x03\x04 broken\n--x--\n"))
	if err != nil {
		t.Fatal(err)
	}
	files := m.Event.Details["attachment_details"].([]any)
	if got := fmt.Sprint(files[0].(map[string]any)["findings"], files[1].(map[string]any)["findings"], m.Gaps); got != "[page_asks_password] [not_looked_into] [a file could not be looked into completely]" {
		t.Error(got)
	}
}

func TestAttachedPictureSaysItsOrigin(t *testing.T) {
	mark := `GIF89a<x:xmpmeta><rdf:Description Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/></x:xmpmeta>`
	m, err := Parse([]byte("From: a@b.example\nContent-Type: image/gif; name=a.gif\nContent-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString([]byte(mark))))
	if err != nil {
		t.Fatal(err)
	}
	if file := m.Event.Details["attachment_details"].([]any)[0].(map[string]any); file["ai_made"] != "whole" || file["ai_declared_by"] == "" {
		t.Errorf("%v", file)
	}
}
