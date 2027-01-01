package mailfile

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/modules/deepfake"
)

func fill(text string, size int) string { return strings.Repeat(text, size/len(text)+1)[:size] }

func zipOf(t *testing.T, files int, name string, office bool, write func(io.Writer)) string {
	t.Helper()
	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	if office {
		if _, err := z.Create("[Content_Types].xml"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range files {
		w, err := z.Create(fmt.Sprintf(name, i))
		if err != nil {
			t.Fatal(err)
		}
		write(w)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return packed.String()
}

// largePicture is a small file that unpacks to about four million points, all
// of them corners of QR codes.
func largePicture(t *testing.T) string {
	t.Helper()
	p := image.NewGray(image.Rect(0, 0, 2000, 2000))
	for i := range p.Pix {
		x, y := i%2000%10-3, i/2000%10-3
		if far := max(x, -x, y, -y); far == 2 || far > 3 {
			p.Pix[i] = 255
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, p); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// emptyBlocks is an archive whose entries all point to one long packed stream
// that holds nothing.
func emptyBlocks(t *testing.T, entries, size int) string {
	t.Helper()
	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.NoCompression) })
	w, err := z.CreateRaw(&zip.FileHeader{Name: "a.html", Method: zip.Deflate, CompressedSize64: uint64(size), UncompressedSize64: 100})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, fill("\x00\x00\x00\xff\xff", size))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	data := packed.Bytes()
	at := bytes.LastIndex(data, []byte("PK\x01\x02"))
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	entry, tail := bytes.Clone(data[at:end]), bytes.Clone(data[end:])
	binary.LittleEndian.PutUint16(tail[8:], uint16(entries))
	binary.LittleEndian.PutUint16(tail[10:], uint16(entries))
	binary.LittleEndian.PutUint32(tail[12:], uint32(entries*len(entry)))
	return string(data[:at]) + strings.Repeat(string(entry), entries) + string(tail)
}

// With 24 MB, the largest mail that is read, the results hardly differ: the
// reader stops at its limits.
var hostileSize = 6 << 20

// hostileTime is how long one mail may take on a busy computer.
var hostileTime = 20 * time.Second

// hostile are mails that are made to keep the reader busy.
func hostile(t *testing.T) map[string]string {
	const top = "From: Ana <ana@partner.example>\nTo: bo@company.example\nSubject: invoice\n"
	size := hostileSize
	parts := func(count int, head, body string) string {
		return top + "Content-Type: multipart/mixed; boundary=b\n\n" + strings.Repeat("--b\n"+head+"\n\n"+body+"\n", count) + "--b--\n"
	}
	file := func(name string) string { return `Content-Disposition: attachment; filename="` + name + `"` }
	const html = "Content-Type: text/html"
	all := map[string]string{
		"plain text":            top + "\n" + fill("pay the invoice to the new account ", size),
		"folded header":         parts(48, "Content-Type: message/rfc822", "From: a@b.example\nSubject: x\n"+fill("\n a", 60<<10)+"\n\nx"),
		"encoded words":         "From: " + fill("=?utf-8?q?=41?= ", 60<<10) + "\nSubject: " + fill("=?a?b?", 60<<10) + "\n\nx",
		"wide part header":      parts(6, "Content-Disposition: attachment; x="+fill(`name="name= `, size/8), "x"),
		"boundaries":            top + "Content-Type: multipart/mixed; boundary=b\n\n" + fill("\n--bb\n--b", size),
		"nested parts":          top + strings.Repeat("Content-Type: multipart/mixed; boundary=b\n\n--b\n", 5) + "\n" + fill("x\n", size),
		"quoted printable":      parts(1, "Content-Transfer-Encoding: quoted-printable\n"+html, fill("=3D= \t", size)),
		"base64 file":           parts(1, "Content-Transfer-Encoding: base64\n"+file("a.pdf"), base64.StdEncoding.EncodeToString([]byte("%PDF-"+fill("jumbjumb<x:xmpmeta", size*3/4)))),
		"zips with pages":       parts(48, file("a.zip"), zipOf(t, 8, "%d.html", false, func(w io.Writer) { _, _ = io.WriteString(w, fill("<input ", size/24)) })),
		"zips with short pages": parts(48, file("a.zip"), zipOf(t, 10, "%d.html", false, func(w io.Writer) { _, _ = io.WriteString(w, fill(`<meta http-equiv="refresh" `, 16000)) })),
		"large pictures":        parts(20, "Content-Type: image/png\nContent-Transfer-Encoding: base64", largePicture(t)),
		"zips of nothing":       parts(10, file("a.zip"), emptyBlocks(t, 5000, size/12)),
		"zip with long names":   parts(1, file("a.zip"), zipOf(t, 350, "%d"+fill(".pdf ", size/400), false, func(io.Writer) {})),
		"office file":           parts(20, file("a.docx"), zipOf(t, 100, "%d.rels", true, func(w io.Writer) { _, _ = io.WriteString(w, fill("<Relationship Target='", size/24)) })),
	}
	for name, body := range map[string]string{
		"comments": "<!--", "open links": "<a href='", "links": `<a href="http://a.example">`, "scripts": "<script", "ended scripts": "<script>", "signs": "<", "spaces": " \t", "entities": "&#60;&amp;&l", "tags": "<p>",
	} {
		all["pages of "+name] = parts(48, html, fill(body, size/48))
	}
	for name, text := range map[string]string{
		"input": "<input ", "meta": `<meta http-equiv="refresh" `, "blob": "new Blob atob .click(", "password": `<input type = \`, "hidden": "document . write ( window . ", "quotes": "\"'",
	} {
		all["files of "+name] = parts(48, file("a.html"), fill(text, size/48))
	}
	for name, start := range map[string]string{
		"a.svg": "<svg", "a.rtf": `{\rt`, "a.url": "URL", "a.doc": "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "a.jpg": "\xFF\xD8\xFF", "a.mp4": "\x00\x00\x00\x10ftypisom", "a.wav": "RIFF\x00\x00\x00\x00WAVE", "a.gz": "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x00",
	} {
		all["files "+name] = parts(48, file(name), start+fill("\xff\x01\x00\x02on href = {\\*\\template \n URL = ", size/48))
	}
	return all
}

// One mail must not keep the engine busy. An ordinary one takes milliseconds,
// and the largest one a few seconds, also on a busy computer.
func TestHostileMailIsCheap(t *testing.T) {
	judge, err := deepfake.NewJudge(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mail := range hostile(t) {
		start := time.Now()
		m, err := Parse([]byte(mail))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		read := time.Since(start)
		judge.Mail(m.Event)
		judged := time.Since(start) - read
		data, err := m.Event.Marshal()
		if err != nil || len(data) > 900<<10 {
			t.Errorf("%s: the event has %d bytes, %v", name, len(data), err)
		}
		t.Logf("%-22s %3d MB: read %6d ms, judged %5d ms, gaps %q", name, len(mail)>>20, read.Milliseconds(), judged.Milliseconds(), m.Gaps)
		if read+judged > hostileTime {
			t.Errorf("%s takes %v", name, read+judged)
		}
	}
}
