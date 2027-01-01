// Package mailfile reads stored mail: .eml files, MBOX files and Maildir
// folders. It never changes, moves or deletes a message, runs nothing and asks
// the network nothing. Mail programs read broken messages in some way, so this
// reader does too, and it says what it could not read.
package mailfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/deepfake"
	"github.com/1sec-project/1sec/internal/qrread"
)

const (
	MaxMessage = 25 << 20 // the rest of a larger message is not read

	maxHeaders    = 64 << 10
	maxParts      = 50
	maxDepth      = 5
	maxText       = 32 << 10 // for plain text and for HTML each, so that one cannot hide the other
	maxHTML       = 1 << 20  // markup that is turned into text
	maxShortField = 4 << 10
	maxCodes      = 10 // QR codes of one message
	maxCodeText   = 1000
	maxValue      = 16 << 10 // of one header line, so that a long one stays cheap

	// The event bus takes 1 MB of JSON, in which a "<" has six letters.
	maxHeadersJSON = 200 << 10
	maxTextJSON    = 150 << 10 // for plain text and for HTML each
)

// Message is one mail as the detection reads it.
type Message struct {
	Event *core.SecurityEvent
	Gaps  []string // what was not read, in plain words
	// Pictures in which a QR code may stand that was not read. Every large photo
	// is one, so they are no gap in the reading of the message.
	Pictures int
}

type reader struct {
	plain, html strings.Builder
	files       []map[string]any
	names       []any
	parts       int
	markup      int // HTML of all parts that may still be read
	gaps        []string
	inspect     deepfake.FileInspector
	codes       qrread.Reader
	found       []any // texts of QR codes
	pictures    int   // not read
}

func (r *reader) gap(text string) {
	for _, known := range r.gaps {
		if known == text {
			return
		}
	}
	if len(r.gaps) < 10 {
		r.gaps = append(r.gaps, text)
	}
}

// Parse reads one message. It fails only when the bytes are no mail at all.
func Parse(raw []byte) (*Message, error) {
	r := &reader{markup: maxHTML}
	if len(raw) > MaxMessage {
		raw = raw[:MaxMessage]
		r.gap("the message is larger than 25 MB and only its start was read")
	}
	if bytes.HasPrefix(raw, []byte("\xd0\xcf\x11\xe0")) {
		return nil, fmt.Errorf("this is an Outlook .msg file; save the message as .eml first")
	}
	head, body := split(raw)
	if len(head) > maxHeaders {
		head = head[:maxHeaders]
		r.gap("the header is longer than 64 KB and only its start was read")
	}
	h := readHeader(head)
	from := h.first("from")
	if from == "" && h.first("received") == "" && h.first("subject") == "" && h.first("message-id") == "" {
		return nil, fmt.Errorf("this is not a mail message: it has no From, Subject, Received or Message-ID line")
	}
	r.part(h, body, 0)

	sender, domain := address(r.decoded(from))
	recipient := ""
	for _, name := range []string{"delivered-to", "x-original-to", "envelope-to", "to", "cc"} {
		if recipient, _ = address(r.decoded(h.first(name))); strings.Contains(recipient, "@") {
			break
		}
	}
	event := core.NewSecurityEvent("mail", "email_received", core.SeverityInfo, "mail read from a file")
	event.ObservationOnly = true // a mail server is not an attacker to block
	event.Details = map[string]any{
		"mail_source": deepfake.MailFileSource, "sender": sender, "sender_domain": domain, "recipient": recipient,
		"subject": clean(r.decoded(h.first("subject")), 1000),
		"body":    strings.TrimSpace(r.fit(r.plain.String(), maxTextJSON) + "\n" + r.fit(r.html.String(), maxTextJSON)),
		"headers": r.fit(clean(string(head), maxHeaders), maxHeadersJSON), "message_id": clean(h.first("message-id"), maxShortField),
		"in_reply_to": clean(h.first("in-reply-to"), maxShortField), "references": clean(h.first("references"), maxShortField),
	}
	if len(r.names) > 0 {
		event.Details["attachments"] = r.names
		files := make([]any, len(r.files))
		for i, f := range r.files {
			files[i] = f
		}
		event.Details["attachment_details"] = files
	}
	if len(r.found) > 0 {
		event.Details["picture_codes"] = r.found
	}
	if r.pictures > 0 {
		event.Details["pictures_not_read"] = r.pictures
	}
	if len(r.gaps) > 0 {
		event.Details["mail_incomplete"] = true
	}
	return &Message{Event: event, Gaps: r.gaps, Pictures: r.pictures}, nil
}

// fit cuts a text that would take too much room in the event.
func (r *reader) fit(text string, limit int) string {
	for i, c := range text {
		switch {
		case c == '"' || c == '\\' || c == '\n' || c == '\t':
			limit -= 2
		case c == '<' || c == '>' || c == '&' || c == '\u2028' || c == '\u2029' || c < ' ':
			limit -= 6
		default:
			limit -= utf8.RuneLen(c)
		}
		if limit < 0 {
			r.gap("the message is full of signs that need much room and only its start was read")
			return text[:i]
		}
	}
	return text
}

// split parts the header from the rest at the first empty line.
func split(raw []byte) (head, body []byte) {
	for at := 0; at < len(raw); {
		end := bytes.IndexByte(raw[at:], '\n')
		if end < 0 {
			return raw, nil
		}
		if len(bytes.TrimRight(raw[at:at+end], "\r")) == 0 {
			return raw[:at], raw[at+end+1:]
		}
		at += end + 1
	}
	return raw, nil
}

type header []struct{ name, value string }

func readHeader(head []byte) header {
	var h header
	for line := range strings.Lines(string(head)) {
		line = strings.TrimRight(line, "\r\n")
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if len(h) > 0 && len(h[len(h)-1].value) < maxValue {
				h[len(h)-1].value += " " + strings.TrimSpace(line)
			}
			continue
		}
		if name, value, ok := strings.Cut(line, ":"); ok {
			h = h.with(name, value)
		}
	}
	return h
}

func (h header) with(name, value string) header {
	return append(h, struct{ name, value string }{strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value[:min(len(value), maxValue)])})
}

func (h header) first(name string) string {
	for _, field := range h {
		if field.name == name {
			return field.value
		}
	}
	return ""
}

// decoded reads encoded words such as =?utf-8?B?...?=.
func (r *reader) decoded(value string) string {
	d := mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
		data, err := io.ReadAll(in)
		return strings.NewReader(r.text(data, charset)), err
	}}
	if text, err := d.DecodeHeader(value); err == nil {
		value = text
	}
	return strings.ToValidUTF8(value, "\uFFFD")
}

var (
	lastAddress = regexp.MustCompile(`[^\s<>"(),;:\\\[\]]+@([\pL\pN\pM_-]+(?:\.[\pL\pN\pM_-]+)*)`)
	boundary    = regexp.MustCompile(`(?i)boundary\s*=\s*(?:"([^"]+)"|([^\s;"]+))`)
)

// address returns a sender as "Name <address>" and its domain. A broken line
// still gives the last address in it, which is what mail programs show.
func address(value string) (text, domain string) {
	text = clean(value, maxShortField)
	if list, err := mail.ParseAddressList(text); err == nil {
		text = list[0].Address
		if name := strings.TrimSpace(list[0].Name); name != "" {
			text = name + " <" + text + ">"
		}
	}
	if all := lastAddress.FindAllStringSubmatch(text, 20); all != nil {
		domain = strings.ToLower(all[len(all)-1][1])
	}
	return text, domain
}

// part reads one part of a message and the parts inside it.
func (r *reader) part(h header, body []byte, depth int) {
	if r.parts++; r.parts > maxParts {
		r.gap("the message has more than 50 parts and the rest was not read")
		return
	}
	full := h.first("content-type")
	kind, params, err := mime.ParseMediaType(full)
	if err != nil {
		kind, _, _ = strings.Cut(strings.ToLower(full), ";")
		kind = strings.TrimSpace(kind)
	}
	if kind == "" {
		kind = "text/plain"
	}
	if strings.HasPrefix(kind, "multipart/") {
		limit := params["boundary"]
		if limit == "" {
			if m := boundary.FindStringSubmatch(full); m != nil {
				limit = m[1] + m[2]
			}
		}
		if depth == maxDepth || limit == "" {
			r.gap("parts that are nested too deep or have no boundary were not read")
			return
		}
		r.inner(body, limit, depth+1)
		return
	}
	name := r.fileName(h, params)
	disposition, _, _ := strings.Cut(strings.ToLower(h.first("content-disposition")), ";")
	attached := strings.TrimSpace(disposition) == "attachment"
	body = decodeBody(body, h.first("content-transfer-encoding"))

	if kind == "message/rfc822" { // a forwarded message as a file
		if depth == maxDepth {
			r.gap("parts that are nested too deep or have no boundary were not read")
			return
		}
		head, rest := split(body)
		r.part(readHeader(head[:min(len(head), maxHeaders)]), rest, depth+1)
		return
	}
	if !attached && name == "" && (kind == "text/plain" || kind == "text/html") {
		charset := params["charset"]
		if kind == "text/plain" {
			r.add(&r.plain, r.text(body[:min(len(body), 4*maxText)], charset))
			return
		}
		if len(body) > r.markup {
			body = body[:r.markup]
			r.gap("the text is longer than the reader takes and only its start was read")
		}
		r.markup -= len(body)
		for _, m := range inlinePicture.FindAllSubmatch(body, maxParts) {
			r.picture(decodeBody(m[1], "base64"))
		}
		r.add(&r.html, htmlText(r.text(body, charset)))
		return
	}
	if name == "" && strings.HasPrefix(kind, "text/") && !attached {
		return // calendar parts and the like, shown by the mail program itself
	}
	r.attachment(name, kind, body)
}

func (r *reader) inner(body []byte, limit string, depth int) {
	m := multipart.NewReader(bytes.NewReader(body), limit)
	for r.parts <= maxParts {
		p, err := m.NextRawPart()
		if err != nil {
			if err != io.EOF {
				r.gap("a part of the message is broken or ends too early")
			}
			return
		}
		h := make(header, 0, len(p.Header))
		for name, values := range p.Header {
			for _, value := range values {
				h = h.with(name, value)
			}
		}
		data, err := io.ReadAll(p)
		if err != nil {
			r.gap("a part of the message is broken or ends too early")
		}
		r.part(h, data, depth)
	}
}

func (r *reader) fileName(h header, params map[string]string) string {
	_, more, _ := mime.ParseMediaType(h.first("content-disposition"))
	name := more["filename"]
	if name == "" {
		name = params["name"]
	}
	if name == "" {
		// A broken line can still name a file.
		if m := fileParam.FindStringSubmatch(h.first("content-disposition") + ";" + h.first("content-type")); m != nil {
			name = m[1] + m[2]
		}
	}
	name = strings.ReplaceAll(clean(r.decoded(name), 255), "\\", "/")
	if name = filepath.Base(filepath.FromSlash(name)); name == "." || name == string(filepath.Separator) {
		return ""
	}
	return name
}

var fileParam = regexp.MustCompile(`(?i)\b(?:file)?name\*?\d*\*?\s*=\s*(?:"([^"]+)"|([^\s;"]+))`)

func (r *reader) add(to *strings.Builder, text string) {
	text = clean(text, maxText)
	if room := maxText - to.Len(); len(text) >= room {
		text = strings.ToValidUTF8(text[:max(room, 0)], "")
		r.gap("the text is longer than the reader takes and only its start was read")
	}
	to.WriteString(text + "\n")
}

// inlinePicture is a picture that stands in the page itself.
var inlinePicture = regexp.MustCompile(`(?i)\bdata:image/(?:png|jpe?g|gif);base64,([A-Za-z0-9+/=\s]+)`)

// picture keeps the texts of QR codes, which lead a reader past the links that
// stand in the message.
func (r *reader) picture(data []byte) {
	texts, complete := r.codes.Read(data)
	if !complete {
		r.pictures++
	}
	for _, text := range texts {
		if len(r.found) == maxCodes {
			r.gap("the message has more than 10 QR codes and the rest was not read")
			return
		}
		r.found = append(r.found, clean(text, maxCodeText))
	}
}

func (r *reader) attachment(name, kind string, data []byte) {
	r.picture(data)
	sum := sha256.Sum256(data)
	if name == "" {
		name = "unnamed"
	}
	file := map[string]any{"name": name, "type": clean(kind, 100), "size": len(data), "sha256": hex.EncodeToString(sum[:])}
	if o := media.Check(data); o.AI != "no" {
		file["ai_made"], file["ai_declared_by"] = o.AI, o.Proof
	}
	found, complete := r.inspect.Look(name, kind, data)
	if found != nil {
		file["findings"] = found
	}
	if !complete {
		r.gap("a file could not be looked into completely")
	}
	r.names = append(r.names, name)
	r.files = append(r.files, file)
}

var media, _ = deepfake.NewMediaChecker(nil)

// decodeBody undoes base64 and quoted-printable. Like mail programs, it skips
// characters that do not belong there instead of giving up.
func decodeBody(body []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		kept := make([]byte, 0, len(body))
		for _, c := range body {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
				kept = append(kept, c)
			}
		}
		if len(kept)%4 == 1 {
			kept = kept[:len(kept)-1]
		}
		out := make([]byte, base64.RawStdEncoding.DecodedLen(len(kept)))
		n, _ := base64.RawStdEncoding.Decode(out, kept)
		return out[:n]
	case "quoted-printable":
		out := make([]byte, 0, len(body))
		for i := 0; i < len(body); i++ {
			if body[i] != '=' {
				out = append(out, body[i])
				continue
			}
			rest := body[i+1:]
			var b [1]byte
			if len(rest) >= 2 {
				if _, err := hex.Decode(b[:], rest[:2]); err == nil {
					out = append(out, b[0])
					i += 2
					continue
				}
			}
			line, _, found := bytes.Cut(rest[:min(len(rest), 80)], []byte("\n"))
			if found && len(bytes.TrimSpace(line)) == 0 {
				i += len(line) + 1 // the line goes on
				continue
			}
			out = append(out, '=')
		}
		return out
	}
	return body
}

// clean drops control characters, and signs that are not visible and serve to
// split words. Lines stay.
func clean(text string, limit int) string {
	text = strings.Map(func(c rune) rune {
		switch {
		case c == '\n' || c == '\t':
			return c
		case c < ' ' || c >= 0x7f && c < 0xa0 || c == 0xad || c >= 0x200b && c <= 0x200f || c >= 0x202a && c <= 0x202e || c >= 0x2060 && c <= 0x2069 || c == 0xfeff:
			return -1
		}
		return c
	}, strings.ToValidUTF8(text, "\uFFFD"))
	if len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "")
	}
	return text
}
