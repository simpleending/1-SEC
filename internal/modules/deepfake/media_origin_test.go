package deepfake

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

const sourceTypes = "http://cv.iptc.org/newscodes/digitalsourcetype/"

// made is a file that says how it was made.
type made struct {
	format, action, source string
	label                  string // of the content hash
	exclude                []any  // instead of the usual boxes that are left out
	earlier                []byte // manifest of an earlier version
}

func chunk(name string, data []byte) []byte {
	out := binary.LittleEndian.AppendUint32([]byte(name), uint32(len(data)))
	if out = append(out, data...); len(data)%2 == 1 {
		out = append(out, 0)
	}
	return out
}

// place puts a store into a file and returns where its container is.
func (m made) place(t testing.TB, store []byte) (file []byte, start, length int) {
	t.Helper()
	switch m.format {
	case "JPEG":
		jpg, _ := testImages(t)
		return embed(jpg, store)
	case "PNG":
		_, img := testImages(t)
		return embed(img, store)
	case "WebP", "WAV":
		kind, first := "WEBP", chunk("VP8 ", []byte("pixels"))
		if m.format == "WAV" {
			kind, first = "WAVE", chunk("data", []byte("sound"))
		}
		body := append([]byte(kind), first...)
		start, length = 8+len(body), len(chunk("C2PA", store))
		body = append(body, chunk("C2PA", store)...)
		return append(binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body))), body...), start, length
	case "MP4":
		file = box("ftyp", []byte("isom\x00\x00\x02\x00isom"))
		start = len(file)
		own := box("uuid", bmffUUID, make([]byte, 4), []byte("manifest\x00"), make([]byte, 8), store)
		file = append(append(file, own...), box("free", []byte("any"))...)
		return append(append(file, box("moov", []byte("tracks"))...), box("mdat", []byte("frames"))...), start, len(own)
	case "PDF":
		start = len("%PDF-1.7\n1 0 obj\nstream\n")
		return []byte("%PDF-1.7\n1 0 obj\nstream\n" + string(store) + "\nendstream\n%%EOF"), start, len(store)
	}
	t.Fatal(m.format)
	return nil, 0, 0
}

func (m made) actions() []byte {
	return super("cbor", "c2pa.actions.v2", box("cbor", enc([]pair{{"actions", []any{
		[]pair{{"action", m.action}, {"digitalSourceType", m.source}, {"softwareAgent", []pair{{"name", "Picture Maker"}}}},
	}}})))
}

// sign returns the file with a credential that a signer of this CA made.
func (m made) sign(t testing.TB, ca testCA) []byte {
	t.Helper()
	const name = "urn:c2pa:active"
	c := ecCredential(t, ca, nil)
	file, start, length := m.place(t, super("c2pa", "c2pa"))
	for range 8 {
		label := m.label
		binding := []pair{{"alg", "sha256"}}
		h := sha256.New()
		if m.format == "MP4" {
			exclude := m.exclude
			if label == "" {
				label = "c2pa.hash.bmff.v3"
			}
			if exclude == nil {
				exclude = []any{[]pair{{"xpath", "/uuid"}, {"data", []any{[]pair{{"offset", 8}, {"value", bmffUUID}}}}}, []pair{{"xpath", "/ftyp"}}, []pair{{"xpath", "/free"}}}
			}
			boxes, err := bmffBoxes(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range boxes {
				if b.kind != "moov" && b.kind != "mdat" {
					continue
				}
				if label != "c2pa.hash.bmff" {
					h.Write(binary.BigEndian.AppendUint64(nil, uint64(b.start)))
				}
				h.Write(file[b.start:b.end])
			}
			binding = append(binding, pair{"exclusions", exclude})
		} else {
			if label == "" {
				label = "c2pa.hash.data"
			}
			h.Write(file[:start])
			h.Write(file[start+length:])
			binding = append(binding, pair{"exclusions", []any{[]pair{{"start", start}, {"length", length}}}})
		}
		binding = append(binding, pair{"hash", h.Sum(nil)})
		boxes := [][]byte{super("cbor", label, box("cbor", enc(binding)))}
		labels := []string{label}
		if m.source != "" && m.earlier == nil {
			boxes, labels = append(boxes, m.actions()), append(labels, "c2pa.actions.v2")
		}
		var refs []any
		for i, b := range boxes {
			sum := sha256.Sum256(b[8:])
			refs = append(refs, []pair{{"url", "self#jumbf=c2pa.assertions/" + labels[i]}, {"hash", sum[:]}})
		}
		claim := enc([]pair{{"signature", "self#jumbf=c2pa.signature"}, {"created_assertions", refs}, {"alg", "sha256"}})
		manifest := super("c2ma", name, super("c2as", "c2pa.assertions", boxes...), super("c2cl", "c2pa.claim.v2", box("cbor", claim)),
			super("c2cs", "c2pa.signature", box("cbor", signCOSE(t, c, claim))))
		store := super("c2pa", "c2pa", m.earlier, manifest)
		var size int
		old := file
		if file, start, size = m.place(t, store); size == length && len(old) == len(file) {
			return file
		}
		length = size
	}
	t.Fatal("the size did not settle")
	return nil
}

func TestDeclaredOrigin(t *testing.T) {
	ca := newTestCA(t)
	m, err := NewMediaChecker(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"JPEG", "PNG", "WebP", "WAV", "MP4", "PDF"} {
		file := made{format: format, action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}.sign(t, ca)
		o := m.Check(file)
		credential, proof := "intact_signer_not_trusted", declaredUnknown
		if format == "PDF" {
			credential, proof = "not_checked", declaredPartly
		}
		if o.Format != format || o.Credential != credential || o.AI != aiWhole || o.Proof != proof || o.Maker != "Picture Maker" {
			t.Errorf("%s: %+v", format, o)
		}
		// Any change of the content takes the signed statement away.
		at := len(file) - 1
		if format == "WebP" || format == "WAV" {
			at = 20 // the first byte of the content; the end is the credential
		}
		file[at] ^= 1
		if o := m.Check(file); format != "PDF" && (o.Credential == "intact_signer_not_trusted" || o.Credential == "trusted" || o.AI != "no") {
			t.Errorf("%s, changed: %+v", format, o)
		}
	}

	trusted := &MediaChecker{checkerFor(ca)}
	for name, tc := range map[string]struct {
		file made
		ai   string
	}{
		"AI in a part":        {made{format: "JPEG", action: "c2pa.created", source: sourceTypes + "compositeWithTrainedAlgorithmicMedia"}, aiPart},
		"AI part added":       {made{format: "JPEG", action: "c2pa.placed", source: sourceTypes + "trainedAlgorithmicMedia"}, aiPart},
		"camera":              {made{format: "JPEG", action: "c2pa.created", source: sourceTypes + "digitalCapture"}, "no"},
		"drawn by hand":       {made{format: "PNG", action: "c2pa.created", source: sourceTypes + "digitalCreation"}, "no"},
		"computed without AI": {made{format: "PNG", action: "c2pa.created", source: sourceTypes + "algorithmicMedia"}, "no"},
		"says nothing":        {made{format: "MP4"}, "no"},
		"older bmff hash":     {made{format: "MP4", label: "c2pa.hash.bmff", action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}, aiWhole},
		"second bmff hash":    {made{format: "MP4", label: "c2pa.hash.bmff.v2", action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}, aiWhole},
	} {
		if o := trusted.Check(tc.file.sign(t, ca)); o.Credential != "trusted" || o.AI != tc.ai || tc.ai != "no" && o.Proof != declaredSigned {
			t.Errorf("%s: %+v", name, o)
		}
	}

	old := super("c2ma", "urn:c2pa:old", super("c2as", "c2pa.assertions", made{action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}.actions()))
	if o := trusted.Check(made{format: "JPEG", source: "x", earlier: old}.sign(t, ca)); o.AI != aiPart || o.Proof != declaredEarlier {
		t.Errorf("earlier version: %+v", o)
	}
	// A hash that leaves out the picture itself proves nothing.
	for name, exclude := range map[string][]any{
		"frames":   {[]pair{{"xpath", "/mdat"}}},
		"any uuid": {[]pair{{"xpath", "/uuid"}}},
		"part":     {[]pair{{"xpath", "/free"}, {"subset", []any{[]pair{{"offset", 0}, {"length", 1}}}}}},
	} {
		if o := trusted.Check(made{format: "MP4", exclude: exclude}.sign(t, ca)); o.Credential != "not_checked" {
			t.Errorf("leaves out %s: %+v", name, o)
		}
	}
}

func xmp(value string) string {
	return `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description ` + value + `</rdf:RDF></x:xmpmeta>`
}

func TestDeclaredInXMP(t *testing.T) {
	m, _ := NewMediaChecker(nil)
	jpg, _ := testImages(t)
	file := func(text string) []byte { return append(bytes.Clone(jpg), text...) }
	for text, want := range map[string]string{
		xmp(`Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/>`):                                             aiWhole,
		xmp(`><Iptc4xmpExt:DigitalSourceType>https://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia</Iptc4xmpExt:DigitalSourceType>`): aiPart,
		xmp(`><Iptc4xmpExt:DigitalSourceType rdf:resource='http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia'/>`):                              aiWhole,
		xmp(`a="b"/>`) + xmp(`Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/>`):                            aiWhole,
		xmp(`Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"/>`):                                                      "no",
		xmp(`dc:description="trainedAlgorithmicMedia"/>`):                                            "no",
		`DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"`: "no", // not in an XMP packet
		strings.Repeat("<x:xmpmeta", 100000):                                                         "no",
		"":                                                                                           "no",
	} {
		o := m.Check(file(text))
		if o.AI != want || want != "no" && o.Proof != declaredXMP || o.Credential != "none" {
			t.Errorf("%.120s: %+v", text, o)
		}
	}
	if o := m.Check([]byte("MZ program")); o.Credential != "not_checked" || o.Format != "unknown" {
		t.Errorf("%+v", o)
	}
}

func TestDeclaredFrames(t *testing.T) {
	file := made{format: "PNG", action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}.sign(t, newTestCA(t))
	event := func(frame []byte, who string) *core.SecurityEvent {
		e := core.NewSecurityEvent("fixture", "video_call", core.SeverityInfo, "call")
		e.Details["frames"] = []any{base64.StdEncoding.EncodeToString(frame)}
		e.Details["claimed_identity"] = who
		return e
	}
	_, plain := testImages(t)
	for name, tc := range map[string]struct {
		event *core.SecurityEvent
		want  core.Severity
		any   bool
	}{
		"marked":             {event(file, ""), core.SeverityInfo, true},
		"marked as a person": {event(file, "Anna Boss"), core.SeverityMedium, true},
		"no mark":            {event(plain, "Anna Boss"), 0, false},
	} {
		got, _ := judgedWith(t, nil, tc.event)
		if severity, found := got["declared_ai_media"]; found != tc.any || severity != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func FuzzMediaOrigin(f *testing.F) {
	ca := newTestCA(f)
	for _, format := range []string{"WebP", "WAV", "MP4", "PDF"} {
		f.Add(made{format: format, action: "c2pa.created", source: sourceTypes + "trainedAlgorithmicMedia"}.sign(f, ca))
	}
	m, _ := NewMediaChecker(nil)
	f.Fuzz(func(t *testing.T, raw []byte) { m.Check(raw) })
}

func TestDeclaredFiles(t *testing.T) {
	with := func(e *core.SecurityEvent, ai string) *core.SecurityEvent {
		e.Details["attachment_details"] = []any{"junk", map[string]any{"name": "a.pdf"}, map[string]any{"name": "passport.jpg", "ai_made": ai, "ai_declared_by": declaredXMP}}
		return e
	}
	id := "Attached is my passport. Please send the verification code for the account."
	for name, tc := range map[string]struct {
		event *core.SecurityEvent
		want  core.Severity
		found bool
	}{
		"a picture":            {with(letter("a@b.example", "", "Party", "Our new poster."), aiWhole), core.SeverityInfo, true},
		"as a proof":           {with(letter("a@b.example", "", "Account", id), aiWhole), core.SeverityMedium, true},
		"from a proven sender": {with(letter("a@b.example", passes("b.example"), "Account", id), aiPart), core.SeverityLow, true},
		"no mark":              {with(letter("a@b.example", "", "Account", id), "no"), 0, false},
	} {
		got, _ := judgedWith(t, nil, tc.event)
		if severity, found := got["declared_ai_media"]; found != tc.found || severity != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
