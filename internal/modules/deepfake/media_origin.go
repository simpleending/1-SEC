package deepfake

// What a picture, recording or video says about its own origin. A maker can
// declare "made by AI" in signed Content Credentials (C2PA) or in plain XMP
// text. That is a fact about origin and no attack. Most fakes carry no mark, so
// a missing one never means that something is real.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The IPTC digital source types for media that a trained model made.
const (
	aiWhole = "whole"
	aiPart  = "part"
)

func aiSourceType(address string) string {
	switch address[strings.LastIndexByte(address, '/')+1:] {
	case "trainedAlgorithmicMedia":
		return aiWhole
	case "compositeWithTrainedAlgorithmicMedia":
		return aiPart
	}
	return ""
}

// declaration is what a credential says about how the media was made.
type declaration struct {
	ai      string // "", whole or part
	maker   string // the program that says so
	earlier bool   // about an earlier version, which was not verified
}

// readActions adds what a c2pa.actions assertion says.
func (d *declaration) readActions(box *jumbfBox) {
	data, err := box.cbor()
	if err != nil {
		return
	}
	value, _ := decodeCBOR(data)
	assertion, _ := value.(map[any]any)
	actions, _ := assertion["actions"].([]any)
	for _, entry := range actions {
		action, _ := entry.(map[any]any)
		source, _ := action["digitalSourceType"].(string)
		ai := aiSourceType(source)
		if ai == "" {
			continue
		}
		if name, _ := action["action"].(string); ai == aiWhole && name != "c2pa.created" && name != "" {
			ai = aiPart // something made by AI was added to other content
		}
		if d.ai != aiWhole {
			d.ai = ai
		}
		switch agent := action["softwareAgent"].(type) {
		case string:
			d.maker = agent
		case map[any]any:
			d.maker, _ = agent["name"].(string)
		}
	}
}

// readHistory looks at the manifests of earlier versions.
func (d *declaration) readHistory(manifests []*jumbfBox) {
	if d.ai != "" {
		return
	}
	for _, manifest := range manifests {
		for _, part := range manifest.children {
			if part.label != "c2pa.assertions" {
				continue
			}
			for _, box := range part.children {
				if isActions(box.label) {
					d.readActions(box)
				}
			}
		}
	}
	d.earlier = d.ai != ""
}

func isActions(label string) bool {
	label = assertionLabel(label)
	return label == "c2pa.actions" || label == "c2pa.actions.v2"
}

const maxXMP = 1 << 20

var xmpSource = regexp.MustCompile(`DigitalSourceType(?:\s*=\s*["']|\s*>\s*|\s+rdf:resource\s*=\s*["'])\s*(https?://cv\.iptc\.org/newscodes/digitalsourcetype/\w{1,60})`)

// xmpDeclaration reads the plain text that JPEG, PNG, WebP, TIFF, PDF, MP4 and
// others carry. Everybody can write or remove it.
func xmpDeclaration(raw []byte) string {
	for range 8 {
		start := bytes.Index(raw, []byte("<x:xmpmeta"))
		if start < 0 {
			return ""
		}
		raw = raw[start:]
		end := bytes.Index(raw[:min(len(raw), maxXMP)], []byte("</x:xmpmeta>"))
		if end < 0 {
			end = min(len(raw), maxXMP)
		}
		if m := xmpSource.FindSubmatch(raw[:end]); m != nil {
			if ai := aiSourceType(string(m[1])); ai != "" {
				return ai
			}
		}
		raw = raw[end:]
	}
	return ""
}

// MediaOrigin is the answer about one file.
type MediaOrigin struct {
	Format     string `json:"format"`
	Credential string `json:"content_credentials"`
	Detail     string `json:"detail,omitempty"`
	Signer     string `json:"signer,omitempty"`
	AI         string `json:"declared_ai_made"` // no, whole or part
	Proof      string `json:"declared_by,omitempty"`
	Maker      string `json:"maker,omitempty"`
}

// The places where a declaration can stand, from strong to weak.
const (
	declaredSigned  = "signed Content Credentials"
	declaredUnknown = "Content Credentials whose signer is not confirmed"
	declaredPartly  = "Content Credentials that could not be checked completely"
	declaredEarlier = "the history in the Content Credentials, which was not verified"
	declaredXMP     = "XMP text, which anybody can write"
)

// MediaChecker reads the origin of single files. It asks the network nothing.
type MediaChecker struct{ credentials *credentialChecker }

// NewMediaChecker takes the settings of the module. Without trust anchors it
// still checks that a credential is intact.
func NewMediaChecker(settings map[string]any) (*MediaChecker, error) {
	c, err := newCredentialChecker(settings)
	if err == nil && c == nil {
		c = &credentialChecker{now: time.Now}
	}
	return &MediaChecker{c}, err
}

// Check reports what the file says about itself.
func (m *MediaChecker) Check(raw []byte) MediaOrigin {
	o := MediaOrigin{Format: mediaFormat(raw), AI: "no"}
	if o.Format == "" {
		o.Format, o.Credential, o.Detail = "unknown", "not_checked", "this file type is not known here"
	}
	r := m.credentials.check(raw)
	if o.Credential == "" {
		o.Credential = [...]string{"none", "trusted", "intact_signer_not_trusted", "changed_after_signing", "unreadable", "not_checked"}[r.outcome]
		o.Detail, o.Signer = r.detail, core.PlainText(r.signer, 100)
	}
	switch xmp := xmpDeclaration(raw); {
	case r.says.ai != "" && !r.says.earlier:
		proof := map[credentialOutcome]string{credentialTrusted: declaredSigned, credentialUntrusted: declaredUnknown}[r.outcome]
		if proof == "" {
			proof = declaredPartly
		}
		o.AI, o.Proof, o.Maker = r.says.ai, proof, core.PlainText(r.says.maker, 100)
	case r.says.ai != "":
		o.AI, o.Proof, o.Maker = aiPart, declaredEarlier, core.PlainText(r.says.maker, 100)
	case xmp != "":
		o.AI, o.Proof = xmp, declaredXMP
	}
	return o
}

// mediaFormat names the file type by its first bytes.
func mediaFormat(raw []byte) string {
	has := func(at int, text string) bool {
		return len(raw) >= at+len(text) && string(raw[at:at+len(text)]) == text
	}
	switch {
	case isJPEG(raw):
		return "JPEG"
	case isPNG(raw):
		return "PNG"
	case has(0, "RIFF") && has(8, "WEBP"):
		return "WebP"
	case has(0, "RIFF") && has(8, "WAVE"):
		return "WAV"
	case has(0, "RIFF") && has(8, "AVI "):
		return "AVI"
	case has(4, "ftyp"):
		switch {
		case has(8, "heic"), has(8, "heix"), has(8, "mif1"):
			return "HEIC"
		case has(8, "avif"):
			return "AVIF"
		case has(8, "qt  "):
			return "MOV"
		case has(8, "M4A "):
			return "M4A"
		}
		return "MP4"
	case has(0, "%PDF-"):
		return "PDF"
	case has(0, "GIF8"):
		return "GIF"
	case has(0, "II*\x00"), has(0, "MM\x00*"):
		return "TIFF"
	case has(0, "ID3"), len(raw) > 1 && raw[0] == 0xFF && raw[1]&0xE6 == 0xE2:
		return "MP3"
	case has(0, "fLaC"):
		return "FLAC"
	}
	return ""
}

// riffStore finds the "C2PA" chunk of WebP, WAV and AVI files.
func riffStore(raw []byte) (*embeddedStore, error) {
	var store *embeddedStore
	for pos := 12; len(raw)-pos >= 8; {
		size := uint64(binary.LittleEndian.Uint32(raw[pos+4:]))
		// #nosec G115 -- at least eight bytes are left
		if size > uint64(len(raw)-pos-8) {
			return store, malformed("the RIFF structure is not readable")
		}
		end := pos + 8 + int(size) // #nosec G115 -- size fits in the bytes that are left
		if string(raw[pos:pos+4]) == "C2PA" {
			if store != nil {
				return store, malformed("the file carries more than one manifest store")
			}
			store = &embeddedStore{data: raw[pos+8 : end], start: pos, end: min(end+int(size&1), len(raw))} // #nosec G115 -- 0 or 1
			if _, _, n, err := readBox(store.data); err == nil && n < len(store.data) && len(bytes.Trim(store.data[n:], "\x00")) == 0 {
				store.data = store.data[:n] // padding
			}
		}
		pos = end + int(size&1) // #nosec G115 -- 0 or 1
	}
	return store, nil
}

// bmffUUID marks the box of a manifest store in MP4, MOV, HEIC and AVIF.
var bmffUUID = []byte{0xD8, 0xFE, 0xC3, 0xD6, 0x1B, 0x0E, 0x48, 0x3C, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7E, 0xC4, 0x81}

type bmffBox struct {
	kind       string
	start, end int
}

const maxBMFFBoxes = 10000

func bmffBoxes(raw []byte) ([]bmffBox, error) {
	var boxes []bmffBox
	for pos := 0; pos < len(raw); {
		kind, _, size, err := readBox(raw[pos:])
		if err != nil || len(boxes) == maxBMFFBoxes {
			return boxes, malformed("the structure of the file is not readable")
		}
		boxes = append(boxes, bmffBox{kind, pos, pos + size})
		pos += size
	}
	return boxes, nil
}

func (b bmffBox) isCredential(raw []byte) bool {
	return b.kind == "uuid" && b.end-b.start >= 24 && bytes.Equal(raw[b.start+8:b.start+24], bmffUUID)
}

func bmffStore(raw []byte) (*embeddedStore, error) {
	boxes, err := bmffBoxes(raw)
	var store *embeddedStore
	for _, b := range boxes {
		if !b.isCredential(raw) {
			continue
		}
		// After the UUID: version and flags, the purpose, and a file offset.
		body := raw[b.start+24 : b.end]
		if len(body) < 4 {
			return store, malformed("the credential box is not readable")
		}
		purpose, rest, ok := bytes.Cut(body[4:], []byte{0})
		if !ok || string(purpose) != "manifest" {
			continue
		}
		if store != nil || len(rest) < 8 {
			return &embeddedStore{}, malformed("the file carries more than one manifest store")
		}
		store = &embeddedStore{data: rest[8:], start: b.start, end: b.end, bmff: true}
	}
	return store, err
}

// looseStore finds a manifest store in a file type whose structure is not
// checked here. Its content hash cannot be checked either.
func looseStore(raw []byte) (*embeddedStore, error) {
	for pos := 0; ; {
		at := bytes.Index(raw[pos:], []byte("jumb"))
		if at < 0 {
			return nil, nil
		}
		pos += at + 4
		start := pos - 8
		if start < 0 || !isStoreStart(raw[start:]) {
			continue
		}
		_, _, size, err := readBox(raw[start:])
		if err != nil {
			return nil, err
		}
		return &embeddedStore{data: raw[start : start+size], start: start, end: start + size, loose: true}, nil
	}
}

// Boxes that a signer may leave out, because they hold nothing that is shown.
var bmffMayLeaveOut = []string{"/ftyp", "/mfra", "/free", "/skip"}

// checkBMFFHash compares an MP4-like file with the signed c2pa.hash.bmff.
func checkBMFFHash(label string, binding map[any]any, claimAlg string, raw []byte) (problem string, err error) {
	alg := claimAlg
	if own, present := binding["alg"].(string); present {
		alg = own
	}
	h, err := newHash(alg)
	if err != nil {
		return "", err
	}
	if merkle, present := binding["merkle"]; present && merkle != nil {
		return "", unsupported("a video that is signed in pieces")
	}
	want, _ := binding["hash"].([]byte)
	exclusions, _ := binding["exclusions"].([]any)
	leftOut := map[string]bool{}
	for _, entry := range exclusions {
		rule, _ := entry.(map[any]any)
		path, _ := rule["xpath"].(string)
		for _, key := range []string{"length", "subset", "version", "flags"} {
			if value := rule[key]; value != nil {
				return "", unsupported("a content hash that leaves out parts of a box")
			}
		}
		if path == "/uuid" {
			data, _ := rule["data"].([]any)
			if len(data) != 1 {
				return "", unsupported("a content hash that leaves out other boxes")
			}
			match, _ := data[0].(map[any]any)
			at, _ := match["offset"].(int64)
			if value, _ := match["value"].([]byte); at != 8 || !bytes.Equal(value, bmffUUID) {
				return "", unsupported("a content hash that leaves out other boxes")
			}
		} else if !slices.Contains(bmffMayLeaveOut, path) || rule["data"] != nil {
			return "", unsupported("a content hash that leaves out other boxes")
		}
		leftOut[path] = true
	}
	boxes, err := bmffBoxes(raw)
	if err != nil {
		return "", err
	}
	withPlace := label != "c2pa.hash.bmff" // since version 2
	for _, b := range boxes {
		if b.kind == "uuid" {
			if leftOut["/uuid"] && b.isCredential(raw) {
				continue
			}
		} else if leftOut["/"+b.kind] {
			continue
		}
		if withPlace {
			h.Write(binary.BigEndian.AppendUint64(nil, uint64(b.start))) // #nosec G115 -- a place in the file
		}
		h.Write(raw[b.start:b.end])
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return "the file changed after signing", nil
	}
	return "", nil
}

// checkDeclaredFrames reports pictures of a call or upload that say of
// themselves that AI made them.
func (s *Shield) checkDeclaredFrames(event *core.SecurityEvent) {
	frames, _ := event.Details["frames"].([]any)
	if len(event.RawData) > 0 && mediaFormat(event.RawData) != "" {
		frames = append([]any{event.RawData}, frames...)
	}
	for _, frame := range frames[:min(len(frames), maxCredentialFrames)] {
		raw := frameBytes(frame)
		if len(raw) == 0 || len(raw) > maxCredentialMedia {
			continue
		}
		o := s.media.Check(raw)
		if o.AI == "no" {
			continue
		}
		severity, step := core.SeverityInfo, ""
		if who := getStringDetail(event, "claimed_identity"); who != "" {
			severity, step = core.SeverityMedium, fmt.Sprintf(" It is used to show that somebody is %q. Check the person in another way.", core.PlainText(who, 100))
		}
		s.raiseAlert(event, severity, "Media Declared As AI-Made",
			fmt.Sprintf("A picture in this event says of itself that AI made %s. This stands in %s.%s The mark is about origin only. A file without a mark is not proven real.", madeBy(o), o.Proof, step),
			"declared_ai_media")
		return
	}
}

// checkDeclaredFiles does the same for the files of a message. The reader of
// the mail looked at them, because their contents do not travel with the event.
func (s *Shield) checkDeclaredFiles(event *core.SecurityEvent, text string) {
	files, _ := event.Details["attachment_details"].([]any)
	for _, entry := range files[:min(len(files), maxAttachments)] {
		file, _ := entry.(map[string]any)
		ai, _ := file["ai_made"].(string)
		if ai != aiWhole && ai != aiPart {
			continue
		}
		name, _ := file["name"].(string)
		proof, _ := file["ai_declared_by"].(string)
		severity, step := core.SeverityInfo, ""
		if valuable.MatchString(text) || asksForSecretData(text) {
			severity = core.SeverityMedium
			if from := messageOrigin(event); from.proven && !isFreeMail(from.domain) {
				severity = core.SeverityLow // many shops use such pictures in their mail
			}
			step = " The message also talks about money, a password or an identity. Do not take the file as a proof of anything."
		}
		s.raiseAlert(event, severity, "Media Declared As AI-Made",
			fmt.Sprintf("The file %q in a message from %s says of itself that AI made %s. This stands in %s.%s The mark is about origin only. A file without a mark is not proven real.",
				core.PlainText(name, 100), shownSender(event), madeBy(MediaOrigin{AI: ai}), core.PlainText(proof, 100), step),
			"declared_ai_media")
		return
	}
}

// maxAttachments is how many files of a message are judged.
const maxAttachments = 50

func madeBy(o MediaOrigin) string {
	text := "all of it"
	if o.AI == aiPart {
		text = "a part of it"
	}
	if o.Maker != "" {
		text += fmt.Sprintf(" with %q", o.Maker)
	}
	return text
}
