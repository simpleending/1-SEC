package deepfake

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// These credentials are built here with throwaway keys, following the C2PA
// specification. They are not files produced by another C2PA implementation.

type pair struct{ key, value any }

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
}

func enc(value any) []byte {
	switch v := value.(type) {
	case nil:
		return []byte{0xF6}
	case int:
		if v < 0 {
			return cborHead(1, -1-v)
		}
		return cborHead(0, v)
	case []byte:
		return append(cborHead(2, len(v)), v...)
	case string:
		return append(cborHead(3, len(v)), v...)
	case []any:
		out := cborHead(4, len(v))
		for _, item := range v {
			out = append(out, enc(item)...)
		}
		return out
	case []pair:
		out := cborHead(5, len(v))
		for _, p := range v {
			out = append(append(out, enc(p.key)...), enc(p.value)...)
		}
		return out
	}
	panic("unencodable")
}

func box(kind string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+8)), kind...), body...)
}

func super(kind, label string, parts ...[]byte) []byte {
	desc := box("jumd", []byte(kind), jumbfTypeSuffix, []byte{3}, []byte(label), []byte{0})
	return box("jumb", append([][]byte{desc}, parts...)...)
}

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestCA(t testing.TB) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert, key}
}

func (ca testCA) issue(t testing.TB, public any, change func(*x509.Certificate)) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{"Example News"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// credential describes one image to sign; the hooks break a single rule each.
type credential struct {
	image      []byte
	key        crypto.Signer
	alg        int
	certs      []any
	v1         bool
	padding    int                           // extra assertion bytes, to force several JPEG segments
	exclude    func(start, length int) []any // replaces the honest exclusion
	assertions func(boxes [][]byte) [][]byte // changes the store after the claim is made
	store      func(manifest []byte) []byte  // replaces the store content
	hashLabel  string
}

func signCOSE(t testing.TB, c credential, payload []byte) []byte {
	t.Helper()
	protected := enc([]pair{{1, c.alg}, {33, c.certs}})
	signed := enc([]any{"Signature1", protected, []byte{}, payload}) // independent of sigStructure
	var sig []byte
	var err error
	switch key := c.key.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(key, signed)
	default:
		hash := coseHashes[int64(c.alg)]
		h := hash.New()
		h.Write(signed)
		if ec, ok := key.(*ecdsa.PrivateKey); ok {
			r, s, signErr := ecdsa.Sign(rand.Reader, ec, h.Sum(nil))
			if signErr != nil {
				t.Fatal(signErr)
			}
			size := (ec.Curve.Params().BitSize + 7) / 8
			sig = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		} else {
			sig, err = key.Sign(rand.Reader, h.Sum(nil), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{0xD2}, enc([]any{protected, []pair{}, nil, sig})...)
}

func embed(img, store []byte) (out []byte, start, length int) {
	var wrapped []byte
	if isPNG(img) {
		start = 33 // after the signature and IHDR
		chunk := append([]byte("caBX"), store...)
		wrapped = append(binary.BigEndian.AppendUint32(nil, uint32(len(store))), chunk...)
		wrapped = binary.BigEndian.AppendUint32(wrapped, crc32.ChecksumIEEE(chunk))
	} else {
		start = 2
		header, body := store[:8], store[8:]
		for sequence := uint32(1); len(body) > 0; sequence++ {
			part := body[:min(len(body), 60000)]
			body = body[len(part):]
			wrapped = append(wrapped, 0xFF, 0xEB)
			wrapped = binary.BigEndian.AppendUint16(wrapped, uint16(2+8+8+len(part)))
			wrapped = append(wrapped, 'J', 'P', 2, 0x11)
			wrapped = binary.BigEndian.AppendUint32(wrapped, sequence)
			wrapped = append(append(wrapped, header...), part...)
		}
	}
	return append(append(append([]byte{}, img[:start]...), wrapped...), img[start:]...), start, len(wrapped)
}

func (c credential) sign(t testing.TB) []byte {
	t.Helper()
	const name = "urn:c2pa:test"
	if c.hashLabel == "" {
		c.hashLabel = "c2pa.hash.data"
	}
	sum := sha256.Sum256(c.image)
	length := 0
	for range 8 {
		start := 2
		if isPNG(c.image) {
			start = 33
		}
		exclusions := []any{[]pair{{"start", start}, {"length", length}}}
		if c.exclude != nil {
			exclusions = c.exclude(start, length)
		}
		boxes := [][]byte{
			super("cbor", "c2pa.actions", box("cbor", enc([]pair{{"actions", []any{}}, {"pad", make([]byte, c.padding)}}))),
			super("cbor", c.hashLabel, box("cbor", enc([]pair{{"exclusions", exclusions}, {"alg", "sha256"}, {"hash", sum[:]}, {"pad", []byte{0}}}))),
		}
		var refs []any
		for i, label := range []string{"c2pa.actions", c.hashLabel} {
			h := sha256.Sum256(boxes[i][8:])
			prefix := "self#jumbf="
			if i == 1 {
				prefix += "/c2pa/" + name + "/"
			}
			refs = append(refs, []pair{{"url", prefix + "c2pa.assertions/" + label}, {"hash", h[:]}})
		}
		label, list := "c2pa.claim.v2", "created_assertions"
		if c.v1 {
			label, list = "c2pa.claim", "assertions"
		}
		claim := enc([]pair{{"instanceID", "xmp:iid:1"}, {"signature", "self#jumbf=c2pa.signature"}, {list, refs}, {"alg", "sha256"}})
		if c.assertions != nil {
			boxes = c.assertions(boxes)
		}
		manifest := super("c2ma", name,
			super("c2as", "c2pa.assertions", boxes...),
			super("c2cl", label, box("cbor", claim)),
			super("c2cs", "c2pa.signature", box("cbor", signCOSE(t, c, claim))))
		store := super("c2pa", "c2pa", manifest)
		if c.store != nil {
			store = c.store(manifest)
		}
		out, _, got := embed(c.image, store)
		if got == length {
			return out
		}
		length = got
	}
	t.Fatal("credential size did not settle")
	return nil
}

func testImages(t testing.TB) (jpg, pngImage []byte) {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 32, 32))
	for i := range img.Pix {
		img.Pix[i] = byte(i)
	}
	var a, b bytes.Buffer
	if jpeg.Encode(&a, img, nil) != nil || png.Encode(&b, img) != nil {
		t.Fatal("encode")
	}
	return a.Bytes(), b.Bytes()
}

func ecCredential(t testing.TB, ca testCA, img []byte) credential {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return credential{image: img, key: key, alg: -7, certs: []any{ca.issue(t, key.Public(), nil)}}
}

func checkerFor(ca testCA) *credentialChecker {
	c := &credentialChecker{anchors: x509.NewCertPool(), now: time.Now}
	c.anchors.AddCert(ca.cert)
	return c
}

func expect(t *testing.T, c *credentialChecker, raw []byte, want credentialOutcome, detail string) {
	t.Helper()
	got := c.check(raw)
	if got.outcome != want || !strings.Contains(got.detail, detail) {
		t.Fatalf("outcome %d (%s), want %d (%s)", got.outcome, got.detail, want, detail)
	}
}

func TestCredentialAlgorithmsAndContainers(t *testing.T) {
	ca := newTestCA(t)
	jpg, pngImage := testImages(t)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		key crypto.Signer
		alg int
	}{"ES256": {p256, -7}, "ES384": {p384, -35}, "ES512": {p521, -36}, "PS256": {rsaKey, -37}, "PS384": {rsaKey, -38}, "PS512": {rsaKey, -39}, "EdDSA": {ed, -8}} {
		for container, img := range map[string][]byte{"jpeg": jpg, "png": pngImage} {
			for _, v1 := range []bool{false, true} {
				t.Run(name+"/"+container, func(t *testing.T) {
					c := credential{image: img, key: tc.key, alg: tc.alg, v1: v1, padding: 70000, certs: []any{ca.issue(t, tc.key.Public(), nil)}}
					signed := c.sign(t)
					if _, _, err := image.Decode(bytes.NewReader(signed)); err != nil {
						t.Fatalf("fixture is not a valid image: %v", err)
					}
					expect(t, checkerFor(ca), signed, credentialTrusted, "")
					if got := checkerFor(ca).check(signed); got.signer != "Example News" {
						t.Fatalf("signer %q", got.signer)
					}
					expect(t, checkerFor(newTestCA(t)), signed, credentialUntrusted, "trust anchor")
					signed[len(signed)-20] ^= 1
					expect(t, checkerFor(ca), signed, credentialTampered, "image bytes changed")
				})
			}
		}
	}
}

func TestCredentialTampering(t *testing.T) {
	ca := newTestCA(t)
	c := checkerFor(ca)
	jpg, pngImage := testImages(t)
	for name, img := range map[string][]byte{"jpeg": jpg, "png": pngImage} {
		t.Run(name, func(t *testing.T) {
			expect(t, c, img, credentialNone, "")

			good := ecCredential(t, ca, img).sign(t)
			expect(t, c, append(bytes.Clone(good), "appended"...), credentialTampered, "image bytes changed")
			expect(t, c, append(append(bytes.Clone(good[:2]), 0xFF, 0xFE, 0, 3, 'x'), good[2:]...),
				map[string]credentialOutcome{"jpeg": credentialTampered, "png": credentialUnsupported}[name], "")

			hidden := func(edit func(start, length int) (int, int)) []byte {
				cr := ecCredential(t, ca, img)
				cr.exclude = func(start, length int) []any {
					s, l := edit(start, length)
					return []any{[]pair{{"start", s}, {"length", l}}}
				}
				return cr.sign(t)
			}
			// The signer's own exclusion must not reach image bytes, on either side.
			expect(t, c, hidden(func(s, l int) (int, int) { return s, l + 1 }), credentialTampered, "not part of the credential")
			expect(t, c, hidden(func(s, l int) (int, int) { return s - 1, l + 1 }), credentialTampered, "not part of the credential")
			expect(t, c, hidden(func(s, l int) (int, int) { return s, 1 << 30 }), credentialTampered, "not part of the credential")
			expect(t, c, hidden(func(s, l int) (int, int) { return -1, l }), credentialMalformed, "exclusions")

			cr := ecCredential(t, ca, img)
			cr.assertions = func(b [][]byte) [][]byte {
				b[0] = bytes.Replace(b[0], []byte("actions"), []byte("actionz"), 2)
				return b
			}
			expect(t, c, cr.sign(t), credentialTampered, "missing")
			cr.assertions = func(b [][]byte) [][]byte { return b[1:] }
			expect(t, c, cr.sign(t), credentialTampered, "missing")
			cr.padding = 9
			cr.assertions = func(b [][]byte) [][]byte { b[0][len(b[0])-1] ^= 1; return b }
			expect(t, c, cr.sign(t), credentialTampered, "assertion was changed")
			cr.assertions = func(b [][]byte) [][]byte { return append(b, super("json", "extra", box("json", []byte("{}")))) }
			expect(t, c, cr.sign(t), credentialTampered, "not signed")
			cr.assertions = nil

			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			cr.certs = []any{ca.issue(t, other.Public(), nil)}
			expect(t, c, cr.sign(t), credentialTampered, "signature does not match")
		})
	}
}

func TestCredentialMalformedAndUnsupported(t *testing.T) {
	ca := newTestCA(t)
	c := checkerFor(ca)
	jpg, pngImage := testImages(t)
	base := func() credential { return ecCredential(t, ca, jpg) }

	cr := base()
	cr.hashLabel = "c2pa.hash.boxes"
	expect(t, c, cr.sign(t), credentialUnsupported, "content binding")
	cr = base()
	cr.hashLabel = "c2pa.other"
	expect(t, c, cr.sign(t), credentialMalformed, "exactly one content hash")
	cr = base()
	cr.store = func(m []byte) []byte {
		return super("c2pa", "c2pa", bytes.Replace(m, []byte("c2ma"), []byte("c2um"), 1))
	}
	expect(t, c, cr.sign(t), credentialUnsupported, "update")
	cr = base()
	cr.store = func([]byte) []byte { return super("c2pa", "c2pa") }
	expect(t, c, cr.sign(t), credentialMalformed, "empty")
	cr = base()
	cr.store = func(m []byte) []byte { return append(super("c2pa", "c2pa", m), "hidden data"...) }
	expect(t, c, cr.sign(t), credentialMalformed, "exactly")
	cr = base()
	cr.certs = []any{}
	expect(t, c, cr.sign(t), credentialMalformed, "certificate chain")
	cr = base()
	cr.certs = []any{[]byte("junk")}
	expect(t, c, cr.sign(t), credentialMalformed, "certificate")
	expect(t, c, []byte("\x00\x00\x00\x18ftypmp42"), credentialUnsupported, "JPEG and PNG")

	// Two stores, and store segments split by another segment.
	good := base().sign(t)
	store, err := findStore(good)
	if err != nil {
		t.Fatal(err)
	}
	twice := append(append(bytes.Clone(good[:store.end]), good[store.start:store.end]...), good[store.end:]...)
	expect(t, c, twice, credentialMalformed, "more than one")
	cr = base()
	cr.padding = 70000
	long := cr.sign(t)
	first := 2 + 2 + int(binary.BigEndian.Uint16(long[4:]))
	expect(t, c, append(append(bytes.Clone(long[:first]), 0xFF, 0xFE, 0, 3, 'x'), long[first:]...), credentialMalformed, "not adjacent")

	// The bytes that a PNG checksum occupies cannot carry unsigned data either.
	cr = ecCredential(t, ca, pngImage)
	signed := cr.sign(t)
	store, _ = findStore(signed)
	signed[store.end-1] ^= 1
	expect(t, c, signed, credentialMalformed, "checksum")
}

func TestCredentialSignerTrust(t *testing.T) {
	ca := newTestCA(t)
	jpg, _ := testImages(t)
	for name, tc := range map[string]struct {
		change func(*x509.Certificate)
		want   credentialOutcome
		detail string
	}{
		"document signing": {func(c *x509.Certificate) {
			c.ExtKeyUsage, c.UnknownExtKeyUsage = nil, signingPurposes[1:2]
		}, credentialTrusted, ""},
		"expired":         {func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }, credentialUntrusted, "not valid today"},
		"web server":      {func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, credentialUntrusted, "not issued for signing"},
		"any purpose":     {func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, credentialUntrusted, "not issued for signing"},
		"no purpose":      {func(c *x509.Certificate) { c.ExtKeyUsage = nil }, credentialUntrusted, "not issued for signing"},
		"wrong key usage": {func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }, credentialUntrusted, "not a signing certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			cr := ecCredential(t, ca, jpg)
			cr.certs = []any{ca.issue(t, cr.key.Public(), tc.change)}
			expect(t, checkerFor(ca), cr.sign(t), tc.want, tc.detail)
		})
	}

	// A chain through an intermediate, with and without a purpose limit.
	for _, limited := range []bool{false, true} {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der := ca.issue(t, key.Public(), func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage, c.ExtKeyUsage = true, true, x509.KeyUsageCertSign, nil
			if limited {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			}
		})
		cert, _ := x509.ParseCertificate(der)
		cr := ecCredential(t, ca, jpg)
		cr.certs = []any{testCA{cert, key}.issue(t, cr.key.Public(), nil), der}
		want := credentialTrusted
		if limited {
			want = credentialUntrusted
		}
		expect(t, checkerFor(ca), cr.sign(t), want, "")
	}
}

func credentialShield(t *testing.T, ca testCA) (*Shield, *core.AlertPipeline) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "anchors.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	pipe := core.NewAlertPipeline(zerolog.Nop(), 100)
	s := New()
	if err := s.Start(context.Background(), nil, pipe, credentialConfig(map[string]any{"trust_anchors": path})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s, pipe
}

func credentialConfig(value any) *core.Config {
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"content_credentials": value}}
	return cfg
}

func TestCredentialAlerts(t *testing.T) {
	ca := newTestCA(t)
	jpg, pngImage := testImages(t)
	trusted := ecCredential(t, ca, jpg).sign(t)
	untrusted := ecCredential(t, newTestCA(t), jpg).sign(t)
	tamperedImage := append(bytes.Clone(trusted), 'x')

	s, pipe := credentialShield(t, ca)
	ev := core.NewSecurityEvent("fixture", "video_analysis", core.SeverityInfo, "frames")
	ev.RawData = []byte(`{"a":"collector line, not media"}`)
	frame := func(b []byte) any { return base64.StdEncoding.EncodeToString(b) }
	ev.Details["frames"] = []any{frame(trusted), frame(untrusted), tamperedImage, tamperedImage, frame(pngImage), "***"}
	if err := s.HandleEvent(ev); err != nil {
		t.Fatal(err)
	}
	if got, want := s.ContentCredentialStats(), (ContentCredentialStats{Enabled: true, None: 1, Trusted: 1, Untrusted: 1, Tampered: 2, Unsupported: 1}); got != want {
		t.Fatalf("stats %+v, want %+v", got, want)
	}
	seen := map[string]*core.Alert{}
	for _, a := range pipe.GetAlerts(core.SeverityInfo, 100) {
		if seen[a.Type] != nil {
			t.Fatalf("%s reported twice for one event", a.Type)
		}
		seen[a.Type] = a
	}
	for kind, wording := range map[string]string{
		"content_credentials_trusted":     "does not prove that what it shows is true",
		"content_credentials_untrusted":   "does not prove that what it shows is true",
		"content_credentials_tampered":    "2 of 6",
		"content_credentials_unsupported": "Nothing about the image's origin was established",
	} {
		if a := seen[kind]; a == nil || !a.ObservationOnly || !strings.Contains(a.Description, wording) {
			t.Fatalf("%s: missing, able to drive a response, or misworded: %+v", kind, a)
		}
	}
}

// Three smooth, similar frames trip the existing heuristic. A valid credential
// must leave that finding in place.
func TestValidCredentialDoesNotSuppressHeuristic(t *testing.T) {
	ca := newTestCA(t)
	s, pipe := credentialShield(t, ca)
	var frames []any
	for step := range 3 {
		img := image.NewGray(image.Rect(0, 0, 64, 64))
		for n := range img.Pix {
			img.Pix[n] = byte(32 + (n % 32) + 6*step)
		}
		var out bytes.Buffer
		if err := png.Encode(&out, img); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, ecCredential(t, ca, out.Bytes()).sign(t))
	}
	ev := core.NewSecurityEvent("fixture", "video_analysis", core.SeverityInfo, "frames")
	ev.Details["frames"] = frames
	_ = s.HandleEvent(ev)
	kinds := map[string]bool{}
	for _, a := range pipe.GetAlerts(core.SeverityInfo, 100) {
		kinds[a.Type] = true
	}
	if s.ContentCredentialStats().Trusted != 3 || !kinds["content_credentials_trusted"] || !kinds["deepfake_video"] {
		t.Fatalf("stats %+v, alerts %v", s.ContentCredentialStats(), kinds)
	}
}

func TestCredentialConfigAndDefaultOff(t *testing.T) {
	ca := newTestCA(t)
	jpg, _ := testImages(t)
	pipe := core.NewAlertPipeline(zerolog.Nop(), 100)
	s := startedShield(t, pipe)
	ev := core.NewSecurityEvent("fixture", "video_analysis", core.SeverityInfo, "frame")
	ev.RawData = append(ecCredential(t, ca, jpg).sign(t), 'x')
	_ = s.HandleEvent(ev)
	if len(pipe.GetAlerts(core.SeverityInfo, 100)) != 0 || s.ContentCredentialStats() != (ContentCredentialStats{}) {
		t.Fatal("credentials were checked without being configured")
	}
	write := func(data []byte) string {
		path := filepath.Join(t.TempDir(), "anchors.pem")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	for name, bad := range map[string]any{
		"null":            nil,
		"empty":           map[string]any{},
		"missing file":    map[string]any{"trust_anchors": filepath.Join(t.TempDir(), "absent")},
		"no certificate":  map[string]any{"trust_anchors": write([]byte("hello"))},
		"broken entry":    map[string]any{"trust_anchors": write(append(bytes.Clone(good), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})...))},
		"cut off":         map[string]any{"trust_anchors": write(append(bytes.Clone(good), good[:100]...))},
		"unknown setting": map[string]any{"trust_anchors": write(good), "trust_anchor": "x"},
	} {
		if err := New().Start(context.Background(), nil, nil, credentialConfig(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCBORLimits(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":           nil,
		"huge array":      {0x9B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"huge bytes":      {0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"deep":            bytes.Repeat([]byte{0x81}, 1000),
		"many items":      append([]byte{0x99, 0xFF, 0xFF}, make([]byte, 0xFFFF)...),
		"repeated key":    {0xA2, 0x01, 0x01, 0x01, 0x02},
		"trailing":        {0x01, 0x01},
		"no end":          {0x9F, 0x01},
		"stray break":     {0xFF},
		"half entry":      {0xBF, 0x01, 0xFF},
		"mixed chunks":    {0x5F, 0x61, 'a', 0xFF},
		"endless integer": {0x1F, 0xFF},
		"unhashable key":  {0xA1, 0x80, 0x01},
		"invalid text":    {0x61, 0xFF},
		"reserved length": {0x1C},
	} {
		if _, err := decodeCBOR(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// {"a": [1, h'0203', "bc"]} with every container and string left open-ended.
	got, err := decodeCBOR([]byte{0xBF, 0x61, 'a', 0x9F, 0x01, 0x5F, 0x41, 2, 0x41, 3, 0xFF, 0x7F, 0x61, 'b', 0x61, 'c', 0xFF, 0xFF, 0xFF})
	if want := (map[any]any{"a": []any{int64(1), []byte{2, 3}, "bc"}}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("open-ended CBOR = %v, %v", got, err)
	}
}

func FuzzCredentials(f *testing.F) {
	ca := newTestCA(f)
	c := checkerFor(ca)
	jpg, pngImage := testImages(f)
	for _, img := range [][]byte{jpg, pngImage} {
		f.Add(img)
		f.Add(ecCredential(f, ca, img).sign(f))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if c.check(data).outcome != credentialTrusted {
			return
		}
		store, err := findStore(data)
		if err != nil {
			t.Fatal(err)
		}
		rest := append(bytes.Clone(data[:store.start]), data[store.end:]...)
		if !bytes.Equal(rest, jpg) && !bytes.Equal(rest, pngImage) {
			t.Fatal("changed image bytes were accepted as signed")
		}
	})
}

func FuzzJUMBF(f *testing.F) {
	f.Add(super("c2pa", "c2pa", super("c2ma", "m", box("cbor", []byte{1})))[8:])
	f.Fuzz(func(t *testing.T, data []byte) {
		budget := maxJUMBFBoxes
		_, _ = parseJUMBF(data, 0, &budget)
	})
}

func FuzzCBOR(f *testing.F) {
	f.Add(enc([]pair{{"a", []any{1, -2, nil, []byte{3}}}, {5, "text"}}))
	f.Add([]byte{0xD2, 0x84, 0x40, 0xA0, 0xF6, 0x40})
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = decodeCBOR(data) })
}

// Checking against a huge unverified key would hold up every module.
func TestCredentialRefusesHugeIssuerKeys(t *testing.T) {
	ca := newTestCA(t)
	jpg, pngImage := testImages(t)
	huge := &rsa.PublicKey{N: new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), 200000), 0, 1), E: 65537}
	cr := ecCredential(t, ca, jpg)
	cr.certs = append(cr.certs, ca.issue(t, huge, nil))
	started := time.Now()
	expect(t, checkerFor(ca), cr.sign(t), credentialUnsupported, "key size")
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("took %s", took)
	}

	// A cut-off image without a credential says nothing about credentials.
	expect(t, checkerFor(ca), pngImage[:len(pngImage)-12], credentialUnsupported, "damaged")
}
