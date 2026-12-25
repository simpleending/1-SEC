package dsse

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeKey(t *testing.T, public any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func envelope(payloadType string, payload []byte, sigs ...[]byte) []byte {
	list := []map[string]string{}
	for _, s := range sigs {
		list = append(list, map[string]string{"keyid": "hint", "sig": base64.StdEncoding.EncodeToString(s)})
	}
	out, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload), "signatures": list})
	return out
}

// The encoding example published in the DSSE specification.
func TestSpecificationVector(t *testing.T) {
	if got := string(PAE("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatalf("PAE = %q", got)
	}
}

func TestVerifyEachKeyType(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"a":1}`)
	signed := PAE("text/x", payload)
	h256, h384 := sha256.Sum256(signed), sha512.Sum384(signed)
	must := func(sig []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	for name, tc := range map[string]struct {
		public crypto.PublicKey
		sig    []byte
	}{
		"p256":      {&p256.PublicKey, must(ecdsa.SignASN1(rand.Reader, p256, h256[:]))},
		"p384":      {&p384.PublicKey, must(ecdsa.SignASN1(rand.Reader, p384, h384[:]))},
		"ed25519":   {ed.Public(), ed25519.Sign(ed, signed)},
		"rsa-pkcs1": {&rsaKey.PublicKey, must(rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h256[:]))},
		"rsa-pss":   {&rsaKey.PublicKey, must(rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, h256[:], nil))},
	} {
		t.Run(name, func(t *testing.T) {
			keys, err := LoadKeys([]string{writeKey(t, &other.PublicKey), writeKey(t, tc.public)})
			if err != nil {
				t.Fatal(err)
			}
			verify := func(data []byte, keys []crypto.PublicKey) error {
				e, err := Parse(data)
				if err != nil {
					t.Fatal(err)
				}
				return e.Verify(keys)
			}
			if err := verify(envelope("text/x", payload, tc.sig), keys); err != nil {
				t.Fatalf("good signature: %v", err)
			}
			if err := verify(envelope("text/x", payload, []byte("junk"), tc.sig), keys); err != nil {
				t.Fatalf("second signature is good: %v", err)
			}
			for what, bad := range map[string][]byte{
				"payload changed": envelope("text/x", []byte(`{"a":2}`), tc.sig),
				"type changed":    envelope("text/y", payload, tc.sig),
			} {
				if err := verify(bad, keys); !errors.Is(err, ErrSignature) {
					t.Fatalf("%s: %v", what, err)
				}
			}
			if err := verify(envelope("text/x", payload, tc.sig), keys[:1]); !errors.Is(err, ErrSignature) {
				t.Fatalf("unknown key: %v", err)
			}
			if err := verify(envelope("text/x", payload), keys); !errors.Is(err, ErrUnsigned) {
				t.Fatalf("unsigned: %v", err)
			}
		})
	}
}

func TestParseRejectsHostileInput(t *testing.T) {
	many := make([][]byte, maxSignatures+1)
	for i := range many {
		many[i] = []byte{1}
	}
	for name, data := range map[string][]byte{
		"empty":           nil,
		"not json":        []byte("fixture-attestation"),
		"null":            []byte("null"),
		"no payload":      []byte(`{"payloadType":"x","signatures":[]}`),
		"bad base64":      []byte(`{"payloadType":"x","payload":"***"}`),
		"empty signature": []byte(`{"payloadType":"x","payload":"YQ==","signatures":[{"sig":""}]}`),
		"trailing data":   append(envelope("x", []byte("a")), "{}"...),
		"many signatures": envelope("x", []byte("a"), many...),
		"oversized":       []byte(strings.Repeat(" ", MaxEnvelopeBytes+1)),
	} {
		if _, err := Parse(data); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoadKeysRejectsUnusableFiles(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	der, _ := x509.MarshalPKCS8PrivateKey(good)
	goodPEM, _ := os.ReadFile(writeKey(t, &good.PublicKey))
	for name, paths := range map[string][]string{
		"none":        nil,
		"missing":     {filepath.Join(dir, "absent")},
		"folder":      {dir},
		"empty":       {write("empty", nil)},
		"private key": {write("private", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))},
		"garbage der": {write("garbage", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}))},
		"tail":        {write("tail", append(goodPEM, "left over"...))},
		"weak rsa":    {writeKey(t, &small.PublicKey)},
		"p521":        {writeKey(t, &p521.PublicKey)},
		"oversized":   {write("big", make([]byte, maxKeyFileBytes+1))},
	} {
		if _, err := LoadKeys(paths); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add(envelope("x", []byte("a"), []byte("b")))
	f.Fuzz(func(t *testing.T, data []byte) {
		if e, err := Parse(data); err == nil && e.Verify([]crypto.PublicKey{public}) == nil {
			t.Fatal("unsigned input verified")
		}
	})
}
