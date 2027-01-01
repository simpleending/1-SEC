package cryptoscan

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const lockedBytes = "LOCKEDLOCKEDLOCKED"

func be32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

func javaText(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

// javaFile writes a store as Java does. Each entry starts with its kind.
func javaFile(magic uint32, version int, entries ...[]byte) []byte {
	out := append(binary.BigEndian.AppendUint32(nil, magic), append(be32(version), be32(len(entries))...)...)
	for _, e := range entries {
		out = append(out, e...)
	}
	return append(out, make([]byte, 20)...) // the checksum
}

func javaCert(version int, der []byte) []byte {
	var out []byte
	if version == 2 {
		out = javaText("X.509")
	}
	return append(append(out, be32(len(der))...), der...)
}

func javaEntry(kind int, parts ...[]byte) []byte {
	return append(append(append(be32(kind), javaText("name")...), make([]byte, 8)...), bytes.Join(parts, nil)...)
}

func javaKey(version int, chain ...[]byte) []byte {
	parts := [][]byte{be32(len(lockedBytes)), []byte(lockedBytes), be32(len(chain))}
	for _, der := range chain {
		parts = append(parts, javaCert(version, der))
	}
	return javaEntry(1, parts...)
}

func derOf(tag byte, parts ...[]byte) []byte {
	b := bytes.Join(parts, nil)
	if len(b) < 128 {
		return append([]byte{tag, byte(len(b))}, b...)
	}
	return append([]byte{tag, 0x82, byte(len(b) >> 8), byte(len(b))}, b...)
}

func typed(id []byte, value ...[]byte) []byte {
	return derOf(0x30, derOf(0x06, id), derOf(0xa0, value...))
}

func bag(kind byte, value ...[]byte) []byte {
	return typed(append(bytes.Clone(pkcs12Bag), kind), value...)
}

func certBag(der []byte) []byte { return bag(3, typed(x509Kind, derOf(0x04, der))) }

func contentInfo(kind byte, value []byte) []byte {
	return typed(append(bytes.Clone(pkcs7), kind), value)
}

func openPart(bags ...[]byte) []byte { return contentInfo(1, derOf(0x04, derOf(0x30, bags...))) }

func pfx(parts ...[]byte) []byte {
	return derOf(0x30, []byte{0x02, 1, 3}, contentInfo(1, derOf(0x04, derOf(0x30, parts...))))
}

func TestReadKeyStore(t *testing.T) {
	one, two := issue(t, "one.test", ecKey(t), nil, nil).der, issue(t, "two.test", ecKey(t), nil, nil).der
	plain := must[[]byte](t)(x509.MarshalPKCS8PrivateKey(ecKey(t)))
	locked := bag(2, derOf(0x30, []byte(lockedBytes)))
	sealed := contentInfo(6, derOf(0x30, []byte(lockedBytes)))
	for _, c := range []struct {
		what         string
		data         []byte
		certs        int
		locked, open int
		missed       string
	}{
		{"JKS with a key and its chain", javaFile(jksMagic, 2, javaKey(2, one, two)), 2, 1, 0, ""},
		{"JKS with trusted certificates", javaFile(jksMagic, 2, javaEntry(2, javaCert(2, one)), javaEntry(2, javaCert(2, two))), 2, 0, 0, ""},
		{"the first version of JKS", javaFile(jksMagic, 1, javaKey(1, one), javaEntry(2, javaCert(1, two))), 2, 1, 0, ""},
		{"an empty JKS", javaFile(jksMagic, 2), 0, 0, 0, ""},
		{"JCEKS", javaFile(jceksMagic, 2, javaKey(2, one), javaEntry(2, javaCert(2, two))), 2, 1, 0, ""},
		{"JCEKS, a secret key at the end", javaFile(jceksMagic, 2, javaEntry(2, javaCert(2, one)), javaEntry(3, []byte("\xac\xed\x00\x05sealed"))), 1, 1, 0, ""},
		{"JCEKS, a secret key in the middle", javaFile(jceksMagic, 2, javaEntry(3, []byte("\xac\xed\x00\x05sealed")), javaEntry(2, javaCert(2, one))), 0, 1, 0, "1 entries stand behind a secret key"},
		{"JKS of another version", javaFile(jksMagic, 9), 0, 0, 0, "version"},
		{"PKCS#12, all open", pfx(openPart(certBag(one), certBag(two)), openPart(bag(1, plain))), 2, 0, 1, ""},
		{"PKCS#12, the key locked", pfx(openPart(certBag(one)), openPart(locked)), 1, 1, 0, ""},
		{"PKCS#12 as most programs write it", pfx(sealed, openPart(locked)), 0, 1, 0, "needs a password"},
		{"PKCS#12 with a bag in a bag", pfx(openPart(bag(6, derOf(0x30, certBag(one))))), 1, 0, 0, ""},
		{"PKCS#12 with a secret", pfx(openPart(bag(5, derOf(0x30)))), 0, 1, 0, ""},
		{"PKCS#12 that is signed", derOf(0x30, []byte{0x02, 1, 3}, contentInfo(2, derOf(0x30))), 0, 0, 0, "unusual form"},
		{"PKCS#12 with a broken part", pfx(openPart(certBag(one)), []byte{0x30, 0x82, 0x01}), 1, 0, 0, "damaged"},
	} {
		st, ok := readKeyStore(c.data)
		if !ok || len(st.certs) != c.certs || st.locked != c.locked || len(st.open) != c.open || (st.missed == "") != (c.missed == "") || !strings.Contains(st.missed, c.missed) {
			t.Errorf("%s: %v, %d certificates, %d locked, %d open, %q", c.what, ok, len(st.certs), st.locked, len(st.open), st.missed)
		}
	}
	// Cut off anywhere, a store may lose its end, but not in silence.
	for what, whole := range map[string][]byte{"JKS": javaFile(jksMagic, 2, javaKey(2, one, two)), "PKCS#12": pfx(openPart(certBag(one)), openPart(locked))} {
		for n := range len(whole) - 20 {
			if st, ok := readKeyStore(whole[:n]); ok && st.missed == "" {
				t.Errorf("%s, %d bytes: nothing is said", what, n)
			}
		}
	}
	// Other files in this form are no key store.
	for what, data := range map[string][]byte{
		"a certificate": one, "a private key": plain, "text": []byte("just some text, longer than a head"), "nothing": nil,
		"BCFKS": derOf(0x30, derOf(0x30, derOf(0x30)), derOf(0x30)), "a program of macOS": {0xfe, 0xed, 0xfa, 0xce, 0, 0, 0, 7, 0, 0, 0, 3},
	} {
		if st, ok := readKeyStore(data); ok {
			t.Errorf("%s is read as %+v", what, st)
		}
	}
	deep := derOf(0x30, certBag(one))
	for range 20 {
		deep = derOf(0x30, bag(6, deep))
	}
	if st, _ := readKeyStore(pfx(contentInfo(1, derOf(0x04, deep)))); st.missed == "" || len(st.certs) != 0 {
		t.Errorf("bags without an end: %+v", st)
	}
}

func TestKeyStoresInFolders(t *testing.T) {
	dir := t.TempDir()
	late := issue(t, "late.test", ecKey(t), nil, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) })
	fine := issue(t, "fine.test", ecKey(t), nil, nil)
	weak := must[[]byte](t)(x509.MarshalPKCS8PrivateKey(must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 1024)))) //nolint:gosec // too small on purpose
	put(t, dir, "app.jks", 0o600, javaFile(jksMagic, 2, javaKey(2, late.der)))
	put(t, dir, "server", 0o600, javaFile(jksMagic, 2, javaEntry(2, javaCert(2, fine.der)))) // known by its content
	put(t, dir, "open.pfx", 0o600, pfx(openPart(certBag(fine.der), bag(1, weak))))
	var roots [][]byte
	for range 22 {
		roots = append(roots, javaEntry(2, javaCert(2, authority(t).der)))
	}
	put(t, dir, "jdk/cacerts", 0o644, javaFile(jksMagic, 2, roots...))
	r := ScanFiles(t.Context(), []string{dir}, FileLimits{})
	if f := only(r, "key-stores"); len(f) != 1 || f[0].Status != Pass || !strings.Contains(f[0].Detail, "4 read, with 2 private keys") {
		t.Errorf("%+v", f)
	}
	if f := only(r, "cert-dates"); len(f) != 1 || !strings.Contains(f[0].Object, "app.jks") {
		t.Errorf("%+v", f)
	}
	if f := only(r, "key-size"); len(f) != 1 || !strings.Contains(f[0].Object, "open.pfx") {
		t.Errorf("%+v", f)
	}
	if len(r.Certificates) != 2 || len(r.Keys) != 2 {
		t.Errorf("%d certificates, %+v", len(r.Certificates), r.Keys)
	}
	if text := string(must[[]byte](t)(json.Marshal(r))); strings.Contains(text, lockedBytes) {
		t.Error("a part of a key is in the report")
	}
	put(t, dir, "other.p12", 0o600, pfx(contentInfo(6, derOf(0x30))))
	put(t, dir, "fips.bcfks", 0o600, derOf(0x30, derOf(0x30)))
	f := only(ScanFiles(t.Context(), []string{dir}, FileLimits{}), "key-stores")
	if len(f) != 1 || f[0].Status != NotKnown || !strings.Contains(f[0].Detail, "other.p12 (a part with certificates needs a password)") || !strings.Contains(f[0].Detail, "fips.bcfks (its form is not known)") {
		t.Errorf("%+v", f)
	}
}

func TestKeyStoreRights(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such rights")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	der := issue(t, "one.test", ecKey(t), nil, nil).der
	put(t, dir, "keys.jks", 0o644, javaFile(jksMagic, 2, javaKey(2, der), javaKey(2, der)))
	put(t, dir, "trust.jks", 0o644, javaFile(jksMagic, 2, javaEntry(2, javaCert(2, der)))) // public, and meant to be read
	if !reachable(filepath.Join(dir, "keys.jks")) {
		t.Skip("the folder for tests is closed to others")
	}
	r := ScanFiles(t.Context(), []string{dir}, FileLimits{})
	if f := only(r, "key-rights"); len(f) != 1 || f[0].Status != Fail || !strings.Contains(f[0].Object, "keys.jks") {
		t.Errorf("%+v", f)
	}
	if len(r.Keys) != 1 || r.Keys[0].Count != 2 {
		t.Errorf("%+v", r.Keys)
	}
}

// The store of this computer may hold anything, so only the form is tested.
func TestWindowsCertificates(t *testing.T) {
	r := ScanFiles(t.Context(), []string{SystemStore}, FileLimits{})
	f := status(r, "files-read")
	if runtime.GOOS != "windows" {
		if f.Status != NotKnown || len(r.Certificates) != 0 {
			t.Errorf("%+v", f)
		}
		return
	}
	if f.Status != Pass {
		t.Errorf("%+v", f)
	}
	for _, c := range r.Certificates {
		if !strings.HasPrefix(c.Where, "Windows certificate store ") || !strings.Contains(c.Where, "thumbprint") || c.SHA256 == "" {
			t.Errorf("%+v", c)
		}
	}
}

func FuzzKeyStore(f *testing.F) {
	f.Add(javaFile(jksMagic, 2, javaKey(2, []byte{0x30, 0})))
	f.Add(javaFile(jceksMagic, 2, javaEntry(3, []byte("x"))))
	f.Add(pfx(openPart(certBag([]byte{0x30, 0}), bag(2, derOf(0x30))), contentInfo(6, derOf(0x30))))
	f.Fuzz(func(t *testing.T, data []byte) {
		if st, ok := readKeyStore(data); ok && (len(st.certs) > len(data) || st.locked > len(data)) {
			t.Errorf("%d certificates and %d keys in %d bytes", len(st.certs), st.locked, len(data))
		}
	})
}
