package cryptoscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, folder, name string, mode os.FileMode, data []byte) string {
	t.Helper()
	p := filepath.Join(folder, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func pemOf(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wire(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(p))), p...)
	}
	return out
}

// opensshKey has the outside of a key that ssh-keygen writes.
func opensshKey(cipher string, public []byte) []byte {
	b := append([]byte("openssh-key-v1\x00"), wire([]byte(cipher), []byte("none"), nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, wire(public, []byte("SECRETSECRETSECRETSECRET"))...)
	return pemOf("OPENSSH PRIVATE KEY", b)
}

func only(r Report, id string) (found []Finding) {
	for _, f := range r.Findings {
		if f.ID == id {
			found = append(found, f)
		}
	}
	return found
}

func TestScanFiles(t *testing.T) {
	dir := t.TempDir()
	small := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 1024)) //nolint:gosec // too small on purpose
	large := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))
	curve := ecKey(t).(*ecdsa.PrivateKey)
	_, edward := must2(t)(ed25519.GenerateKey(rand.Reader))

	smallPKCS8 := must[[]byte](t)(x509.MarshalPKCS8PrivateKey(small))
	put(t, dir, "small.key", 0o600, pemOf("PRIVATE KEY", smallPKCS8))
	put(t, dir, "large.key", 0o600, pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(large)))
	put(t, dir, "curve.key", 0o600, pemOf("EC PRIVATE KEY", must[[]byte](t)(x509.MarshalECPrivateKey(curve))))
	put(t, dir, "ed.der", 0o600, must[[]byte](t)(x509.MarshalPKCS8PrivateKey(edward)))
	put(t, dir, "locked.key", 0o600, pemOf("ENCRYPTED PRIVATE KEY", []byte{0x30, 0}))
	public := wire([]byte("ssh-rsa"), []byte{1, 0, 1}, append([]byte{0}, small.N.Bytes()...))
	put(t, dir, "ssh/id_rsa", 0o600, opensshKey("aes256-ctr", public))
	put(t, dir, "ssh/id_rsa.pub", 0o644, []byte("ssh-rsa "+base64.StdEncoding.EncodeToString(public)+" ana@host\n"))
	put(t, dir, "ssh/authorized_keys", 0o600, []byte(`command="x y" ssh-ed25519 `+base64.StdEncoding.EncodeToString(wire([]byte("ssh-ed25519"), make([]byte, 32)))+" bob\n# a comment\n"))

	root := authority(t)
	good := issue(t, "good.test", large, root, nil)
	expired := issue(t, "expired.test", ecKey(t), root, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) })
	put(t, dir, "good.pem", 0o644, pemOf("CERTIFICATE", good.der))
	put(t, dir, "fullchain.pem", 0o644, append(pemOf("CERTIFICATE", good.der), pemOf("CERTIFICATE", root.der)...))
	put(t, dir, "expired.crt", 0o644, expired.der)
	put(t, dir, "letsencrypt/archive/x/cert1.pem", 0o644, pemOf("CERTIFICATE", issue(t, "older.test", ecKey(t), root, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) }).der))
	put(t, dir, "ssl/certs/root.pem", 0o644, pemOf("CERTIFICATE", authority(t).der))
	put(t, dir, "store.p12", 0o600, []byte{0x30, 0x82})
	put(t, dir, "notes.txt", 0o644, []byte("-----BEGIN nothing\n"))
	put(t, dir, "nginx/nginx.conf", 0o644, []byte("server {\n  # ssl_protocols SSLv3;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers HIGH:!aNULL:!MD5;\n  ssl_ecdh_curve X25519:prime256v1;\n  secret_token hunter2;\n}\n"))

	r := ScanFiles(context.Background(), []string{dir}, FileLimits{})
	if f := only(r, "cert-dates"); len(f) != 1 || f[0].Status != Fail || !strings.Contains(f[0].Object, "expired.crt") {
		t.Errorf("dates: %+v", f)
	}
	if len(r.Certificates) != 3 { // good, its root, expired
		t.Errorf("%d certificates: %+v", len(r.Certificates), r.Certificates)
	}
	f := only(r, "key-size")
	if len(f) != 2 || !strings.Contains(f[0].Detail+f[1].Detail, "small.key") || !strings.Contains(f[0].Detail+f[1].Detail, "id_rsa") {
		t.Errorf("sizes: %+v", f)
	}
	keys := map[string]Key{}
	for _, k := range r.Keys {
		keys[filepath.Base(k.Where)] = k
	}
	for name, want := range map[string]Key{
		"small.key": {Kind: "private", Algorithm: "RSA", Bits: 1024, Locked: "no"}, "large.key": {Kind: "private", Algorithm: "RSA", Bits: 2048, Locked: "no"},
		"curve.key": {Kind: "private", Algorithm: "EC P-256", Bits: 256, Locked: "no"}, "ed.der": {Kind: "private", Algorithm: "Ed25519", Bits: 256, Locked: "no"},
		"locked.key": {Kind: "private", Algorithm: "unknown", Locked: "yes"}, "id_rsa": {Kind: "private", Algorithm: "RSA", Bits: 1024, Locked: "yes"},
		"id_rsa.pub": {Kind: "public", Algorithm: "RSA", Bits: 1024}, "authorized_keys": {Kind: "public", Algorithm: "Ed25519", Bits: 256},
	} {
		if k := keys[name]; k.Kind != want.Kind || k.Algorithm != want.Algorithm || k.Bits != want.Bits || k.Locked != want.Locked {
			t.Errorf("%s: %+v", name, k)
		}
	}
	for id, s := range map[string]string{"config-tls-versions": Medium, "config-hybrid-exchange": Low, "config-ciphers": ""} {
		if f := only(r, id); len(f) != 1 || f[0].Severity != s {
			t.Errorf("%s: %+v", id, f)
		}
	}
	if f := only(r, "key-stores"); len(f) != 1 || f[0].Status != NotKnown {
		t.Errorf("stores: %+v", f)
	}

	// Nothing of a private key and no other setting may reach a report.
	text := string(must[[]byte](t)(json.Marshal(r)))
	for _, secret := range []string{"SECRETSECRET", base64.StdEncoding.EncodeToString(smallPKCS8)[100:140], small.D.Text(16)[:20], small.D.String()[:20], "hunter2", "PRIVATE KEY"} {
		if strings.Contains(text, secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
}

func must2(t *testing.T) func(ed25519.PublicKey, ed25519.PrivateKey, error) (ed25519.PublicKey, ed25519.PrivateKey) {
	return func(a ed25519.PublicKey, b ed25519.PrivateKey, err error) (ed25519.PublicKey, ed25519.PrivateKey) {
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}

func TestPrivateKeyRights(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such rights")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	key := pemOf("PRIVATE KEY", must[[]byte](t)(x509.MarshalPKCS8PrivateKey(ecKey(t))))
	put(t, dir, "open.key", 0o644, key)
	put(t, dir, "group.key", 0o640, key) // ssl-cert and ssh_keys groups do this
	put(t, dir, "private/inside.key", 0o644, key)
	if err := os.Chmod(filepath.Join(dir, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	f := only(ScanFiles(context.Background(), []string{dir}, FileLimits{}), "key-rights")
	if !reachable(filepath.Join(dir, "open.key")) {
		t.Skip("the folder for tests is closed to others")
	}
	if len(f) != 1 || !strings.Contains(f[0].Detail, "open.key") || f[0].Severity != High {
		t.Errorf("%+v", f)
	}
}

func TestFileLimits(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d"} {
		put(t, dir, name, 0o600, []byte("x"))
	}
	put(t, dir, "big", 0o600, make([]byte, maxFileSize+1))
	r := ScanFiles(context.Background(), []string{dir}, FileLimits{Files: 2})
	if f := status(r, "files-read"); f.Status != NotKnown || !strings.Contains(f.Detail, "after 2 files") {
		t.Errorf("%+v", f)
	}
	r = ScanFiles(context.Background(), []string{dir, filepath.Join(dir, "missing")}, FileLimits{})
	if f := status(r, "files-read"); f.Status != NotKnown || !strings.Contains(f.Detail, "1 larger than 1 MB") || !strings.Contains(f.Detail, "missing") {
		t.Errorf("%+v", f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, _, _ := func() (int, int, int) { r := ScanFiles(ctx, []string{dir}, FileLimits{}); return r.Count() }(); p != 0 {
		t.Error("a stopped scan passed something")
	}
	if f := status(ScanFiles(context.Background(), nil, FileLimits{}), "files-read"); f.Status != NotKnown {
		t.Errorf("%+v", f)
	}
}

func TestServerSettings(t *testing.T) {
	for _, tt := range []struct {
		text, id, severity string
		open               bool
	}{
		{"ssl_protocols TLSv1.2 TLSv1.3;", "config-tls-versions", "", false},
		{"ssl_protocols SSLv3 TLSv1.2;", "config-tls-versions", High, false},
		{"SSLProtocol all -SSLv3", "config-tls-versions", Medium, false},
		{"SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", "config-tls-versions", "", false},
		{"SSLProtocol -all +TLSv1.2 +TLSv1.3", "config-tls-versions", "", false},
		{"SSLProtocol TLSv1.2", "config-tls-versions", "", false},
		{"MinProtocol = TLSv1.2", "config-tls-versions", "", false},
		{"MinProtocol = TLSv1", "config-tls-versions", Medium, false},
		{"TLS.MinProtocol = TLSv1.1", "config-tls-versions", Medium, false},
		{"CipherString = DEFAULT@SECLEVEL=2", "config-ciphers", "", false},
		{"CipherString = DEFAULT@SECLEVEL=0", "config-ciphers", High, false},
		{"CipherString = DEFAULT:@SECLEVEL=0", "config-ciphers", High, false},
		{"ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384';", "config-ciphers", "", false},
		{"ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4;", "config-ciphers", "", false},
		{"ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA;", "config-ciphers", High, false},
		{"ssl_ciphers ECDHE-RSA-DES-CBC3-SHA;", "config-ciphers", High, false},
		{"ssl_ciphers ALL:!aNULL:!ADH:!eNULL:!LOW:!EXP:RC4+RSA:+HIGH:+MEDIUM;", "config-ciphers", High, false},
		{"SSLCipherSuite HIGH:+3DES:!aNULL", "config-ciphers", "", false}, // + only moves it to the end
		{"SSLCipherSuite ALL:!aNULL", "config-ciphers", "", true},
		{"ssl_ecdh_curve X25519MLKEM768:X25519;", "config-hybrid-exchange", "", false},
		{"ssl_ecdh_curve secp384r1;", "config-hybrid-exchange", Low, false},
		{"ssl_ecdh_curve auto;", "config-hybrid-exchange", "", true},
		{"SSLOpenSSLConfCmd Groups X25519:P-256", "config-hybrid-exchange", Low, false},
		{"Groups = ?*X25519MLKEM768 / ?*X25519:?secp256r1", "config-hybrid-exchange", "", false},
	} {
		found := readSettings([]byte("x\n  " + tt.text + "\n"))
		if len(found) != 1 {
			t.Errorf("%q: %+v", tt.text, found)
			continue
		}
		id, severity, reason, open := found[0].judge()
		if id != tt.id || severity != tt.severity || open != tt.open || (reason == "") != (severity == "") {
			t.Errorf("%q: %s %q %q open=%v", tt.text, id, severity, reason, open)
		}
	}
	for _, text := range []string{"# ssl_protocols SSLv3;", "my_ssl_protocols SSLv3;", "proxy_ssl_protocols TLSv1;", "ssl_password_file /etc/x;"} {
		if found := readSettings([]byte(text)); len(found) != 0 {
			t.Errorf("%q was read: %+v", text, found)
		}
	}
}

func FuzzKeyBlock(f *testing.F) {
	for _, kind := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PUBLIC KEY", "RSA PUBLIC KEY", "DH PARAMETERS"} {
		f.Add(kind, []byte{0x30, 0x03, 0x02, 0x01, 0x00})
	}
	f.Fuzz(func(t *testing.T, kind string, der []byte) {
		if k, ok := keyBlock(&pem.Block{Type: kind, Bytes: der}); ok && (k.Bits < 0 || k.Bits > 8*len(der)+600) {
			t.Errorf("%+v", k)
		}
		_ = sshPublicLines(der)
	})
}
