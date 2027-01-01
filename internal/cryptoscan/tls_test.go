package cryptoscan

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type issued struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func ecKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue makes a certificate. by is nil for one that signs itself.
func issue(t *testing.T, name string, key crypto.Signer, by *issued, change func(*x509.Certificate)) *issued {
	t.Helper()
	c := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(200 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	if change != nil {
		change(c)
	}
	parent, signer := c, key
	if by != nil {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{parsed, der, key}
}

func authority(t *testing.T) *issued {
	return issue(t, "Test Root", ecKey(t), nil, func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage, c.DNSNames, c.NotBefore = true, x509.KeyUsageCertSign, nil, time.Now().AddDate(-2, 0, 0)
	})
}

func pool(c *issued) *x509.CertPool { p := x509.NewCertPool(); p.AddCert(c.cert); return p }

// serve answers on 127.0.0.1 until the test ends. before runs on the plain
// connection, for STARTTLS.
func serve(t *testing.T, config *tls.Config, before func(net.Conn) bool, chain ...*issued) Target {
	t.Helper()
	pair := tls.Certificate{PrivateKey: chain[0].key}
	for _, c := range chain {
		pair.Certificate = append(pair.Certificate, c.der)
	}
	config.Certificates = []tls.Certificate{pair}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if before != nil && !before(conn) {
					return
				}
				c := tls.Server(conn, config)
				if c.Handshake() == nil {
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	return Target{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
}

func status(r Report, id string) Finding {
	for _, f := range r.Findings {
		if f.ID == id {
			return f
		}
	}
	return Finding{Status: "missing"}
}

func want(t *testing.T, r Report, expected map[string]string) {
	t.Helper()
	for id, s := range expected {
		f := status(r, id)
		if got := strings.TrimSuffix(f.Status+" "+f.Severity, " "); got != s {
			t.Errorf("%s is %q, want %q: %s", id, got, s, f.Detail)
		}
		if f.Status == Fail && (f.Fix == "" || f.Detail == "") {
			t.Errorf("%s fails without a reason or a fix", id)
		}
	}
}

func TestGoodServer(t *testing.T) {
	root := authority(t)
	leaf := issue(t, "www.example.test", ecKey(t), root, nil)
	target := serve(t, &tls.Config{MinVersion: tls.VersionTLS12}, nil, leaf)
	r := ScanTLS(context.Background(), target, TLSOptions{Name: "www.example.test", Roots: pool(root), RootsFrom: "ca.pem"})
	want(t, r, map[string]string{
		"tls-connection": Pass, "tls-old-versions": Pass, "tls-current-version": Pass, "tls-weak-ciphers": Pass, "tls-forward-secrecy": Pass,
		"tls-hybrid-exchange": Pass, "cert-dates": Pass, "cert-name": Pass, "cert-chain": Pass, "cert-key": Pass, "cert-signature": Pass, "tls-untested": NotKnown,
	})
	if r.Connections > 10 || len(r.Protocols) != 2 || len(r.Certificates) != 1 || len(r.Gaps) != 3 {
		t.Errorf("%d connections, %+v", r.Connections, r.Protocols)
	}
}

func TestOldServer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // too small on purpose
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, "old.example.test", key, nil, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().AddDate(-1, 0, 0), time.Now().Add(3*24*time.Hour)
	})
	target := serve(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CurvePreferences: classicalGroups,
		CipherSuites: suites(func(*tls.CipherSuite) bool { return true })}, nil, leaf)
	r := ScanTLS(context.Background(), target, TLSOptions{Name: "www.example.test"})
	want(t, r, map[string]string{
		"tls-old-versions": "fail medium", "tls-current-version": Pass, "tls-weak-ciphers": "fail high", "tls-forward-secrecy": "fail low",
		"tls-hybrid-exchange": "fail low", "cert-dates": "fail high", "cert-name": "fail high", "cert-chain": "fail medium", "cert-key": "fail high",
	})
	if d := status(r, "tls-hybrid-exchange").Detail; !strings.Contains(d, "no TLS 1.3") {
		t.Error(d)
	}
}

func TestServerWithoutHybridExchange(t *testing.T) {
	leaf := issue(t, "127.0.0.1", ecKey(t), nil, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")} })
	r := ScanTLS(context.Background(), serve(t, &tls.Config{CurvePreferences: classicalGroups}, nil, leaf), TLSOptions{})
	want(t, r, map[string]string{"tls-hybrid-exchange": "fail low", "cert-name": Pass, "cert-chain": "fail medium"})
}

func TestCertificateFaults(t *testing.T) {
	root := authority(t)
	between := issue(t, "Test Between", ecKey(t), root, func(c *x509.Certificate) { c.IsCA, c.KeyUsage, c.DNSNames = true, x509.KeyUsageCertSign, nil })
	expired := issue(t, "a.test", ecKey(t), root, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().AddDate(-1, 0, 0), time.Now().Add(-time.Hour)
	})
	soon := issue(t, "a.test", ecKey(t), root, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().AddDate(-1, 0, 0), time.Now().Add(20*24*time.Hour)
	})
	early := issue(t, "a.test", ecKey(t), root, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) })
	below := issue(t, "a.test", ecKey(t), between, nil)
	small, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weak := issue(t, "a.test", small, root, nil)
	scan := func(chain ...*issued) Report {
		return ScanTLS(context.Background(), serve(t, &tls.Config{}, nil, chain...), TLSOptions{Name: "a.test", Roots: pool(root), RootsFrom: "ca.pem"})
	}
	want(t, scan(expired), map[string]string{"cert-dates": "fail critical", "cert-chain": Pass}) // one cause, one finding
	want(t, scan(soon), map[string]string{"cert-dates": "fail medium"})
	want(t, scan(early), map[string]string{"cert-dates": "fail high", "cert-chain": Pass})
	want(t, scan(below), map[string]string{"cert-chain": "fail medium"})
	want(t, scan(below, between), map[string]string{"cert-chain": Pass, "cert-dates": Pass})
	if r := scan(weak); status(r, "cert-key").Status == Pass {
		t.Error("a P-224 key passed")
	}
}

func TestUnreachableAndOtherPrograms(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	for name, target := range map[string]Target{
		"closed port": {Host: "127.0.0.1", Port: port},
		"a web server without TLS": serve(t, &tls.Config{}, func(c net.Conn) bool {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return false
		}, authority(t)),
	} {
		r := ScanTLS(context.Background(), target, TLSOptions{})
		p, f, u := r.Count()
		if p != 0 || f != 0 || u == 0 || status(r, "tls-connection").Status != NotKnown {
			t.Errorf("%s: %+v", name, r.Findings)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, _, _ := func() (int, int, int) {
		r := ScanTLS(ctx, Target{Host: "127.0.0.1", Port: port}, TLSOptions{})
		return r.Count()
	}(); p != 0 {
		t.Error("a stopped scan passed something")
	}
}

func TestStartTLS(t *testing.T) {
	leaf := issue(t, "mail.test", ecKey(t), nil, nil)
	talk := func(steps ...string) func(net.Conn) bool { // what the server says, and what it then waits for
		return func(c net.Conn) bool {
			for i := 0; i < len(steps); i += 2 {
				_, _ = io.WriteString(c, steps[i])
				if i+1 < len(steps) {
					line, err := readLine(c)
					if err != nil || !strings.HasPrefix(line, steps[i+1]) {
						return false
					}
				}
			}
			return true
		}
	}
	for _, tt := range []struct {
		protocol string
		before   func(net.Conn) bool
		ok       bool
	}{
		{"smtp", talk("220-hello\r\n220 mail.test ESMTP\r\n", "EHLO", "250-mail.test\r\n250 STARTTLS\r\n", "STARTTLS", "220 ready\r\n"), true},
		{"smtp", talk("220 mail.test\r\n", "EHLO", "250 mail.test\r\n", "STARTTLS", "502 not here\r\n", "x"), false},
		{"smtp", talk("554 go away\r\n", "x"), false},
		{"imap", talk("* OK ready\r\n", "a1 STARTTLS", "* note\r\na1 OK begin\r\n"), true},
		{"imap", talk("* OK ready\r\n", "a1 STARTTLS", "a1 BAD no\r\n", "x"), false},
		{"pop3", talk("+OK ready\r\n", "STLS", "+OK begin\r\n"), true},
		{"postgres", func(c net.Conn) bool {
			ask := make([]byte, 8)
			_, err := io.ReadFull(c, ask)
			_, _ = io.WriteString(c, "S")
			return err == nil && string(ask) == "\x00\x00\x00\x08\x04\xd2\x16\x2f"
		}, true},
		{"postgres", func(c net.Conn) bool { _, _ = io.WriteString(c, "N"); _, _ = io.Copy(io.Discard, c); return false }, false},
		{"smtp", func(c net.Conn) bool { _, _ = io.WriteString(c, strings.Repeat("x", 1<<16)); return false }, false},
	} {
		target := serve(t, &tls.Config{}, tt.before, leaf)
		target.StartTLS = tt.protocol
		r := ScanTLS(context.Background(), target, TLSOptions{Name: "mail.test"})
		f := status(r, "tls-connection")
		if (f.Status == Pass) != tt.ok || !tt.ok && !strings.Contains(f.Detail, "STARTTLS") {
			t.Errorf("%s ok=%v: %+v", tt.protocol, tt.ok, f)
		}
	}
}

func TestParseTarget(t *testing.T) {
	for text, want := range map[string]string{
		"example.com": "example.com:443", "example.com:8443": "example.com:8443", "https://example.com/": "example.com:443", "[::1]:993": "[::1]:993", "::1": "[::1]:443",
		"smtp://mail.example.com": "smtp://mail.example.com:25", "SMTP://mail.example.com:587": "smtp://mail.example.com:587", "postgres://10.0.0.5": "postgres://10.0.0.5:5432",
	} {
		got, err := ParseTarget(text, 443)
		if err != nil || got.String() != want {
			t.Errorf("%q: %v %v, want %s", text, got, err, want)
		}
	}
	for _, text := range []string{"", "a b", "-x", "example.com:0", "example.com:99999", "example.com:x", "ftp://example.com", "http://example.com/path", "a;b", "a\nb"} {
		if got, err := ParseTarget(text, 443); err == nil {
			t.Errorf("%q was accepted as %v", text, got)
		}
	}
}

func TestServerTextIsCleaned(t *testing.T) {
	if got := clean("550 \x1b[31mred\r\nnext\u202e"); strings.ContainsAny(got, "\x1b\r\n\u202e") {
		t.Errorf("%q", got)
	}
}

// A SHA-1 signature is one cause, so it makes one failure.
func TestOldSignature(t *testing.T) {
	root := authority(t)
	leaf := issue(t, "www.example.test", ecKey(t), root, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA1 })
	r := ScanTLS(context.Background(), serve(t, &tls.Config{}, nil, leaf, root), TLSOptions{Name: "www.example.test", Roots: pool(root), RootsFrom: "ca.pem"})
	want(t, r, map[string]string{"cert-signature": "fail high", "cert-chain": NotKnown})
}
