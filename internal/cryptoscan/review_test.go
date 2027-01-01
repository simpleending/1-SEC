package cryptoscan

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const day = 24 * time.Hour

func lives(from, to time.Duration) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = time.Now().Add(from), time.Now().Add(to) }
}

func issuer(name string, t *testing.T, from, to time.Duration, by *issued) *issued {
	return issue(t, name, ecKey(t), by, func(c *x509.Certificate) {
		lives(from, to)(c)
		c.IsCA, c.KeyUsage, c.DNSNames = true, x509.KeyUsageCertSign, nil
	})
}

// A client builds its own chain from what the server sends. A certificate that
// it does not need breaks nothing.
func TestOnlyTheUsedChainIsJudged(t *testing.T) {
	const name = "www.example.test"
	root := authority(t)
	oldRoot := issuer("Old Root", t, -4000*day, 1000*day, nil)
	crossed := func(from, to time.Duration, change func(*x509.Certificate)) *issued {
		return issue(t, "Test Root", root.key, oldRoot, func(c *x509.Certificate) {
			lives(from, to)(c)
			c.IsCA, c.KeyUsage, c.DNSNames = true, x509.KeyUsageCertSign, nil
			if change != nil {
				change(c)
			}
		})
	}
	leaf := issue(t, name, ecKey(t), root, nil)
	middle := issuer("Middle", t, -900*day, 100*day, root)
	deadMiddle := issue(t, "Middle", middle.key, root, func(c *x509.Certificate) {
		lives(-900*day, -day)(c)
		c.IsCA, c.KeyUsage, c.DNSNames = true, x509.KeyUsageCertSign, nil
	})
	leaf2 := issue(t, name, ecKey(t), middle, nil)
	late := issue(t, name, ecKey(t), root, lives(-90*day, -time.Hour))
	good := map[string]string{"cert-dates": Pass, "cert-chain": Pass, "cert-key": Pass, "cert-signature": Pass}
	for _, c := range []struct {
		label string
		roots *issued
		chain []*issued
		want  map[string]string
	}{
		{"expired cross certificate", root, []*issued{leaf, crossed(-1000*day, -90*day, nil)}, good},
		{"cross certificate that runs out soon", root, []*issued{leaf, crossed(-1000*day, 2*day, nil)}, good},
		{"cross certificate with an old signature", root, []*issued{leaf, crossed(-1000*day, 90*day, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA1 })}, good},
		{"a stranger's expired certificate", root, []*issued{leaf, issue(t, "other.test", ecKey(t), oldRoot, lives(-90*day, -day))}, good},
		{"old and new intermediate together", root, []*issued{leaf2, deadMiddle, middle}, good},
		// These do break clients.
		{"expired intermediate", root, []*issued{leaf2, deadMiddle}, map[string]string{"cert-dates": "fail critical", "cert-chain": Pass}},
		{"expired server certificate and cross certificate", root, []*issued{late, crossed(-1000*day, -90*day, nil)}, map[string]string{"cert-dates": "fail critical", "cert-chain": Pass}},
		{"the cross certificate is the only way", oldRoot, []*issued{leaf, crossed(-1000*day, -90*day, nil)}, map[string]string{"cert-dates": "fail critical", "cert-chain": Pass}},
		// Nobody knows which way the clients of an unknown issuer take.
		{"unknown issuer with an expired certificate", authority(t), []*issued{leaf2, deadMiddle}, map[string]string{"cert-dates": NotKnown, "cert-chain": "fail medium"}},
	} {
		t.Run(c.label, func(t *testing.T) {
			target := serve(t, &tls.Config{}, nil, c.chain...)
			r := ScanTLS(t.Context(), target, TLSOptions{Name: name, Roots: pool(c.roots), RootsFrom: "ca.pem"})
			want(t, r, c.want)
			if len(r.Certificates) != len(c.chain) {
				t.Errorf("%d certificates listed, %d sent", len(r.Certificates), len(c.chain))
			}
			// An ordinary client must agree.
			conn, err := tls.Dial("tcp", net.JoinHostPort(target.Host, fmt.Sprint(target.Port)), &tls.Config{ServerName: name, RootCAs: pool(c.roots)})
			if (err == nil) != (c.want["cert-dates"] == Pass) {
				t.Errorf("an ordinary client says %v", err)
			}
			if conn != nil {
				_ = conn.Close()
			}
		})
	}
}

func TestDatesFollowTheLifeOfACertificate(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		whole, left time.Duration
		severity    string
	}{
		{160 * time.Hour, 159 * time.Hour, ""}, {160 * time.Hour, 80 * time.Hour, ""}, {160 * time.Hour, 50 * time.Hour, ""},
		{160 * time.Hour, 30 * time.Hour, Medium}, {160 * time.Hour, 10 * time.Hour, High}, {160 * time.Hour, -time.Hour, Critical},
		{24 * time.Hour, 20 * time.Hour, ""}, {24 * time.Hour, 5 * time.Hour, Medium}, {24 * time.Hour, time.Hour, High},
		{45 * day, 44 * day, ""}, {45 * day, 29 * day, ""}, {45 * day, 15 * day, ""}, {45 * day, 10 * day, Medium}, {45 * day, 3 * day, High},
		{90 * day, 31 * day, ""}, {90 * day, 29 * day, ""}, {90 * day, 20 * day, Medium}, {90 * day, 6 * day, High},
		{398 * day, 31 * day, ""}, {398 * day, 29 * day, Medium}, {398 * day, 6 * day, High}, {3650 * day, 29 * day, Medium},
	} {
		got, detail := life(Certificate{NotAfter: now.Add(c.left), NotBefore: now.Add(c.left - c.whole)}, now, 30*day)
		if got != c.severity {
			t.Errorf("%s of %s left: %q, want %q (%s)", c.left, c.whole, got, c.severity, detail)
		}
	}
	// Without a start date only the time that is left counts.
	if got := Due(time.Time{}, now.Add(5*day), now, 30*day); got != High {
		t.Errorf("no start date: %q", got)
	}
}

func TestLargeBundles(t *testing.T) {
	root := authority(t)
	dir := t.TempDir()
	var customers, roots bytes.Buffer
	for i := range 22 {
		customers.Write(pemOf("CERTIFICATE", issue(t, fmt.Sprintf("customer%d.test", i), ecKey(t), root, lives(-365*day, -day)).der))
		roots.Write(pemOf("CERTIFICATE", issuer(fmt.Sprintf("Root %d", i), t, -365*day, -day, nil).der))
	}
	// One that signed itself and is no issuer, and an intermediate, inside a list of roots.
	roots.Write(pemOf("CERTIFICATE", issue(t, "self.test", ecKey(t), nil, lives(-365*day, -day)).der))
	roots.Write(pemOf("CERTIFICATE", issuer("Middle", t, -365*day, -day, root).der))
	for name, data := range map[string][]byte{"customers.pem": customers.Bytes(), "roots.pem": roots.Bytes()} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := ScanFiles(t.Context(), []string{dir}, FileLimits{})
	failed := 0
	for _, f := range r.Findings {
		if f.ID == "cert-dates" && f.Status == Fail {
			failed++
		}
	}
	if failed != 24 || len(r.Certificates) != 24 {
		t.Errorf("%d failures, %d certificates, want 24; %s", failed, len(r.Certificates), status(r, "files-read").Detail)
	}
}

// A value that another file or program fills in says nothing by itself.
func TestSettingsWithoutAClearValue(t *testing.T) {
	for line, open := range map[string]bool{
		"SSLCipherSuite PROFILE=SYSTEM": true, "ssl_ciphers PROFILE=SYSTEM;": true, "SSLCipherSuite @SYSTEM": true, "CipherString = @SECLEVEL=2:kEECDH:PROFILE=LEGACY": true,
		"ssl_ciphers $ciphers;": true, `ssl_ciphers "${tls_ciphers}";`: true, "SSLCipherSuite ${CIPHERS}": true, "ssl_ciphers HIGH:$more;": true, "ssl_ciphers {{ nginx_ciphers }};": true, "SSLCipherSuite %CIPHERS%": true, `ssl_ciphers "";`: true,
		"ssl_protocols $tls_versions;": true, "SSLProtocol ${PROTOCOLS}": true, "SSLProtocol all -SSLv3 ${LESS}": true, "ssl_protocols {{ versions }};": true, "MinProtocol = $min": true, "MinProtocol = ": true,
		"ssl_ecdh_curve $curves;": true, "SSLOpenSSLConfCmd Groups ${GROUPS}": true, "Groups = DEFAULT:secp521r1": true, "ssl_ecdh_curve {{ curves }};": true, "ssl_ecdh_curve madeup42;": true,
		// Clear values stay clear.
		"SSLCipherSuite HIGH:!aNULL:!MD5": false, "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256": false, "ssl_ciphers EECDH+AESGCM:AES256+EECDH:!DES-CBC3-SHA;": false, "CipherString = DEFAULT@SECLEVEL=2": false, "CipherString = DEFAULT:@SECLEVEL=1:@STRENGTH": false,
		"ssl_protocols TLSv1.2 TLSv1.3;": false, "SSLProtocol -all +TLSv1.2": false, "MinProtocol = TLSv1.2": false, "MinProtocol = DTLSv1.2": false,
		"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;": false, "ssl_ecdh_curve X25519:P-256:secp384r1:brainpoolP256r1:ffdhe2048;": false, "Groups = *X25519MLKEM768 / *X25519:?secp256r1": false,
	} {
		for _, s := range readSettings([]byte(line + "\n")) {
			if _, severity, reason, got := s.judge(); got != open || open && severity != "" {
				t.Errorf("%s: open %v, want %v (%s %s)", line, got, open, severity, reason)
			}
		}
	}
	// What is named stays a finding, also next to a value that is not clear.
	for _, line := range []string{"ssl_ciphers HIGH:RC4-SHA:$more;", "ssl_protocols TLSv1 TLSv1.2;", "MinProtocol = DTLSv1", "ssl_ecdh_curve X25519;", "Groups = X25519:-X25519MLKEM768"} {
		for _, s := range readSettings([]byte(line + "\n")) {
			if _, severity, _, _ := s.judge(); severity == "" {
				t.Errorf("%s: no finding", line)
			}
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssl.conf"), []byte("SSLCipherSuite PROFILE=SYSTEM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, ScanFiles(t.Context(), []string{dir}, FileLimits{}), map[string]string{"config-ciphers": NotKnown})
}

// A server that takes a connection and says nothing must not hold up the list.
func TestSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	defer func(old time.Duration) { stepTimeout = old }(stepTimeout)
	stepTimeout = 300 * time.Millisecond
	start := time.Now()
	r := ScanTLS(t.Context(), Target{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}, TLSOptions{})
	want(t, r, map[string]string{"tls-connection": NotKnown})
	if took := time.Since(start); took > 2*stepTimeout+400*time.Millisecond || r.Connections != 2 {
		t.Errorf("%s with %d connections", took, r.Connections)
	}
}

// A server that shares no cipher or group with this program in one version may
// not pass the checks of that version.
func TestUnusualCiphersAndGroups(t *testing.T) {
	root := authority(t)
	leaf := issue(t, "www.example.test", ecKey(t), root, nil)
	scan := func(c *tls.Config) Report {
		return ScanTLS(t.Context(), serve(t, c, nil, leaf), TLSOptions{Name: "www.example.test", Roots: pool(root)})
	}
	// An RSA cipher with an EC key: TLS 1.2 is on, and no cipher of ours fits.
	r := scan(&tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	want(t, r, map[string]string{"tls-connection": Pass, "tls-old-versions": Pass, "tls-current-version": Pass, "tls-weak-ciphers": NotKnown, "tls-forward-secrecy": NotKnown, "tls-hybrid-exchange": Pass, "cert-dates": Pass})
	r = scan(&tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, MaxVersion: tls.VersionTLS12})
	want(t, r, map[string]string{"tls-connection": NotKnown, "cert-dates": NotKnown})
	if pass, fail, _ := r.Count(); pass+fail > 0 {
		t.Errorf("%+v", r.Findings)
	}
	// TLS 1.3 alone is a clear answer.
	want(t, scan(&tls.Config{MinVersion: tls.VersionTLS13}), map[string]string{"tls-weak-ciphers": Pass, "tls-forward-secrecy": Pass})
	for group, hybrid := range map[tls.CurveID]string{tls.X25519: "fail low", tls.CurveP521: "fail low", tls.SecP384r1MLKEM1024: Pass} {
		want(t, scan(&tls.Config{CurvePreferences: []tls.CurveID{group}}), map[string]string{"tls-connection": Pass, "tls-hybrid-exchange": hybrid, "cert-dates": Pass, "cert-chain": Pass})
	}
}
