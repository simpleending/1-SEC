package ingest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// newCA writes an authority, and a certificate of it for a server or a sender.
func newCA(t *testing.T) (caFile, certFile, keyFile string, pair tls.Certificate) {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
		return path
	}
	template := func(serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	ca, leaf := template(1), template(2)
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(err)
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	caFile, certFile, keyFile = write("ca.pem", "CERTIFICATE", caDER), write("cert.pem", "CERTIFICATE", leafDER), write("key.pem", "PRIVATE KEY", keyDER)
	pair, err = tls.LoadX509KeyPair(certFile, keyFile)
	must(err)
	return caFile, certFile, keyFile, pair
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSyslogOverTLS(t *testing.T) {
	caFile, certFile, keyFile, own := newCA(t)
	_, _, _, foreign := newCA(t)
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(caFile)
	pool.AppendCertsFromPEM(pem)
	for name, c := range map[string]struct {
		clientCA string
		client   *tls.Config
		arrives  bool
	}{
		"any sender":                {"", &tls.Config{RootCAs: pool}, true},
		"sender with a certificate": {caFile, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{own}}, true},
		"sender without one":        {caFile, &tls.Config{RootCAs: pool}, false},
		"sender with a foreign one": {caFile, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{foreign}}, false},
		"old TLS":                   {"", &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11}, false},
		"no TLS":                    {"", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			defer bus.Close()
			s := NewSyslogServer(&core.SyslogConfig{Enabled: true, Protocol: "tls", Host: "127.0.0.1", Port: 1514, TLSPort: freePort(t),
				TLSCert: certFile, TLSKey: keyFile, TLSClientCA: c.clientCA, ReadTimeoutSeconds: 2}, bus, zerolog.Nop())
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			if s.tcpLn != nil || s.udpConn != nil {
				t.Fatal("protocol tls opened a plain port")
			}
			conn, err := net.Dial("tcp", s.tlsLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if c.client != nil {
				c.client.ServerName = "127.0.0.1"
				conn = tls.Client(conn, c.client)
			}
			defer conn.Close()
			// Two records, each with its length in front and a line break inside.
			record := "<34>1 2026-12-01T10:00:00Z web1 app - - - first\nsecond line"
			_, _ = fmt.Fprintf(conn, "%d %s%d %s", len(record), record, len(record), record)
			received := func() uint64 { return s.Readings()[0].Lines }
			wait := 5 * time.Second
			if !c.arrives {
				wait = 300 * time.Millisecond
			}
			for end := time.Now().Add(wait); received() < 2 && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			if got := received(); c.arrives && got != 2 || !c.arrives && got != 0 {
				t.Fatalf("%d records arrived", got)
			}
		})
	}
}

// A connection that never finishes the handshake must not stay open.
func TestSyslogTLSHandshakeHasALimit(t *testing.T) {
	_, certFile, keyFile, _ := newCA(t)
	s := NewSyslogServer(&core.SyslogConfig{Protocol: "tls", Host: "127.0.0.1", TLSPort: freePort(t), TLSCert: certFile, TLSKey: keyFile, ReadTimeoutSeconds: 1}, nil, zerolog.Nop())
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	conn, err := net.Dial("tcp", s.tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("the silent connection stayed open: %v", err)
	}
}

func TestSyslogTLSSettings(t *testing.T) {
	caFile, certFile, keyFile, _ := newCA(t)
	_, _, otherKey, _ := newCA(t)
	good := core.SyslogConfig{Enabled: true, Protocol: "udp", Host: "127.0.0.1", Port: 1514, TLSPort: 6514, TLSCert: certFile, TLSKey: keyFile, TLSClientCA: caFile}
	for name, c := range map[string]struct {
		change func(*core.SyslogConfig)
		want   string
	}{
		"good":                 {func(*core.SyslogConfig) {}, ""},
		"TLS alone":            {func(c *core.SyslogConfig) { c.Protocol = "tls" }, ""},
		"TLS alone, no port":   {func(c *core.SyslogConfig) { c.Protocol, c.TLSPort = "tls", 0 }, "needs tls_port"},
		"certificate, no port": {func(c *core.SyslogConfig) { c.TLSPort = 0 }, "needs tls_port"},
		"no key":               {func(c *core.SyslogConfig) { c.TLSKey = "" }, "needs tls_cert and tls_key"},
		"another key":          {func(c *core.SyslogConfig) { c.TLSKey = otherKey }, "cannot be used"},
		"no such authority":    {func(c *core.SyslogConfig) { c.TLSClientCA = "missing.pem" }, "tls_client_ca"},
		"port out of range":    {func(c *core.SyslogConfig) { c.TLSPort = 70000 }, "out of range"},
		"same port":            {func(c *core.SyslogConfig) { c.Protocol, c.TLSPort = "both", 1514 }, "are both 1514"},
	} {
		cfg := core.DefaultConfig()
		cfg.Syslog = good
		c.change(&cfg.Syslog)
		_, err := cfg.Validate()
		got := fmt.Sprint(err)
		if c.want != "" && !strings.Contains(got, c.want) || c.want == "" && strings.Contains(got, "syslog") {
			t.Errorf("%s: %s", name, got)
		}
	}
}
