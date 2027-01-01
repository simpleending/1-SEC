package cryptoscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// TLSOptions change how a server is looked at.
type TLSOptions struct {
	Name         string         // the name that the certificate must carry; empty means the host
	Roots        *x509.CertPool // nil means the list of this computer
	RootsFrom    string         // where Roots came from, for the report
	ExpiringDays int            // 0 means 30
}

var (
	hybridGroups    = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	tlsVersions     = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
)

const (
	untestedSSL     = "SSLv2 and SSLv3: Go's TLS library cannot speak them."
	untestedCiphers = "Ciphers that Go's TLS library does not have: finite-field DHE, DES, export, NULL, anonymous, Camellia, ARIA and CCM. A server with only an ML-DSA certificate."
	untestedFlaws   = "Known flaws in server programs, such as Heartbleed or ROBOT. This is no attack test."
	otherTool       = "Test these with testssl.sh or openssl s_client if the server is old."
)

// attempt is the outcome of one connection.
type attempt struct {
	state   *tls.ConnectionState
	refused bool   // the server answered and said no to this version
	why     string // when there is no state
}

type tlsScan struct {
	target  Target
	address string
	name    string
	tried   int
	chain   []*x509.Certificate
}

func suites(pick func(*tls.CipherSuite) bool) (ids []uint16) {
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		if pick(s) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// connect makes one connection with these versions, ciphers and groups.
func (s *tlsScan) connect(ctx context.Context, low, high uint16, ciphers []uint16, groups []tls.CurveID) attempt {
	s.tried++
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return attempt{why: err.Error()}
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if s.target.StartTLS != "" {
		if err := startTLS(conn, s.target.StartTLS); err != nil {
			return attempt{why: "STARTTLS: " + err.Error()}
		}
	}
	serverName := s.name
	if _, err := netip.ParseAddr(serverName); err == nil {
		serverName = "" // an address is not sent as a name
	}
	c := tls.Client(conn, &tls.Config{
		MinVersion: low, MaxVersion: high, CipherSuites: ciphers, CurvePreferences: groups, ServerName: serverName,
		InsecureSkipVerify: true, // #nosec G402 -- a bad certificate is a finding here, it is checked below and no data is sent
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(s.chain) > 0 {
				return nil
			}
			for _, der := range raw[:min(len(raw), 16)] {
				parsed, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				s.chain = append(s.chain, parsed)
			}
			return nil
		},
	})
	if err := c.HandshakeContext(ctx); err != nil {
		return refusal(err)
	}
	state := c.ConnectionState()
	return attempt{state: &state}
}

// refusal tells a plain no from an answer that leaves the question open.
func refusal(err error) attempt {
	a := attempt{why: clean(err.Error())}
	var remote *net.OpError
	if errors.As(err, &remote) && remote.Op == "remote error" {
		a.refused = strings.Contains(err.Error(), "protocol version not supported")
		return a
	}
	a.refused = strings.Contains(err.Error(), "unsupported protocol version")
	return a
}

// ScanTLS looks at one server with at most ten connections, one after the other.
func ScanTLS(ctx context.Context, target Target, o TLSOptions) Report {
	r := Report{Kind: "tls", Target: target.String(), Time: time.Now().UTC(), Gaps: []string{untestedSSL, untestedCiphers, untestedFlaws}}
	const reach, reachTitle = "tls-connection", "The server answers with TLS"
	s := &tlsScan{target: target, name: o.Name}
	if s.name == "" {
		s.name = target.Host
	}
	address, err := target.resolve(ctx)
	if err != nil {
		r.unknown(reach, reachTitle, "Check the name, the port and the firewall.", "no connection: %v", err)
		return r
	}
	s.address, r.Address = address, address

	all := suites(func(*tls.CipherSuite) bool { return true })
	spoken := map[uint16]attempt{}
	var names []string
	first := ""
	for _, v := range slices.Backward(tlsVersions) {
		a := s.connect(ctx, v, v, all, nil)
		spoken[v] = a
		if a.state != nil {
			names = append(names, tls.VersionName(v))
			r.Protocols = append(r.Protocols, Protocol{Type: "tls", Version: strings.TrimPrefix(tls.VersionName(v), "TLS "), Ciphers: []string{tls.CipherSuiteName(a.state.CipherSuite)}})
		} else if first == "" {
			first = a.why
		}
	}
	slices.Reverse(names)
	if len(names) == 0 {
		r.Connections = s.tried
		r.unknown(reach, reachTitle, "Check that this port speaks TLS. For mail and databases name the protocol, as in smtp://HOST.",
			"no TLS version that can be tested worked: %s", first)
		s.certificates(&r, o)
		return r
	}
	r.pass(reach, reachTitle, "%s at %s", strings.Join(names, ", "), address)
	s.versions(&r, spoken)
	s.ciphers(ctx, &r, spoken)
	s.exchange(ctx, &r, spoken)
	s.certificates(&r, o)
	r.unknown("tls-untested", "Versions and ciphers that could not be tested", otherTool, "%s %s", untestedSSL, untestedCiphers)
	r.Connections = s.tried
	return r
}

func (s *tlsScan) versions(r *Report, spoken map[uint16]attempt) {
	const id, title = "tls-old-versions", "No TLS 1.0 and 1.1"
	const fix = "Allow only TLS 1.2 and 1.3 in the server settings, for example ssl_protocols TLSv1.2 TLSv1.3 in nginx. Check first which old clients still connect."
	var old, open []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		switch a := spoken[v]; {
		case a.state != nil:
			old = append(old, tls.VersionName(v))
		case !a.refused && !closed(a.why):
			open = append(open, tls.VersionName(v)+": "+a.why)
		}
	}
	switch {
	case len(old) > 0:
		r.fail(id, title, Medium, fix, "the server accepts %s, which RFC 8996 retired", strings.Join(old, " and "))
	case len(open) > 0:
		r.unknown(id, title, otherTool, "the answer leaves it open: %s", strings.Join(open, "; "))
	default:
		r.pass(id, title, "the server refuses both")
	}
	const id2, title2 = "tls-current-version", "TLS 1.2 or 1.3"
	if spoken[tls.VersionTLS13].state == nil && spoken[tls.VersionTLS12].state == nil {
		r.fail(id2, title2, High, "Update the server program and allow TLS 1.2 and 1.3.", "neither version works, so current browsers cannot connect")
	} else {
		r.pass(id2, title2, "at least one of them works")
	}
}

// closed is true for a server that hangs up instead of sending an alert. The
// other versions worked at the same address, so this is its way to refuse.
func closed(why string) bool {
	return strings.HasSuffix(why, "EOF") || strings.Contains(why, "connection reset") || strings.Contains(why, "forcibly closed") || strings.Contains(why, "aborted by the software")
}

// noSharedCipher is true when the server turned down everything in the offer.
func noSharedCipher(a attempt) bool {
	return a.refused || closed(a.why) || strings.Contains(a.why, "handshake failure") || strings.Contains(a.why, "insufficient security level")
}

func (s *tlsScan) ciphers(ctx context.Context, r *Report, spoken map[uint16]attempt) {
	low, high := uint16(0), uint16(0)
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		if spoken[v].state != nil {
			if low == 0 {
				low = v
			}
			high = v
		}
	}
	for _, c := range []struct {
		id, title, severity, fix, bad string
		pick                          func(*tls.CipherSuite) bool
	}{
		{"tls-weak-ciphers", "No RC4 and 3DES", High, "Remove RC4 and 3DES from the cipher list, for example ssl_ciphers HIGH:!aNULL:!MD5:!3DES in nginx.", "the server accepts %s",
			func(c *tls.CipherSuite) bool {
				return strings.Contains(c.Name, "RC4") || strings.Contains(c.Name, "3DES")
			}},
		{"tls-forward-secrecy", "Every connection has its own key", Low, "Allow only ciphers whose names begin with ECDHE. Recorded traffic then stays closed when the server key leaks.", "the server accepts %s, where the server key opens all recorded traffic",
			func(c *tls.CipherSuite) bool { return strings.HasPrefix(c.Name, "TLS_RSA_") }},
	} {
		if low == 0 {
			r.pass(c.id, c.title, "the server speaks TLS 1.3 only, which has none of these")
			continue
		}
		a := s.connect(ctx, low, high, suites(c.pick), classicalGroups)
		switch {
		case a.state != nil:
			name := tls.CipherSuiteName(a.state.CipherSuite)
			r.fail(c.id, c.title, c.severity, c.fix, c.bad, name)
			version := strings.TrimPrefix(tls.VersionName(a.state.Version), "TLS ")
			for i, p := range r.Protocols {
				if p.Version == version && !slices.Contains(p.Ciphers, name) {
					r.Protocols[i].Ciphers = append(r.Protocols[i].Ciphers, name)
				}
			}
		case noSharedCipher(a):
			r.pass(c.id, c.title, "the server refused an offer with only these ciphers")
		default:
			r.unknown(c.id, c.title, "Try again later.", "no clear answer: %s", a.why)
		}
	}
}

func (s *tlsScan) exchange(ctx context.Context, r *Report, spoken map[uint16]attempt) {
	const id, title = "tls-hybrid-exchange", "Key exchange that resists a quantum computer"
	const fix = "Update the server and its TLS library, for example OpenSSL 3.5 or later, and allow the group X25519MLKEM768 (ssl_ecdh_curve in nginx). Traffic recorded today can otherwise be read later."
	name := s.target.String()
	usual := ""
	for _, v := range slices.Backward(tlsVersions) {
		if a := spoken[v]; a.state != nil && a.state.CurveID != 0 {
			usual = a.state.CurveID.String()
			r.Algorithms = append(r.Algorithms, NamedAlgorithm{Name: usual, Use: "key exchange", Where: name})
			break
		}
	}
	newest := spoken[tls.VersionTLS13]
	if newest.state == nil {
		if newest.refused || closed(newest.why) {
			r.fail(id, title, Low, fix, "the server speaks no TLS 1.3, and hybrid key exchange needs it")
		} else {
			r.unknown(id, title, otherTool, "TLS 1.3 gave no clear answer: %s", newest.why)
		}
		return
	}
	if slices.Contains(hybridGroups, newest.state.CurveID) {
		r.pass(id, title, "the server chose %s", usual)
		return
	}
	a := s.connect(ctx, tls.VersionTLS13, tls.VersionTLS13, nil, hybridGroups)
	switch {
	case a.state != nil:
		r.Algorithms = append(r.Algorithms, NamedAlgorithm{Name: a.state.CurveID.String(), Use: "key exchange", Where: name})
		r.pass(id, title, "the server can use %s, but chose %s when both were offered", a.state.CurveID, usual)
	case noSharedCipher(a):
		r.fail(id, title, Low, fix, "the server refused X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 and used %s", usual)
	default:
		r.unknown(id, title, "Try again later.", "no clear answer: %s", a.why)
	}
}

func (s *tlsScan) certificates(r *Report, o TLSOptions) {
	if len(s.chain) == 0 {
		r.unknown("cert-dates", "The certificate is valid today", "", "the server showed no certificate that could be read")
		return
	}
	soon := time.Duration(o.ExpiringDays) * 24 * time.Hour
	if soon <= 0 {
		soon = 30 * 24 * time.Hour
	}
	for _, c := range s.chain {
		r.Certificates = append(r.Certificates, describe(c, r.Target))
	}
	leaf := r.Certificates[0]
	now := time.Now()

	const renew = "Renew the certificate and load it into the server. Let an ACME client renew it by itself."
	worst, detail := life(leaf, now, soon)
	detail = fmt.Sprintf("the certificate for %q %s", leaf.Subject, detail)
	for _, c := range r.Certificates[1:] {
		if sev, text := life(c, now, soon); sev != "" && worst == "" && !selfSigned(c) {
			worst, detail = sev, fmt.Sprintf("the certificate of the issuer %q %s", c.Subject, text)
		}
	}
	if worst != "" {
		r.fail("cert-dates", "The certificate is valid today", worst, renew, "%s", detail)
	} else {
		r.pass("cert-dates", "The certificate is valid today", "%s", detail)
	}

	const nameTitle = "The certificate names this server"
	if err := s.chain[0].VerifyHostname(s.name); err != nil {
		r.fail("cert-name", nameTitle, High, "Get a certificate that lists this name, or connect by a name that it lists.", "%v", err)
	} else {
		r.pass("cert-name", nameTitle, "it covers %s", s.name)
	}

	s.trust(r, o, now)

	const keyTitle = "The keys in the certificates are large enough"
	var bad []string
	for _, c := range r.Certificates {
		if why := weakKey(c.KeyAlgorithm, c.KeyBits); why != "" {
			bad = append(bad, fmt.Sprintf("%q: %s", c.Subject, why))
		}
	}
	switch {
	case len(bad) > 0:
		r.fail("cert-key", keyTitle, High, "Make a new key: RSA with 3072 bits, or EC P-256. Then get a new certificate for it.", "%s", some(bad))
	case Read(leaf.KeyAlgorithm).Class == Unknown:
		r.unknown("cert-key", keyTitle, "", "the kind of key is not known: %s", leaf.KeyAlgorithm)
	default:
		r.pass("cert-key", keyTitle, "%s", keyText(leaf))
	}

	const signTitle = "The certificates are signed with a current method"
	bad = nil
	for _, c := range r.Certificates {
		// Nobody checks the signature that a root puts under its own name.
		if why := weakSignature(c); why != "" && !(c.CA && selfSigned(c)) {
			bad = append(bad, why)
		}
	}
	if len(bad) > 0 {
		r.fail("cert-signature", signTitle, High, "Get a new certificate that is signed with SHA-256 or stronger.", "%s", some(bad))
	} else {
		detail := leaf.Signature
		if leaf.CA && selfSigned(leaf) {
			detail += ", put there by the certificate itself, so nobody relies on it"
		}
		r.pass("cert-signature", signTitle, "%s", detail)
	}
}

func (s *tlsScan) trust(r *Report, o TLSOptions, now time.Time) {
	const id, title = "cert-chain", "The certificate leads to a trusted issuer"
	from := o.RootsFrom
	if from == "" {
		from = "the list of this computer"
	}
	roots, err := o.Roots, error(nil)
	if roots == nil {
		if roots, err = systemRoots(); err != nil {
			r.unknown(id, title, "", "the trusted issuers of this computer could not be read: %v", err)
			return
		}
	}
	between := x509.NewCertPool()
	for _, c := range s.chain[1:] {
		between.AddCert(c)
	}
	// The dates are a check of their own, so look at a moment inside them.
	at := now
	for _, c := range s.chain {
		if at.After(c.NotAfter) {
			at = c.NotAfter.Add(-time.Second)
		}
	}
	if at.Before(s.chain[0].NotBefore) {
		at = s.chain[0].NotBefore.Add(time.Second)
	}
	_, err = s.chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: at})
	leaf := r.Certificates[0]
	var stranger x509.UnknownAuthorityError
	switch {
	case err == nil:
		r.pass(id, title, "the chain ends in %s", from)
	case strings.Contains(err.Error(), "insecure algorithm"):
		// One cause, one failure: cert-signature tells about it.
		r.unknown(id, title, "First replace the certificate with the old signature.", "a certificate in the chain has a signature that is not accepted any more, so the chain could not be followed")
	case selfSigned(leaf):
		r.fail(id, title, Medium, "Use a certificate from an issuer that your users trust. For your own issuer, name its file as the CA file.",
			"the server made its certificate itself, and it is not in %s", from)
	case errors.As(err, &stranger) && rootsIncomplete && o.Roots == nil:
		r.unknown(id, title, "Name the file of your own issuer as the CA file, or open the address in a browser.",
			"the issuer %q is not in the local list. Windows fetches some known issuers only when they are needed, and this check contacts nobody else", leaf.Issuer)
	case errors.As(err, &stranger):
		r.fail(id, title, Medium, "Send the intermediate certificates too (fullchain.pem). For your own issuer, name its file as the CA file.",
			"the issuer %q is not in %s, or the server left out a certificate between them", leaf.Issuer, from)
	default:
		r.fail(id, title, Medium, "Replace the certificate named here.", "%v", err)
	}
}
