package directorycheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

// testServer speaks enough LDAP for the client, on 127.0.0.1.
type testServer struct {
	entries   []*Entry
	startTLS  int64 // the answer to StartTLS
	anonymous bool
	password  string
	after     []byte // sent without TLS behind the answer to StartTLS

	address string
	roots   *x509.CertPool
	cert    tls.Certificate
	mu      sync.Mutex
	clear   bytes.Buffer // what came before TLS
	pages   int
	signed  bool
}

func (s *testServer) start(t *testing.T, plainFirst bool) {
	t.Helper()
	web := httptest.NewTLSServer(nil) // its certificate is good for 127.0.0.1
	s.cert, s.roots = web.TLS.Certificates[0], x509.NewCertPool()
	s.roots.AddCert(web.Certificate())
	web.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	s.address = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, plainFirst)
		}
	}()
}

func reply(w io.Writer, id int64, op []byte, controls ...[]byte) {
	parts := [][]byte{berInt(tagInt, id), op}
	if len(controls) > 0 {
		parts = append(parts, ber(0xa0, controls...))
	}
	_, _ = w.Write(ber(tagSeq, parts...))
}

func done(op byte, code int64) []byte {
	return ber(op, berInt(tagEnum, code), berText(tagOctets, ""), berText(tagOctets, ""))
}

func (s *testServer) serve(conn net.Conn, plainFirst bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if plainFirst {
		data, err := readMessage(io.TeeReader(conn, &lockedWriter{s}))
		if err != nil {
			return
		}
		r := &berReader{data: data}
		id := r.int(tagInt)
		reply(conn, id, done(opExtendedReply, s.startTLS))
		_, _ = conn.Write(s.after)
		if s.startTLS != 0 {
			_, _ = io.Copy(&lockedWriter{s}, conn)
			return
		}
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
	signedIn := false
	for {
		data, err := readMessage(secure)
		if err != nil {
			return
		}
		r := &berReader{data: data}
		id := r.int(tagInt)
		op, body := r.any()
		q := &berReader{data: body}
		switch op {
		case opBind:
			q.int(tagInt)
			q.take(tagOctets)
			code := int64(49)
			if string(q.take(0x80)) == s.password {
				code, signedIn = 0, true
				s.mu.Lock()
				s.signed = true
				s.mu.Unlock()
			}
			reply(secure, id, done(opBindReply, code))
		case opSearch:
			s.search(secure, id, q, r, signedIn)
		default:
			return
		}
	}
}

type lockedWriter struct{ s *testServer }

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	return w.s.clear.Write(p)
}

func (s *testServer) search(w io.Writer, id int64, q, rest *berReader, signedIn bool) {
	base, scope := string(q.take(tagOctets)), q.int(tagEnum)
	q.int(tagEnum)
	limit := q.int(tagInt)
	q.int(tagInt)
	q.take(tagBool)
	kind, f := q.any()
	wanted := ""
	if kind == 0xa3 {
		v := &berReader{data: f}
		v.take(tagOctets)
		wanted = strings.ToLower(string(v.take(tagOctets)))
	}
	send := func(e *Entry) {
		var attrs [][]byte
		for name, values := range e.Attrs {
			var set [][]byte
			for _, v := range values {
				set = append(set, ber(tagOctets, v))
			}
			attrs = append(attrs, ber(tagSeq, berText(tagOctets, name), ber(tagSet, set...)))
		}
		reply(w, id, ber(opEntry, berText(tagOctets, e.DN), ber(tagSeq, attrs...)))
	}
	if base == "" {
		send(entry("", "defaultNamingContext", domain, "rootDomainNamingContext", domain, "supportedCapabilities", "1.2.840.113556.1.4.800"))
		reply(w, id, done(opDone, 0))
		return
	}
	if !signedIn && !s.anonymous {
		reply(w, id, done(opDone, codeOperations))
		return
	}
	var found []*Entry
	for _, e := range s.entries {
		if scope == scopeBase && e.DN == base || scope == scopeSubtree && (wanted == "person" && e.text("samaccountname") == "anna" || hasClass(e, wanted)) {
			found = append(found, e)
		}
	}
	if limit > 0 {
		for _, e := range found[:min(len(found), int(limit))] {
			send(e)
		}
		reply(w, id, done(opDone, 0))
		return
	}
	// Two in a page. The cookie is the number of the next one.
	cookie, _ := pageCookie(rest.in(0xa0))
	at := 0
	if len(cookie) == 1 {
		at = int(cookie[0])
	}
	s.mu.Lock()
	s.pages++
	s.mu.Unlock()
	end := min(at+2, len(found))
	for _, e := range found[at:end] {
		send(e)
	}
	reply(w, id, ber(opReferral, berText(tagOctets, "ldap://elsewhere.example/")))
	next := []byte{}
	if end < len(found) {
		next = []byte{byte(end)}
	}
	value := ber(tagSeq, berInt(tagInt, 0), ber(tagOctets, next))
	reply(w, id, done(opDone, 0), ber(tagSeq, berText(tagOctets, pagedControl), ber(tagOctets, value)))
}

func hasClass(e *Entry, class string) bool {
	for _, c := range e.Attrs["objectclass"] {
		if strings.EqualFold(string(c), class) {
			return true
		}
	}
	return false
}

func TestReadsAServer(t *testing.T) {
	for _, startTLS := range []bool{false, true} {
		for _, anonymous := range []bool{false, true} {
			s := &testServer{entries: append(goodDomain(), user("weak", 2000, 512|0x400000)), password: "reader's password", anonymous: anonymous}
			s.start(t, startTLS)
			d, err := Read(t.Context(), Server{Address: s.address, StartTLS: startTLS, Roots: s.roots, User: `CORP\reader`, Password: s.password})
			if err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			pages, clear := s.pages, s.clear.String()
			s.mu.Unlock()
			if len(d.Notes) != 0 || len(d.accounts) != 8 || len(d.groups) != 4 || pages < 6 {
				t.Errorf("%v, %d accounts, %d groups, %d pages", d.Notes, len(d.accounts), len(d.groups), pages)
			}
			results := d.Run(now)
			want := hostcheck.Pass
			if anonymous {
				want = hostcheck.Fail
			}
			if r := statusOf(t, results, "anonymous_read"); r.Status != want {
				t.Errorf("anonymous %v: %+v", anonymous, r)
			}
			if r := statusOf(t, results, "kerberos_preauthentication"); r.Status != hostcheck.Fail || r.Accounts[0] != "weak" {
				t.Errorf("%+v", r)
			}
			if r := statusOf(t, results, "directory_replication"); r.Status != hostcheck.Pass {
				t.Errorf("%+v", r)
			}
			if strings.Contains(clear, "reader") {
				t.Error("the sign-in went over an open connection")
			}
		}
	}
}

// The password never leaves without TLS and a certificate that fits.
func TestPasswordNeedsASafeConnection(t *testing.T) {
	for name, c := range map[string]struct {
		server   *testServer
		startTLS bool
		change   func(*Server)
	}{
		"a certificate of a stranger": {&testServer{}, false, func(s *Server) { s.Roots = x509.NewCertPool() }},
		"another name":                {&testServer{}, false, func(s *Server) { s.Address = strings.Replace(s.Address, "127.0.0.1", "localhost", 1) }},
		"no StartTLS":                 {&testServer{startTLS: 52}, true, nil},
		"words slipped in before TLS": {&testServer{after: done(opBindReply, 0)}, true, nil},
	} {
		c.server.password = "pass-of-reader"
		c.server.start(t, c.startTLS)
		s := Server{Address: c.server.address, StartTLS: c.startTLS, Roots: c.server.roots, User: "reader", Password: c.server.password}
		if c.change != nil {
			c.change(&s)
		}
		if _, err := Read(t.Context(), s); err == nil {
			t.Errorf("%s: it was accepted", name)
		} else if strings.Contains(err.Error(), s.Password) {
			t.Errorf("%s: the error shows the password: %v", name, err)
		}
		c.server.mu.Lock()
		if c.server.signed || strings.Contains(c.server.clear.String(), "pass-of") {
			t.Errorf("%s: the password was sent", name)
		}
		c.server.mu.Unlock()
	}
	s := &testServer{password: "right"}
	s.start(t, false)
	for _, password := range []string{"wrong", ""} {
		if _, err := Read(t.Context(), Server{Address: s.address, Roots: s.roots, User: "reader", Password: password}); err == nil {
			t.Errorf("signed in with %q", password)
		}
	}
}

func TestServerAddress(t *testing.T) {
	for text, want := range map[string]string{"dc1.corp.example": "dc1.corp.example 636 false", "dc1:3269": "dc1 3269 false", "ldaps://dc1": "dc1 636 false",
		"ldap://dc1": "dc1 389 true", "LDAP://dc1:1389/": "dc1 1389 true", "[2001:db8::1]:636": "2001:db8::1 636 false", "2001:db8::1": "2001:db8::1 636 false"} {
		host, port, startTLS, err := Server{Address: text}.address()
		if got := host + " " + port + map[bool]string{true: " true", false: " false"}[startTLS]; err != nil || got != want {
			t.Errorf("%s: %s %v", text, got, err)
		}
	}
	for _, text := range []string{"", "http://dc1", "ldaps://", "ldaps://ana:x@dc1", "ldaps://dc1/DC=corp", "dc1/x", "ana@dc1"} {
		if host, _, _, err := (Server{Address: text}).address(); err == nil {
			t.Errorf("%q is accepted as %q", text, host)
		}
	}
}

func TestBER(t *testing.T) {
	for _, n := range []int64{0, 1, 127, 128, 255, 256, -1, -128, -129, math.MaxInt64, math.MinInt64} {
		r := &berReader{data: berInt(tagInt, n)}
		if got := r.int(tagInt); got != n || r.err != nil || r.more() {
			t.Errorf("%d is %d, %v", n, got, r.err)
		}
	}
	long := strings.Repeat("x", 70000)
	if got := (&berReader{data: berText(tagOctets, long)}).take(tagOctets); string(got) != long {
		t.Error("a long text is lost")
	}
	for _, data := range [][]byte{{}, {0x30}, {0x30, 0x80}, {0x30, 0x85, 1, 1, 1, 1, 1}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, {0x30, 5, 1}, {0x3f, 1, 0}, {0x02, 1, 0}} {
		if _, err := readMessage(bytes.NewReader(data)); err == nil {
			t.Errorf("%x was read", data)
		}
	}
	// Any damage to an answer gives an error or an entry, and no panic.
	good := ber(tagSeq, berText(tagOctets, "CN=a"), ber(tagSeq, ber(tagSeq, berText(tagOctets, "memberOf"), ber(tagSet, berText(tagOctets, "b"), berText(tagOctets, "c")))))[2:]
	if e, err := readEntry(&berReader{data: good}); err != nil || len(e.Attrs["memberof"]) != 2 {
		t.Fatal(e, err)
	}
	for i := range good {
		for _, b := range []byte{0, 1, 0x30, 0x80, 0x84, 0xff} {
			changed := bytes.Clone(good)
			changed[i] = b
			_, _ = readEntry(&berReader{data: changed})
			_, _ = readEntry(&berReader{data: changed[:i]})
		}
	}
}

func TestStopsWhenAsked(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Read(ctx, Server{Address: listener.Addr().String(), User: "a", Password: "b"}); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("a silent server holds it for %s: %v", time.Since(start), err)
	}
}
