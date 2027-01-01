package directorycheck

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// A small LDAP client (RFC 4511) that can sign in with a password and search.
// It speaks over TLS only, follows no referral and writes nothing.

const (
	pageSize      = 500
	maxPages      = 20000
	replyTimeout  = time.Minute
	startTLSName  = "1.3.6.1.4.1.1466.20037"
	pagedControl  = "1.2.840.113556.1.4.319"
	sdFlagsOption = "1.2.840.113556.1.4.801"

	opBind, opBindReply         = 0x60, 0x61
	opUnbind                    = 0x42
	opSearch                    = 0x63
	opEntry, opDone, opReferral = 0x64, 0x65, 0x73
	opExtended, opExtendedReply = 0x77, 0x78

	scopeBase, scopeSubtree = 0, 2

	codeOperations, codeTimeLimit, codeSizeLimit, codeAdminLimit = 1, 3, 4, 11
)

// Server says where the directory is and who asks.
type Server struct {
	Address  string // host, host:port, ldaps://host or ldap://host
	StartTLS bool   // begin without TLS on port 389 and turn it on before anything else
	Roots    *x509.CertPool
	User     string
	Password string
	Base     string // empty: the one that the server names
}

// Entry is one object of the directory. The names of its attributes are in
// small letters and without options.
type Entry struct {
	DN    string
	Attrs map[string][][]byte
	// Partial is true when the server gave only the first values of a long list.
	Partial bool
}

func (e *Entry) text(name string) string {
	if v := e.Attrs[name]; len(v) > 0 {
		return string(v[0])
	}
	return ""
}

func (e *Entry) add(name string, value []byte) {
	name, options, _ := strings.Cut(strings.ToLower(name), ";")
	if strings.HasPrefix(options, "range=") && !strings.HasSuffix(options, "-*") {
		e.Partial = true
	}
	e.Attrs[name] = append(e.Attrs[name], value)
}

// codeError is an answer that is no success.
type codeError struct {
	code int64
	text string
}

func (e codeError) Error() string {
	name := map[int64]string{
		1: "it needs a sign-in first", 2: "protocol error", 3: "time limit", 4: "size limit", 7: "it does not accept a password here", 8: "it wants a stronger sign-in",
		11: "limit of the administrator", 12: "it does not know an option", 13: "it wants an encrypted connection", 32: "no such entry", 34: "the name is not valid",
		48: "this account may not sign in this way", 49: "the user name or password is wrong, or the account is locked", 50: "not allowed", 51: "busy", 52: "not available", 53: "it is not willing to",
	}[e.code]
	text := fmt.Sprintf("the directory answered: %s (code %d)", cmp.Or(name, "error"), e.code)
	if e.text != "" {
		text += ": " + plain(e.text)
	}
	return text
}

type client struct {
	conn net.Conn
	id   int64
}

// address returns host and port, and whether TLS starts inside the protocol.
func (s Server) address() (host, port string, startTLS bool, err error) {
	text, startTLS := strings.TrimSpace(s.Address), s.StartTLS
	if scheme, rest, ok := strings.Cut(text, "://"); ok {
		u, err := url.Parse(text)
		if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return "", "", false, fmt.Errorf("%q is no address of a server such as ldaps://dc1.corp.example", plain(rest))
		}
		switch strings.ToLower(scheme) {
		case "ldaps":
			if startTLS {
				return "", "", false, errors.New("use either ldaps:// or StartTLS")
			}
		case "ldap":
			startTLS = true
		default:
			return "", "", false, errors.New("the address starts with ldaps:// or ldap://")
		}
		text = u.Host
	}
	port = "636"
	if startTLS {
		port = "389"
	}
	if h, p, err := net.SplitHostPort(text); err == nil {
		text, port = h, p
	}
	if text = strings.Trim(text, "[]"); text == "" || strings.ContainsAny(text, " /\\@") {
		return "", "", false, errors.New("give the name of a domain controller, such as dc1.corp.example")
	}
	return text, port, startTLS, nil
}

func dial(ctx context.Context, s Server) (*client, error) {
	host, port, startTLS, err := s.address()
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	c := &client{conn: conn}
	if startTLS {
		if err := c.startTLS(); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("the server does not turn on TLS, so no password is sent: %w", err)
		}
	}
	secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: s.Roots, MinVersion: tls.VersionTLS12})
	_ = conn.SetDeadline(time.Now().Add(replyTimeout))
	if err := secure.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("no safe connection, so no password is sent: %w", err)
	}
	c.conn = secure
	// End a wait when the whole check is stopped.
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return c, nil
}

func (c *client) send(op []byte, controls ...[]byte) error {
	c.id++
	parts := [][]byte{berInt(tagInt, c.id), op}
	if len(controls) > 0 {
		parts = append(parts, ber(0xa0, controls...))
	}
	_ = c.conn.SetDeadline(time.Now().Add(replyTimeout))
	_, err := c.conn.Write(ber(tagSeq, parts...))
	return err
}

// receive returns the next answer to the last question.
func (c *client) receive() (op byte, body, controls *berReader, err error) {
	for range 4 * pageSize { // a question that was given up can leave a page behind
		_ = c.conn.SetDeadline(time.Now().Add(replyTimeout))
		data, err := readMessage(c.conn)
		if err != nil {
			return 0, nil, nil, err
		}
		r := &berReader{data: data}
		id := r.int(tagInt)
		op, value := r.any()
		if r.err != nil {
			return 0, nil, nil, r.err
		}
		if id == 0 {
			return 0, nil, nil, errors.New("the server ended the connection")
		}
		if id != c.id {
			continue // the rest of an earlier answer
		}
		controls = &berReader{}
		if r.peek() == 0xa0 {
			controls = r.in(0xa0)
		}
		return op, &berReader{data: value}, controls, nil
	}
	return 0, nil, nil, errBER
}

// result reads an LDAPResult.
func result(r *berReader) error {
	code := r.int(tagEnum)
	r.take(tagOctets)
	text := r.take(tagOctets)
	if r.err != nil {
		return r.err
	}
	if code != 0 {
		return codeError{code, string(text)}
	}
	return nil
}

func (c *client) ask(op []byte, want byte) error {
	if err := c.send(op); err != nil {
		return err
	}
	got, body, _, err := c.receive()
	if err != nil {
		return err
	}
	if got != want {
		return errBER
	}
	return result(body)
}

func (c *client) startTLS() error {
	return c.ask(ber(opExtended, berText(0x80, startTLSName)), opExtendedReply)
}

func (c *client) bind(user, password string) error {
	if user == "" || password == "" {
		// A server takes an empty password for a guest and says yes (RFC 4513, 5.1.2).
		return errors.New("a user name and a password are needed")
	}
	return c.ask(ber(opBind, berInt(tagInt, 3), berText(tagOctets, user), berText(0x80, password)), opBindReply)
}

func (c *client) close() {
	_ = c.send([]byte{opUnbind, 0})
	_ = c.conn.Close()
}

type filter []byte

func present(name string) filter { return berText(0x87, name) }
func equals(name, value string) filter {
	return ber(0xa3, berText(tagOctets, name), berText(tagOctets, value))
}

type query struct {
	base   string
	scope  int64
	filter filter
	limit  int64 // of the server; 0: none, and the answer comes in pages
	dacl   bool  // ask for the access list without the part that needs more rights
	attrs  []string
}

// search calls each for every entry. It stops without an error when each returns
// false. stopped is the reason why the server did not give everything.
func (c *client) search(q query, each func(*Entry) bool) (stopped string, err error) {
	var cookie []byte
	for range maxPages {
		names := make([][]byte, len(q.attrs))
		for i, name := range q.attrs {
			names[i] = berText(tagOctets, name)
		}
		var controls [][]byte
		if q.limit == 0 {
			value := ber(tagSeq, berInt(tagInt, pageSize), ber(tagOctets, cookie))
			controls = append(controls, ber(tagSeq, berText(tagOctets, pagedControl), ber(tagOctets, value)))
		}
		if q.dacl {
			controls = append(controls, ber(tagSeq, berText(tagOctets, sdFlagsOption), ber(tagOctets, ber(tagSeq, berInt(tagInt, 4)))))
		}
		if err := c.send(ber(opSearch, berText(tagOctets, q.base), berInt(tagEnum, q.scope), berInt(tagEnum, 0), berInt(tagInt, q.limit), berInt(tagInt, 0),
			berBool(false), q.filter, ber(tagSeq, names...)), controls...); err != nil {
			return "", err
		}
		next, more, stopped, err := c.page(each)
		if err != nil || !more || stopped != "" || len(next) == 0 {
			return stopped, err
		}
		cookie = next
	}
	return "the server sent too many pages", nil
}

// page reads the answers to one question. more is false when each wants no more.
func (c *client) page(each func(*Entry) bool) (cookie []byte, more bool, stopped string, err error) {
	more = true
	for {
		op, body, controls, err := c.receive()
		if err != nil {
			return nil, false, "", err
		}
		switch op {
		case opEntry:
			e, err := readEntry(body)
			if err != nil {
				return nil, false, "", err
			}
			if !each(e) {
				return nil, false, "", nil
			}
		case opReferral: // another server, which is not asked
		case opDone:
			var code codeError
			if err := result(body); errors.As(err, &code) && (code.code == codeSizeLimit || code.code == codeTimeLimit || code.code == codeAdminLimit) {
				return nil, true, code.Error(), nil
			} else if err != nil {
				return nil, false, "", err
			}
			cookie, err := pageCookie(controls)
			return cookie, more, "", err
		default:
			return nil, false, "", errBER
		}
	}
}

func readEntry(body *berReader) (*Entry, error) {
	e := &Entry{DN: string(body.take(tagOctets)), Attrs: map[string][][]byte{}}
	list := body.in(tagSeq)
	for list.more() {
		attr := list.in(tagSeq)
		name := string(attr.take(tagOctets))
		values := attr.in(tagSet)
		for values.more() {
			if v := values.take(tagOctets); values.err == nil {
				e.add(name, v)
			}
		}
		if err := errors.Join(attr.err, values.err); err != nil {
			return nil, err
		}
	}
	return e, errors.Join(body.err, list.err)
}

func pageCookie(controls *berReader) ([]byte, error) {
	for controls.more() {
		c := controls.in(tagSeq)
		name := string(c.take(tagOctets))
		if c.peek() == tagBool {
			c.take(tagBool)
		}
		if name != pagedControl {
			continue
		}
		value := (&berReader{data: c.take(tagOctets), err: c.err}).in(tagSeq)
		value.int(tagInt)
		cookie := value.take(tagOctets)
		return cookie, value.err
	}
	return nil, controls.err
}
