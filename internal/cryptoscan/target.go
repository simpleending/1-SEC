package cryptoscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	maxFileSize = 1 << 20
	dialTimeout = 5 * time.Second
)

var stepTimeout = 8 * time.Second // one whole connection; shorter in tests

// Target is one server that the user named.
type Target struct {
	Host     string
	Port     int
	StartTLS string // smtp, imap, pop3, postgres, or empty for TLS from the first byte
}

var startTLSPort = map[string]int{"smtp": 25, "imap": 143, "pop3": 110, "postgres": 5432}

// ParseTarget reads HOST, HOST:PORT or smtp://HOST:PORT (also imap, pop3 and
// postgres). It contacts nobody.
func ParseTarget(text string, port int) (Target, error) {
	t := Target{Port: port}
	rest := strings.TrimSpace(text)
	if scheme, after, ok := strings.Cut(rest, "://"); ok {
		scheme = strings.ToLower(scheme)
		if scheme != "tls" && scheme != "https" && scheme != "ssh" {
			if startTLSPort[scheme] == 0 {
				return t, fmt.Errorf("%q: the part before :// must be smtp, imap, pop3 or postgres", text)
			}
			t.StartTLS, t.Port = scheme, startTLSPort[scheme]
		}
		rest = strings.TrimSuffix(after, "/")
	}
	t.Host = rest
	if host, number, err := net.SplitHostPort(rest); err == nil {
		n, err := strconv.Atoi(number)
		if err != nil || n < 1 || n > 65535 {
			return t, fmt.Errorf("%q: the port must be a number from 1 to 65535", text)
		}
		t.Host, t.Port = host, n
	}
	t.Host = strings.Trim(t.Host, "[]")
	if _, err := netip.ParseAddr(t.Host); err != nil && !hostName(t.Host) {
		return t, fmt.Errorf("%q is not a host name or an address", text)
	}
	return t, nil
}

func hostName(s string) bool {
	if s == "" || len(s) > 253 || s[0] == '-' || s[0] == '.' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' && r != '_' {
			return false
		}
	}
	return true
}

func (t Target) String() string {
	s := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	if t.StartTLS != "" {
		s = t.StartTLS + "://" + s
	}
	return s
}

// resolve picks one address, so that every connection of a scan reaches the
// same server behind a name with several.
func (t Target) resolve(ctx context.Context) (string, error) {
	if a, err := netip.ParseAddr(t.Host); err == nil {
		return net.JoinHostPort(a.String(), strconv.Itoa(t.Port)), nil
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", t.Host)
	if err != nil {
		return "", err
	}
	last := errors.New("the name has no address")
	for _, a := range found[:min(len(found), 4)] {
		address := net.JoinHostPort(a.Unmap().String(), strconv.Itoa(t.Port))
		conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", address)
		if err == nil {
			_ = conn.Close()
			return address, nil
		}
		last = err
	}
	return "", last
}

// startTLS asks the server to change to TLS, as RFC 3207 (SMTP), RFC 9051
// (IMAP), RFC 2595 (POP3) and the PostgreSQL protocol say.
func startTLS(conn net.Conn, protocol string) error {
	say := func(text string) error { _, err := io.WriteString(conn, text); return err }
	switch protocol {
	case "smtp":
		if err := smtpReply(conn, "220"); err != nil {
			return err
		}
		if err := say("EHLO localhost\r\n"); err != nil {
			return err
		}
		if err := smtpReply(conn, "250"); err != nil {
			return err
		}
		if err := say("STARTTLS\r\n"); err != nil {
			return err
		}
		return smtpReply(conn, "220")
	case "imap":
		if _, err := readLine(conn); err != nil {
			return err
		}
		if err := say("a1 STARTTLS\r\n"); err != nil {
			return err
		}
		for range 32 {
			line, err := readLine(conn)
			if err != nil {
				return err
			}
			if answer, ok := strings.CutPrefix(line, "a1 "); ok {
				if strings.HasPrefix(strings.ToUpper(answer), "OK") {
					return nil
				}
				return fmt.Errorf("the server refused STARTTLS: %s", clean(line))
			}
		}
		return errors.New("the server did not answer STARTTLS")
	case "pop3":
		for _, command := range []string{"", "STLS\r\n"} {
			if err := say(command); err != nil {
				return err
			}
			line, err := readLine(conn)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(line, "+OK") {
				return fmt.Errorf("the server refused STLS: %s", clean(line))
			}
		}
		return nil
	case "postgres":
		if err := say("\x00\x00\x00\x08\x04\xd2\x16\x2f"); err != nil { // SSLRequest
			return err
		}
		answer := make([]byte, 1)
		if _, err := io.ReadFull(conn, answer); err != nil {
			return err
		}
		if answer[0] != 'S' {
			return errors.New("the database server has TLS turned off")
		}
		return nil
	}
	return fmt.Errorf("unknown protocol %q", protocol)
}

func smtpReply(conn net.Conn, code string) error {
	for range 64 {
		line, err := readLine(conn)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, code) {
			return fmt.Errorf("the mail server answered: %s", clean(line))
		}
		if len(line) < 4 || line[3] != '-' {
			return nil
		}
	}
	return errors.New("the mail server sent too many lines")
}

// readLine reads byte by byte, so that nothing of the following TLS is taken.
func readLine(r io.Reader) (string, error) {
	var line bytes.Buffer
	one := make([]byte, 1)
	for line.Len() < 2048 {
		if _, err := io.ReadFull(r, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimRight(line.String(), "\r"), nil
		}
		line.WriteByte(one[0])
	}
	return "", errors.New("the server sent a line that is too long")
}
