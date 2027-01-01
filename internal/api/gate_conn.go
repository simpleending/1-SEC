package api

import (
	"bytes"
	"net"
	"strings"
	"sync/atomic"

	"github.com/1sec-project/1sec/internal/core"
)

// Envoy puts the address of the visitor behind /ask/envoy as it stands. Go
// answers 400 to an address such as /sale-50%-off before we see it, and Envoy
// would refuse the visitor. So a % that begins no hex number is written as %25
// while the first line of a request is read.
type looseListener struct{ net.Listener }

func (l looseListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &looseConn{Conn: conn, firstLine: true}, nil
}

type looseConn struct {
	net.Conn
	firstLine bool
	answered  atomic.Bool
	unsure    bool   // whether what follows the last answer begins a request
	start     string // what came since then
	held      string // a % whose next signs have not arrived
	ready     []byte
}

// beginsRequest is false for the rest of a body whose request came before the
// last answer. That must reach the search as it was sent. The server often reads
// one byte alone, which can be either, and then sure is false.
func beginsRequest(start string) (yes, sure bool) {
	method, address, more := strings.Cut(start, " ")
	if len(method) > 32 || strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_") != "" {
		return false, true
	}
	yes = more && strings.HasPrefix(address, envoyDoor)
	return yes, yes || more && !strings.HasPrefix(envoyDoor, address)
}

// CloseWrite lets the server end an answer cleanly while a long body still comes.
func (c *looseConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func (c *looseConn) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(p, []byte("HTTP/1.1 100 ")) { // the body of the same request follows
		c.answered.Store(true)
	}
	return c.Conn.Write(p)
}

func (c *looseConn) Read(p []byte) (int, error) {
	for len(c.ready) == 0 {
		n, err := c.Conn.Read(p)
		if n == 0 {
			return 0, err
		}
		if c.answered.Swap(false) {
			c.firstLine, c.unsure, c.start = false, true, ""
		}
		if c.unsure { // nothing so far can hold a %, so it may go on as it is
			c.start += string(p[:min(n, 64)])
			var sure bool
			c.firstLine, sure = beginsRequest(c.start)
			c.unsure = !sure
		}
		if !c.firstLine {
			return n, err
		}
		line, rest, end := strings.Cut(c.held+string(p[:n]), "\n")
		c.held = ""
		if end {
			c.firstLine = false
			c.ready = []byte(core.FixPercent(line) + "\n" + rest)
			continue
		}
		if at := strings.LastIndexByte(line, '%'); at >= 0 && at > len(line)-3 {
			line, c.held = line[:at], line[at:]
		}
		c.ready = []byte(core.FixPercent(line))
	}
	n := copy(p, c.ready)
	c.ready = c.ready[n:]
	return n, nil
}
