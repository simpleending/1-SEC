package cryptoscan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	maxSSHPacket = 35000 // RFC 4253, section 6.1
	sshGreeting  = "SSH-2.0-1sec_check"
)

// SSHOffer is the first key exchange message of an SSH server (RFC 4253,
// section 7.1). It is plain text and needs no sign-in.
type SSHOffer struct {
	Banner   string
	Exchange []string
	HostKeys []string
	Ciphers  []string
	MACs     []string
}

// readSSHOffer reads the greeting and the first message, and ends there.
func readSSHOffer(conn io.ReadWriter) (SSHOffer, error) {
	var o SSHOffer
	for range 32 { // a server may send other lines first
		line, err := readLine(conn)
		if err != nil {
			return o, err
		}
		if strings.HasPrefix(line, "SSH-") {
			o.Banner = clean(line)
			break
		}
	}
	if o.Banner == "" {
		return o, errors.New("the server sent no SSH greeting")
	}
	if !strings.HasPrefix(o.Banner, "SSH-2.0-") && !strings.HasPrefix(o.Banner, "SSH-1.99-") {
		return o, nil // version 1 only
	}
	if _, err := io.WriteString(conn, sshGreeting+"\r\n"); err != nil {
		return o, err
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head); err != nil {
		return o, err
	}
	size, padding := binary.BigEndian.Uint32(head), int(head[4])
	if size < 18 || size > maxSSHPacket || int(size) < padding+18 {
		return o, errors.New("the first SSH message has a wrong size")
	}
	body := make([]byte, size-1)
	if _, err := io.ReadFull(conn, body); err != nil {
		return o, err
	}
	body = body[:len(body)-padding]
	if body[0] != 20 { // SSH_MSG_KEXINIT
		return o, fmt.Errorf("the first SSH message has type %d, not 20", body[0])
	}
	body = body[17:] // type and cookie
	var lists [6][]string
	for i := range lists {
		if len(body) < 4 {
			return o, errors.New("the first SSH message is cut off")
		}
		n := binary.BigEndian.Uint32(body)
		// #nosec G115 -- at least four bytes
		if uint64(n) > uint64(len(body)-4) {
			return o, errors.New("the first SSH message is cut off")
		}
		if n > 0 {
			lists[i] = strings.Split(clipNames(string(body[4:4+n])), ",")
		}
		body = body[4+n:]
	}
	// Ciphers and MACs are listed for each direction. Count both.
	o.Exchange, o.HostKeys = lists[0], lists[1]
	o.Ciphers, o.MACs = merge(lists[2], lists[3]), merge(lists[4], lists[5])
	return o, nil
}

// clipNames keeps algorithm names printable. They come from a stranger.
func clipNames(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
}

func merge(a, b []string) []string {
	out := slices.Clone(a)
	for _, name := range b {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// OldSSH returns the offered algorithms that should be turned off. Exchange
// methods follow RFC 9142, RC4 follows RFC 8758. HMAC with SHA-1 is not listed,
// because that use of SHA-1 still holds.
func OldSSH(o SSHOffer) (names []string, broken bool) {
	for _, name := range o.Exchange {
		if a := Read(name); a.Old != "" || a.WeakSize(0) || strings.HasPrefix(name, "rsa1024") {
			names, broken = append(names, name), broken || a.WeakSize(0) || strings.HasPrefix(name, "rsa1024")
		}
	}
	for _, name := range o.HostKeys {
		if base, _, _ := strings.Cut(name, "@"); base == "ssh-rsa" || base == "ssh-dss" || strings.HasPrefix(base, "ssh-rsa-cert") || strings.HasPrefix(base, "ssh-dss-cert") {
			names, broken = append(names, name), broken || strings.HasPrefix(base, "ssh-dss") // both sign with SHA-1
		}
	}
	for _, name := range o.Ciphers {
		if a := Read(name); a.Old != "" || name == "none" {
			names, broken = append(names, name), broken || a.Broken || name == "none"
		}
	}
	for _, name := range o.MACs {
		if strings.HasPrefix(name, "hmac-md5") || name == "none" {
			names, broken = append(names, name), broken || name == "none"
		}
	}
	return names, broken
}

// QuantumSafeSSH returns the offered key exchanges that resist a quantum
// computer. sntrup761 does so according to its makers; ML-KEM is the standard.
func QuantumSafeSSH(exchange []string) (names []string, standard bool) {
	for _, name := range exchange {
		switch a := Read(name); a.Class {
		case PostQuantum, Hybrid:
			names, standard = append(names, name), true
		case OtherPQ:
			names = append(names, name)
		}
	}
	return names, standard
}

// ScanSSH reads what an SSH server offers, with one connection and no sign-in.
func ScanSSH(ctx context.Context, target Target) Report {
	r := Report{Kind: "ssh", Target: target.String(), Time: time.Now().UTC(), Gaps: []string{
		"The size of the host keys and of the groups in diffie-hellman-group-exchange: this needs a full key exchange.",
		"Sign-in methods. Run 1sec check --host on that computer for them.",
	}}
	const id, title = "ssh-connection", "The server answers with SSH"
	ctx, cancel := context.WithTimeout(ctx, 2*stepTimeout)
	defer cancel()
	address, err := target.resolve(ctx)
	if err != nil {
		r.unknown(id, title, "Check the name, the port and the firewall.", "no connection: %v", err)
		return r
	}
	r.Address, r.Connections = address, 1
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		r.unknown(id, title, "Check the name, the port and the firewall.", "no connection: %v", err)
		return r
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	_ = conn.SetDeadline(time.Now().Add(stepTimeout))
	o, err := readSSHOffer(conn)
	if err != nil {
		r.unknown(id, title, "Check that this port speaks SSH. A server that limits new connections may answer later.", "no usable answer: %v", err)
		return r
	}
	r.pass(id, title, "%s", o.Banner)
	r.addSSH(o)
	return r
}

func (r *Report) addSSH(o SSHOffer) {
	const v1, v1Title = "ssh-version-1", "No SSH version 1"
	const v1Fix = "Update the SSH server and remove Protocol 1 from its settings."
	version, _, _ := strings.Cut(strings.TrimPrefix(o.Banner, "SSH-"), "-")
	r.Protocols = append(r.Protocols, Protocol{Type: "ssh", Version: version, Ciphers: o.Ciphers})
	if version != "2.0" {
		r.fail(v1, v1Title, High, v1Fix, "the server offers version %s", version)
		if len(o.Exchange) == 0 {
			return
		}
	} else {
		r.pass(v1, v1Title, "version 2.0 only")
	}
	for _, list := range []struct {
		use   string
		names []string
	}{{"key exchange", o.Exchange}, {"host key", o.HostKeys}, {"cipher", o.Ciphers}, {"mac", o.MACs}} {
		for _, name := range list.names[:min(len(list.names), 100)] {
			if !sshMarker(name) {
				r.Algorithms = append(r.Algorithms, NamedAlgorithm{Name: name, Use: list.use, Where: r.Target})
			}
		}
	}
	const oldID, oldTitle = "ssh-old-algorithms", "No old algorithms"
	if old, broken := OldSSH(o); len(old) > 0 {
		severity := Low
		if broken {
			severity = Medium
		}
		r.fail(oldID, oldTitle, severity, sshOldFix, "the server offers %s", some(old))
	} else {
		r.pass(oldID, oldTitle, "none among %d offered names", len(r.Algorithms))
	}
	const pqID, pqTitle = "ssh-hybrid-exchange", "Key exchange that resists a quantum computer"
	switch safe, standard := QuantumSafeSSH(o.Exchange); {
	case standard:
		r.pass(pqID, pqTitle, "offered: %s", some(safe))
	case len(safe) > 0:
		r.pass(pqID, pqTitle, "offered: %s. Its makers say that it resists; it is no NIST standard, and OpenSSH 9.9 adds one with ML-KEM", some(safe))
	default:
		r.fail(pqID, pqTitle, Low, sshHybridFix, "the server offers none")
	}
}

const (
	sshOldFix    = "Remove these names from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in the SSH server settings, or delete those lines and use the defaults of a current OpenSSH. Check old clients first."
	sshHybridFix = "Update OpenSSH to 9.9 or later, and keep mlkem768x25519-sha256 in KexAlgorithms. Traffic recorded today can otherwise be read later."
)

// sshMarker is true for entries in the exchange list that are no algorithms.
func sshMarker(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}
