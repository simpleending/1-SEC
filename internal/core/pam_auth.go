package core

import (
	"net/netip"
	"regexp"
	"strings"
)

// PAMAuth is a sign-in record that the PAM library of Linux writes for a
// program, for example "pam_unix(vsftpd:auth): authentication failure; ...".
type PAMAuth struct {
	Service string
	User    string // empty when the record names nobody
	Peer    string // the address the person came from, if it is one
	// Echo is a record without news: sshd writes its own line for the same
	// sign-in, with the address, and timers open a session for each job.
	Echo bool
}

var (
	pamHead    = regexp.MustCompile(`^(?:pam_[a-z0-9_]+\(([\w.@+-]+):[a-z]+\): |PAM \d+ more authentication failures?; )`)
	pamSession = regexp.MustCompile(`^session (?:opened|closed) for user (\S+)`)
	pamUserID  = regexp.MustCompile(`\(uid=\d+\)$`)
	pamFrom    = regexp.MustCompile(` rhost=(\S*)(?:\s+user=(\S+))?\s*$`)
	pamAsked   = regexp.MustCompile(` ruser=(\S+) rhost=`)
	pamTimer   = regexp.MustCompile(`^(?:crond?|atd|anacron|systemd-user)$`)
)

// ReadPAMAuth reads the text after "program[1234]: ". The names in it can come
// from the client, who may write more fields: with two of the same kind nobody
// is named, so that no one else is blamed.
func ReadPAMAuth(program, message string) (PAMAuth, bool) {
	head := pamHead.FindStringSubmatchIndex(message)
	if head == nil {
		return PAMAuth{}, false
	}
	p, text := PAMAuth{Service: program}, message[head[1]:] // "more failures" come without a name
	if head[2] >= 0 {
		p.Service = message[head[2]:head[3]]
	} else {
		text = " " + text
	}
	p.Echo = IsSSHLogProgram(p.Service) || pamTimer.MatchString(p.Service)
	if m := pamSession.FindStringSubmatch(text); m != nil {
		p.User = pamUserID.ReplaceAllString(m[1], "")
		return p, true
	}
	if strings.Count(text, " rhost=") != 1 || strings.Count(text, " user=") > 1 {
		return p, true
	}
	if m := pamFrom.FindStringSubmatch(text); m != nil {
		p.User = m[2]
		if peer, err := netip.ParseAddr(m[1]); err == nil && peer.Zone() == "" {
			p.Peer = peer.Unmap().String()
		}
	}
	if m := pamAsked.FindStringSubmatch(text); m != nil && p.User == "" {
		p.User = m[1]
	}
	return p, true
}
