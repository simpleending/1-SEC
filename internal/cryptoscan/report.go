package cryptoscan

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	Pass = "pass"
	Fail = "fail"
	// NotKnown is a fact that could not be tested. It is never a pass.
	NotKnown = "unknown"
)

// The weight of a failed check.
const (
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

// Finding is one checked fact.
type Finding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Object   string `json:"object,omitempty"` // the file, when a check covers many
	Status   string `json:"status"`           // pass, fail or unknown
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// Protocol is one version that a server speaks, for the inventory.
type Protocol struct {
	Type    string   `json:"type"` // tls or ssh
	Version string   `json:"version"`
	Ciphers []string `json:"ciphers,omitempty"` // those that were seen, not every possible one
}

// Certificate holds the public facts of a certificate.
type Certificate struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	KeyAlgorithm string    `json:"key_algorithm"`
	KeyBits      int       `json:"key_bits,omitempty"`
	Signature    string    `json:"signature_algorithm"`
	SHA256       string    `json:"sha256"`
	CA           bool      `json:"ca"`
	Where        string    `json:"where"`
}

// Key describes a key file. The key itself is never kept.
type Key struct {
	Kind      string `json:"kind"`   // private, public or certificate request
	Format    string `json:"format"` // PEM, DER, OpenSSH, PKCS#12, JKS or JCEKS
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Locked    string `json:"locked,omitempty"` // yes, no or unknown; for private keys
	Rights    string `json:"rights,omitempty"`
	Count     int    `json:"count,omitempty"` // locked keys of one key store, seen only from outside
	Where     string `json:"where"`
}

// NamedAlgorithm is an algorithm that a server offers or a setting names.
type NamedAlgorithm struct {
	Name  string `json:"name"`
	Use   string `json:"use"` // key exchange, cipher, mac, host key
	Where string `json:"where"`
}

// Report is the result of looking at one server or at this computer.
type Report struct {
	Kind         string           `json:"kind"` // tls, ssh or files
	Target       string           `json:"target"`
	Address      string           `json:"address,omitempty"`
	Time         time.Time        `json:"time"`
	Connections  int              `json:"connections,omitempty"`
	Findings     []Finding        `json:"checks"`
	Protocols    []Protocol       `json:"protocols,omitempty"`
	Algorithms   []NamedAlgorithm `json:"algorithms,omitempty"`
	Certificates []Certificate    `json:"certificates,omitempty"`
	Keys         []Key            `json:"keys,omitempty"`
	Gaps         []string         `json:"not_looked_at,omitempty"`
	Stopped      bool             `json:"stopped,omitempty"` // a limit ended the scan of files early
}

// Reached is false for a server that gave no usable answer.
func (r *Report) Reached() bool {
	return len(r.Findings) > 0 && r.Findings[0].Status == Pass
}

func (r *Report) pass(id, title, format string, a ...any) {
	r.Findings = append(r.Findings, Finding{ID: id, Title: title, Status: Pass, Detail: clean(fmt.Sprintf(format, a...))})
}

func (r *Report) fail(id, title, severity, fix, format string, a ...any) {
	r.Findings = append(r.Findings, Finding{ID: id, Title: title, Status: Fail, Severity: severity, Detail: clean(fmt.Sprintf(format, a...)), Fix: fix})
}

func (r *Report) unknown(id, title, fix, format string, a ...any) {
	r.Findings = append(r.Findings, Finding{ID: id, Title: title, Status: NotKnown, Detail: clean(fmt.Sprintf(format, a...)), Fix: fix})
}

// Count returns how many checks passed, failed and stayed unknown.
func (r *Report) Count() (pass, fail, unknown int) {
	for _, f := range r.Findings {
		switch f.Status {
		case Pass:
			pass++
		case Fail:
			fail++
		default:
			unknown++
		}
	}
	return pass, fail, unknown
}

// clean keeps text that a server or a file wrote to one short printable line.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:397], "") + "..."
	}
	return s
}

// some names a few and counts the rest.
func some(names []string) string {
	const shown = 8
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}
