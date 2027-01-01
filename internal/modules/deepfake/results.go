package deepfake

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// checkResults is what the receiving server wrote about a sender in its
// Authentication-Results line (RFC 8601). Empty means that it says nothing.
type checkResults struct {
	spf, dkim, dmarc, arc string
	signers               []string // domains with a good DKIM signature
	mailFrom, headerFrom  string
	strict                bool // the owner of the domain asks to refuse what fails
}

func (r checkResults) none() bool { return r.spf+r.dkim+r.dmarc == "" }

var dmarcRefused = map[string]bool{"fail": true, "reject": true, "quarantine": true}

var (
	checkToken  = regexp.MustCompile(`(?i)^(spf|dkim|dmarc|arc)=([a-z]+)$`)
	checkDetail = regexp.MustCompile(`(?i)^(smtp\.mailfrom|smtp\.helo|header\.d|header\.i|header\.from)=(.*)$`)
	strictRule  = regexp.MustCompile(`(?i)\bp=(reject|quarantine)\b`)
)

// readResults takes only real results. The sender chooses the addresses that
// servers repeat in comments and quotes, and can write "dmarc=pass" there.
func readResults(line string) (r checkResults) {
	plain, notes := withoutNotes(line)
	r.strict = strictRule.MatchString(notes) || strictRule.MatchString(plain)
	method, lastDKIM := "", ""
	for _, token := range strings.FieldsFunc(plain, func(c rune) bool { return strings.ContainsRune(" \t\r\n;,", c) }) {
		if m := checkToken.FindStringSubmatch(token); m != nil {
			method = strings.ToLower(m[1])
			result := strings.ToLower(m[2])
			switch method {
			case "spf":
				r.spf = firstOf(r.spf, result)
			case "dkim": // a message may carry several signatures
				lastDKIM = result
				if r.dkim != "pass" {
					r.dkim = result
				}
			case "dmarc":
				switch { // with two answers, one of them is not from the server
				case r.dmarc == "" || dmarcRefused[result]:
					r.dmarc = result
				case r.dmarc != result && !dmarcRefused[r.dmarc]:
					r.dmarc = "unclear"
				}
			case "arc":
				r.arc = firstOf(r.arc, result)
			}
			continue
		}
		m := checkDetail.FindStringSubmatch(token)
		if m == nil {
			continue
		}
		value := strings.ToLower(strings.Trim(m[2], ".<>"))
		if at := strings.LastIndexByte(value, '@'); at >= 0 {
			value = value[at+1:]
		}
		switch name := strings.ToLower(m[1]); {
		case method == "spf" && name == "smtp.mailfrom":
			r.mailFrom = firstOf(r.mailFrom, value)
		case method == "dkim" && lastDKIM == "pass" && len(r.signers) < 8:
			r.signers = append(r.signers, value)
		case method == "dmarc" && name == "header.from":
			r.headerFrom = firstOf(r.headerFrom, value)
		}
	}
	return r
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// withoutNotes separates comments in brackets and quoted text from the rest.
func withoutNotes(line string) (plain, notes string) {
	var out, aside strings.Builder
	depth, quoted, skip := 0, false, false
	for _, c := range line {
		switch {
		case skip:
			skip = false
			continue
		case c == '\\' && (quoted || depth > 0):
			skip = true
			continue
		case c == '"' && depth == 0:
			quoted = !quoted
			out.WriteByte('_') // keeps "x dmarc=pass"@a.example one word
			continue
		case quoted:
			continue
		case c == '(':
			depth++
			out.WriteByte(' ')
			aside.WriteByte(' ')
			continue
		case c == ')' && depth > 0:
			depth--
			continue
		case depth > 0:
			aside.WriteRune(c)
			continue
		}
		out.WriteRune(c)
	}
	return out.String(), aside.String()
}

// Results that only the receiving server may state.
var resultHeader = regexp.MustCompile(`(?i)^(x-)?(arc-)?(authentication-results(-original)?|received-spf)\s*:`)

var receivedBy = regexp.MustCompile(`(?i)\bby\s+([\w.-]+)`)

// trustedLine picks the results that one of the named servers wrote. Each
// server puts its lines on top, and lines further down came with the message.
// So only the first group counts, and nothing below the next Received line.
func trustedLine(headers string, servers []string) string {
	named := func(host string) bool {
		host = strings.ToLower(strings.Trim(host, "."))
		return slices.ContainsFunc(servers, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) })
	}
	var found []string
	own, others := false, 0
	for _, line := range unfolded(headers) {
		name, value, _ := strings.Cut(line, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "received":
			if len(found) > 0 {
				return strings.Join(found, "; ")
			}
			plain, _ := withoutNotes(value)
			if m := receivedBy.FindStringSubmatch(plain); m != nil && named(m[1]) {
				own = true
			} else if others++; own || others > 3 {
				return ""
			}
		case "authentication-results":
			plain, _ := withoutNotes(value)
			id, _, _ := strings.Cut(strings.TrimSpace(plain), ";")
			id, _, _ = strings.Cut(strings.TrimSpace(id), " ")
			// Exchange Online writes no name of its own.
			if named(id) || strings.Contains(id, "=") && slices.Contains(servers, "outlook.com") {
				if _, rest, ok := strings.Cut(value, ";"); ok && named(id) {
					value = rest
				}
				found = append(found, value)
			}
		}
	}
	return strings.Join(found, "; ")
}

// unfolded joins header lines that continue on the next line.
func unfolded(headers string) []string {
	var lines []string
	for line := range strings.Lines(headers) {
		line = strings.TrimRight(line, "\r\n")
		if len(lines) > 0 && line != "" && (line[0] == ' ' || line[0] == '\t') {
			lines[len(lines)-1] += " " + strings.TrimSpace(line)
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// MailFileSource marks a message that 1-SEC read from a mail file itself. The
// sender wrote every line of such a file that the own server did not add.
const MailFileSource = "file"

func fromMailFile(event *core.SecurityEvent) bool {
	return getStringDetail(event, "mail_source") == MailFileSource
}

// withTrustedResults leaves only the results of the servers that the settings
// name. Without names, a program that reports mail vouches for what it sends,
// but nobody vouches for a file.
func (s *Shield) withTrustedResults(event *core.SecurityEvent) *core.SecurityEvent {
	if len(s.mail.servers) == 0 && !fromMailFile(event) {
		return event
	}
	_, isMap := event.Details["headers"].(map[string]any)
	headers, _ := core.ScanText(headerText(event), core.LongText)
	trusted := ""
	if isMap { // no order is left, so the one line must be the server's own
		trusted = trustedLine("Authentication-Results: "+checkedBy(event, ""), s.mail.servers)
	} else {
		trusted = trustedLine(headers, s.mail.servers)
	}
	kept := make([]string, 0, 32)
	if trusted != "" {
		kept = append(kept, "Authentication-Results: "+trusted)
	}
	for _, line := range unfolded(headers) {
		if !resultHeader.MatchString(line) {
			kept = append(kept, line)
		}
	}
	seen := *event
	seen.Details = maps.Clone(event.Details)
	seen.Details["headers"] = strings.Join(kept, "\n")
	return &seen
}
