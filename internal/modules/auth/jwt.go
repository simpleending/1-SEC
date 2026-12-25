package auth

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	noneReason     = regexp.MustCompile(`(?i)\balg(orithm)?["' ]*[=: ]["' ]*none\b`)
	tokenRefused   = regexp.MustCompile(`(?i)\b(reject\w*|denied|deny|fail\w*|invalid|refused|blocked|error|not (allowed|permitted|accepted)|40[13])\b`)
	tokenAccepted  = regexp.MustCompile(`(?i)\b(accept\w*|valid|verified|success\w*|allow\w*|ok|200)\b`)
	tokenAlgFields = []string{"alg", "algorithm", "jwt_alg"}
)

// unsigned reports a token that names "none" as its signature method, so anyone
// can have written it.
func unsigned(event *core.SecurityEvent) bool {
	said := []string{}
	for _, key := range tokenAlgFields {
		said = append(said, getStringDetail(event, key))
	}
	for _, key := range []string{"claims", "header", "jwt_header"} {
		if part, ok := event.Details[key].(map[string]any); ok {
			alg, _ := part["alg"].(string)
			said = append(said, alg)
		} else if text := getStringDetail(event, key); text != "" {
			said = append(said, extractJSONField(truncate(text, 4096), "alg"))
		}
	}
	if head, _, found := strings.Cut(truncate(getStringDetail(event, "token"), 4096), "."); found {
		if decoded, err := base64.RawURLEncoding.DecodeString(head); err == nil {
			said = append(said, extractJSONField(string(decoded), "alg"))
		}
	}
	for _, alg := range said {
		if strings.EqualFold(strings.TrimSpace(alg), "none") {
			return true
		}
	}
	return noneReason.MatchString(truncate(getStringDetail(event, "reason"), 500))
}

func (f *Fortress) checkUnsigned(event *core.SecurityEvent) {
	if !unsigned(event) {
		return
	}
	status := truncate(getStringDetail(event, "status")+" "+getStringDetail(event, "outcome")+" "+getStringDetail(event, "result"), 200)
	yes := func(want string) bool {
		return strings.EqualFold(getStringDetail(event, "success"), want) || strings.EqualFold(getStringDetail(event, "valid"), want)
	}
	severity, what := core.SeverityHigh, "was presented"
	switch {
	case yes("false") || tokenRefused.MatchString(status):
		severity, what = core.SeverityLow, "was refused"
	case yes("true") || tokenAccepted.MatchString(status):
		severity, what = core.SeverityCritical, "was accepted"
	case tokenRefused.MatchString(truncate(getStringDetail(event, "reason"), 500)):
		severity, what = core.SeverityLow, "was refused"
	}
	f.raiseAlert(event, severity, "Unsigned Sign-in Token",
		fmt.Sprintf("A token with the signature method \"none\" %s for %q from %s. Nobody signed it, so its sender chose every claim in it. MITRE ATT&CK T1606.",
			what, cmp.Or(getStringDetail(event, "username"), "an unnamed user"), event.SourceIP),
		"unsigned_token")
}
