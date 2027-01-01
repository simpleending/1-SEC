// Package awspolicy judges what the conditions and patterns of an IAM policy
// really allow. It is shared by the check of a running account and the check of
// deployment files.
package awspolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Texts is one value or a list of them; both forms are valid in a policy.
type Texts []string

func (t *Texts) UnmarshalJSON(data []byte) error {
	var values []any
	if json.Unmarshal(data, &values) != nil {
		var one any
		if err := json.Unmarshal(data, &one); err != nil {
			return err
		}
		values = []any{one}
	}
	for _, value := range values {
		switch value.(type) {
		case string, bool, float64:
			*t = append(*t, fmt.Sprint(value))
		default:
			return errors.New("policy value is not text")
		}
	}
	return nil
}

// Condition maps an operator to keys, and a key to its values.
type Condition map[string]map[string]Texts

// Match compares with a pattern of IAM, where * and ? stand for any text. Large and
// small letters are the same.
func Match(pattern, text string) bool {
	pattern, text = strings.ToLower(pattern), strings.ToLower(text)
	p, t, star, from := 0, 0, -1, 0
	for t < len(text) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, from = p, t
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case star >= 0: // the last star takes one letter more
			from++
			p, t = star+1, from
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// Limits says who can still use a statement that names everybody.
type Limits struct {
	Accounts   []string // only these accounts
	Orgs       []string // only these organizations; nothing here shows whose they are
	Network    bool     // only from some addresses or private networks
	ExternalID bool     // an agreed text, which is no secret
	Other      bool     // conditions that say nothing about who it is
}

// Named says that strangers are kept out.
func (l Limits) Named() bool { return len(l.Accounts)+len(l.Orgs) > 0 || l.Network }

var (
	orgRX       = regexp.MustCompile(`^o-[a-z0-9]{10,32}$`)
	inAccountRX = regexp.MustCompile(`^(?:arn:aws[a-z-]*:[a-z0-9-]+:(?:[a-z0-9-]*|\*):)?([0-9]{12})(?::.*)?$`)
	bucketRX    = regexp.MustCompile(`^arn:aws[a-z-]*:s3:::([^*?/]+)(?:/.*)?$`)
)

// AccountOf reads the account from an account number or an ARN.
func AccountOf(principal string) string {
	if m := inAccountRX.FindStringSubmatch(principal); m != nil {
		return m[1]
	}
	return ""
}

// OpensToAll is true for an address range that no single owner has.
func OpensToAll(cidr string) (v4, v6 bool) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return false, false
	}
	address := prefix.Addr()
	if address.Is4() {
		return prefix.Bits() < 8, false
	}
	local := address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsMulticast()
	return false, prefix.Bits() < 16 && !local
}

// OpenRanges is true when the ranges together let in a large part of the
// internet. Half of it in two entries is as open as one entry for all.
func OpenRanges(cidrs []string) bool {
	var size float64
	for _, cidr := range cidrs {
		if v4, v6 := OpensToAll(cidr); v4 || v6 {
			return true
		}
		if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil && p.Addr().Is4() && !p.Addr().IsPrivate() {
			size += math.Pow(2, float64(32-p.Bits()))
		}
	}
	return size >= 1<<29
}

func isAddress(text string) bool {
	_, err1 := netip.ParsePrefix(strings.TrimSpace(text))
	_, err2 := netip.ParseAddr(strings.TrimSpace(text))
	return err1 == nil || err2 == nil
}

// demands is the operator in small letters when it demands a match. One that
// forbids a match, or that is skipped when the key is absent, limits nobody.
func demands(operator string, all ...string) bool {
	return slices.Contains(all, strings.TrimPrefix(strings.ToLower(operator), "foranyvalue:"))
}

// Limits reads the conditions.
func (c Condition) Limits() Limits {
	var l Limits
	for operator, keys := range c {
		for key, values := range keys {
			if len(values) == 0 || !demands(operator, "stringequals", "stringlike", "stringequalsignorecase", "arnequals", "arnlike", "ipaddress") {
				l.Other = true
				continue
			}
			open := func(bad func(string) bool) bool { return slices.ContainsFunc(values, bad) }
			switch strings.ToLower(key) {
			case "aws:principalaccount", "aws:sourceaccount", "aws:principalarn", "aws:sourcearn":
				var accounts []string
				bucket := false
				if open(func(value string) bool {
					if account := AccountOf(value); account != "" {
						accounts = append(accounts, account)
						return false
					}
					bucket = bucketRX.MatchString(value) // its ARN has no account
					return !bucket
				}) {
					l.Other = true // one value is open, so the whole condition is
				} else {
					l.Accounts = append(l.Accounts, accounts...)
					l.Network = l.Network || len(accounts) < len(values)
				}
			case "aws:principalorgid", "aws:principalorgpaths", "aws:sourceorgid", "aws:sourceorgpaths":
				var orgs []string
				if open(func(value string) bool {
					org, _, _ := strings.Cut(value, "/")
					orgs = append(orgs, org)
					return !orgRX.MatchString(org)
				}) {
					l.Other = true
				} else {
					l.Orgs = append(l.Orgs, orgs...)
				}
			case "aws:sourceip", "aws:vpcsourceip":
				if open(func(v string) bool { return !isAddress(v) }) || OpenRanges(values) {
					l.Other = true
				} else {
					l.Network = true
				}
			case "aws:sourcevpc", "aws:sourcevpce":
				if open(func(v string) bool { return !strings.HasPrefix(v, "vpc") || strings.ContainsAny(v, "*?") }) {
					l.Other = true
				} else {
					l.Network = true
				}
			case "sts:externalid":
				if open(func(v string) bool { return strings.Trim(v, "*?") == "" }) {
					l.Other = true
				} else {
					l.ExternalID = true
				}
			default:
				l.Other = true
			}
		}
	}
	return l
}

// GitHub is the sign-in service of GitHub Actions.
const GitHub = "token.actions.githubusercontent.com"

var (
	// Claims whose value says whose workflow it is. The branch, the environment
	// and the person who started it can be the same in a stranger's repository.
	gitHubClaims = []string{"sub", "repository", "repository_id", "repository_owner", "repository_owner_id", "job_workflow_ref", "enterprise", "enterprise_id"}
	// The owner of a repository can choose what stands in sub, so a sub without
	// one of these is no proof.
	gitHubSubjects = []string{"repo", "repository", "repository_id", "repository_owner", "repository_owner_id", "job_workflow_ref", "enterprise", "enterprise_id"}
	// The claims of the other services.
	signInClaims = map[string][]string{
		"accounts.google.com":            {"sub", "aud", "oaud", "email"},
		"cognito-identity.amazonaws.com": {"sub", "aud"},
		"gitlab.com":                     {"sub", "namespace_path", "project_path", "namespace_id", "project_id"},
	}
)

// NamesGitHubSource is true when the trust names at least the owner of the
// repository. A pattern such as repo:team* also fits repo:team-evil/x.
func (c Condition) NamesGitHubSource() bool { return c.NamesSource(GitHub) }

// NamesSource is the same for any public sign-in service.
func (c Condition) NamesSource(host string) bool {
	for operator, keys := range c {
		if !demands(operator, "stringequals", "stringlike", "stringequalsignorecase") {
			continue
		}
		for key, values := range keys {
			claim, ok := strings.CutPrefix(strings.ToLower(key), host+":")
			claims := gitHubClaims
			if host != GitHub {
				if claims = signInClaims[host]; claims == nil {
					claims = []string{"sub"}
				}
			}
			if !ok || !slices.Contains(claims, claim) || len(values) == 0 {
				continue
			}
			if !slices.ContainsFunc(values, func(v string) bool { return !namesOwner(host, claim, v) }) {
				return true
			}
		}
	}
	return false
}

func namesOwner(host, claim, value string) bool {
	open := strings.IndexAny(value, "*?")
	fixed := value
	if open >= 0 {
		fixed = value[:open]
	}
	if claim != "sub" {
		return value != "" && (open < 0 || strings.IndexByte(fixed, '/') > 0)
	}
	kind, name, _ := strings.Cut(fixed, ":")
	if host == GitHub {
		if !slices.Contains(gitHubSubjects, strings.ToLower(kind)) {
			return false
		}
		if strings.EqualFold(kind, "repo") {
			return strings.IndexByte(name, '/') > 0
		}
	} else if open >= 0 && name == "" { // org/NAME/project/*
		_, name, _ = strings.Cut(fixed, "/")
	}
	if open < 0 {
		return value != "" && (host != GitHub || name != "")
	}
	return strings.IndexAny(name, "/:") > 0 // the name ends before the open part
}
