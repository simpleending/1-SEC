package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// awsStatement is one statement of an IAM policy, read only as far as the
// checks need it.
type awsStatement struct {
	Sid          string
	Effect       string
	Principal    awsPrincipals
	NotPrincipal awsPrincipals
	Action       awsTexts
	NotAction    awsTexts
	Resource     awsTexts
	Condition    map[string]map[string]awsTexts
}

// awsTexts is one value or a list of them; both forms are valid in a policy.
type awsTexts []string

func (t *awsTexts) UnmarshalJSON(data []byte) error {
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

// awsPrincipals maps a kind, such as AWS or Federated, to its names.
type awsPrincipals map[string]awsTexts

func (p *awsPrincipals) UnmarshalJSON(data []byte) error {
	if string(data) == `"*"` {
		*p = awsPrincipals{"AWS": {"*"}}
		return nil
	}
	return json.Unmarshal(data, (*map[string]awsTexts)(p))
}

// parseAWSPolicy reads a policy document, which IAM sends percent-encoded.
func parseAWSPolicy(document string) ([]awsStatement, error) {
	if plain, err := url.PathUnescape(document); err == nil && !strings.HasPrefix(strings.TrimSpace(document), "{") {
		document = plain
	}
	var policy struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(document), &policy) != nil || len(policy.Statement) == 0 {
		return nil, errors.New("unreadable policy")
	}
	var statements []awsStatement
	if policy.Statement[0] == '{' {
		statements = make([]awsStatement, 1)
		if json.Unmarshal(policy.Statement, &statements[0]) != nil {
			return nil, errors.New("unreadable policy")
		}
	} else if json.Unmarshal(policy.Statement, &statements) != nil {
		return nil, errors.New("unreadable policy")
	}
	return statements, nil
}

// permits is true when the statement allows one action by name or by a pattern.
func (s awsStatement) permits(action string) bool {
	if !strings.EqualFold(s.Effect, "Allow") {
		return false
	}
	matches := func(patterns awsTexts) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool { return awsWildcard(pattern, action) })
	}
	if len(s.NotAction) > 0 {
		return !matches(s.NotAction)
	}
	return matches(s.Action)
}

func awsWildcard(pattern, text string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return strings.EqualFold(pattern, text)
	}
	expression := strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pattern))
	match, err := regexp.MatchString("(?is)^"+expression+"$", text)
	return err == nil && match
}

// allowsEverything is true for full rights, and for full rights over IAM, with
// which anybody can give themselves the rest. A condition may limit the
// statement, so one with a condition does not count.
func allowsEverything(statements []awsStatement) bool {
	return slices.ContainsFunc(statements, func(s awsStatement) bool {
		return len(s.Condition) == 0 && slices.Contains(s.Resource, "*") && s.permits("iam:AttachUserPolicy") && s.permits("iam:PassRole") && s.permits("iam:CreateAccessKey") && s.permits("iam:PutRolePolicy")
	})
}

// awsManagedAdmin names the policies of AWS itself that give full rights.
var awsManagedAdmin = []string{"AdministratorAccess", "IAMFullAccess"}

// awsLimits says who can still use a statement that names everybody.
type awsLimits struct {
	accounts   []string // only these accounts
	orgs       []string // only these organizations; nothing here shows whose they are
	network    bool     // only from some addresses or private networks
	externalID bool     // an agreed text, which is no secret
	other      bool     // conditions that say nothing about who it is
}

func (l awsLimits) named() bool { return len(l.accounts)+len(l.orgs) > 0 || l.network }

var (
	awsOrgRX       = regexp.MustCompile(`^o-[a-z0-9]{10,32}$`)
	awsInAccountRX = regexp.MustCompile(`^(?:arn:aws:[a-z0-9-]+:[a-z0-9-]*:)?([0-9]{12})(?::.*)?$`)
)

// awsAccountOf reads the account from an account number or an ARN.
func awsAccountOf(principal string) string {
	if m := awsInAccountRX.FindStringSubmatch(principal); m != nil {
		return m[1]
	}
	return ""
}

// limits reads the conditions. Only an operator that demands a match counts:
// one that forbids a match, or that is skipped when the key is absent, limits
// nobody.
func (s awsStatement) limits() awsLimits {
	var l awsLimits
	for operator, keys := range s.Condition {
		operator = strings.ToLower(operator)
		operator = strings.TrimPrefix(operator, "foranyvalue:")
		demands := slices.Contains([]string{"stringequals", "stringlike", "stringequalsignorecase", "arnequals", "arnlike", "ipaddress"}, operator)
		for key, values := range keys {
			if !demands {
				l.other = true
				continue
			}
			switch strings.ToLower(key) {
			case "aws:principalaccount", "aws:sourceaccount", "aws:principalarn", "aws:sourcearn":
				var accounts []string
				open := false
				for _, value := range values {
					if account := awsAccountOf(value); account != "" {
						accounts = append(accounts, account)
					} else if name, ok := strings.CutPrefix(value, "arn:aws:s3:::"); ok && !strings.ContainsAny(name[:min(len(name), 3)], "*?") && name != "" {
						l.network = true // one bucket; its ARN has no account
					} else {
						open = true
					}
				}
				if !open {
					l.accounts = append(l.accounts, accounts...)
				} else { // one value is open, so the whole condition is
					l.other = true
				}
			case "aws:principalorgid", "aws:principalorgpaths", "aws:sourceorgid", "aws:sourceorgpaths":
				var orgs []string
				for _, value := range values {
					if org, _, _ := strings.Cut(value, "/"); awsOrgRX.MatchString(org) {
						orgs = append(orgs, org)
					}
				}
				if len(orgs) == len(values) {
					l.orgs = append(l.orgs, orgs...)
				} else {
					l.other = true
				}
			case "aws:sourceip", "aws:vpcsourceip":
				if slices.ContainsFunc(values, func(v string) bool { v4, v6 := opensToAll(v); return v4 || v6 }) {
					l.other = true
				} else {
					l.network = true
				}
			case "aws:sourcevpc", "aws:sourcevpce":
				if slices.ContainsFunc(values, func(v string) bool { return !strings.HasPrefix(v, "vpc") || strings.ContainsAny(v, "*?") }) {
					l.other = true
				} else {
					l.network = true
				}
			case "sts:externalid":
				if slices.ContainsFunc(values, func(v string) bool { return strings.Trim(v, "*?") == "" }) {
					l.other = true
				} else {
					l.externalID = true
				}
			default:
				l.other = true
			}
		}
	}
	return l
}

const awsGitHub = "token.actions.githubusercontent.com"

// namesGitHubSource is true when the trust names at least the owner of the
// repository. A pattern such as repo:team* also fits repo:team-evil/x.
func (s awsStatement) namesGitHubSource() bool {
	for operator, keys := range s.Condition {
		operator = strings.ToLower(operator)
		operator = strings.TrimPrefix(operator, "foranyvalue:")
		if operator != "stringequals" && operator != "stringlike" && operator != "stringequalsignorecase" {
			continue
		}
		for key, values := range keys {
			claim, ok := strings.CutPrefix(strings.ToLower(key), awsGitHub+":")
			if !ok || claim == "aud" || len(values) == 0 {
				continue
			}
			named := func(value string) bool {
				open := strings.IndexAny(value, "*?")
				if open < 0 {
					return value != ""
				}
				fixed := value[:open]
				if rest, isRepo := strings.CutPrefix(fixed, "repo:"); isRepo {
					return strings.IndexByte(rest, '/') > 0
				}
				kind, name, _ := strings.Cut(fixed, ":")
				return claim == "sub" && kind != "" && strings.ContainsAny(name, "/:") || claim != "sub" && strings.IndexByte(fixed, '/') > 0
			}
			if !slices.ContainsFunc(values, func(v string) bool { return !named(v) }) {
				return true
			}
		}
	}
	return false
}
