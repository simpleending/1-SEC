package collect

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/awspolicy"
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
	NotResource  awsTexts
	Condition    awspolicy.Condition
}

type awsTexts = awspolicy.Texts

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
	return strings.EqualFold(s.Effect, "Allow") && s.names(action)
}

func (s awsStatement) names(action string) bool {
	matches := func(patterns awsTexts) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool { return awspolicy.Match(pattern, action) })
	}
	if len(s.NotAction) > 0 {
		return !matches(s.NotAction)
	}
	return matches(s.Action)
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
