package core

import (
	"fmt"
	"regexp"
	"strings"
)

// AWSRole is a role in an AWS account that 1-SEC takes on to read that account.
type AWSRole struct {
	ARN string `yaml:"arn"`
	// ExternalID is the word that the trust policy of the role can ask for.
	ExternalID string `yaml:"external_id,omitempty"`
}

const (
	maxAWSRoles = 50
	// AWSAccountPlace stands in log_path of aws_s3 for the number of each account.
	AWSAccountPlace = "{account}"
)

var (
	awsAccountRX    = regexp.MustCompile(`^[0-9]{12}$`)
	awsRoleRX       = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[\w+=,.@/-]{1,512}$`)
	awsExternalIDRX = regexp.MustCompile(`^[\w+=,.@:/-]{2,}$`)
)

// Account gives the number of the account that holds the role, or "".
func (r AWSRole) Account() string {
	if found := awsRoleRX.FindStringSubmatch(r.ARN); found != nil {
		return found[1]
	}
	return ""
}

// EachAccount gives one source for each role, or the source itself without roles.
func (c CollectorConfig) EachAccount() []CollectorConfig {
	if len(c.Roles) == 0 {
		return []CollectorConfig{c}
	}
	all := make([]CollectorConfig, len(c.Roles))
	for i, role := range c.Roles {
		all[i] = c
		all[i].Roles = []AWSRole{role}
		all[i].LogPath = strings.ReplaceAll(c.LogPath, AWSAccountPlace, role.Account())
	}
	return all
}

func (c CollectorConfig) checkRoles() error {
	if c.Type == "aws_s3" {
		switch place := strings.Contains(c.LogPath, AWSAccountPlace); {
		case place && len(c.Roles) == 0:
			return fmt.Errorf("log_path has the place %s, which needs roles", AWSAccountPlace)
		case !place && len(c.Roles) > 1:
			return fmt.Errorf("log_path needs the place %s with several roles, or every role would read the same files again", AWSAccountPlace)
		}
	}
	if len(c.Roles) == 0 {
		return nil
	}
	if c.Type != "aws_posture" && c.Type != "aws_s3" {
		return fmt.Errorf("roles works only with aws_posture and aws_s3")
	}
	if len(c.Roles) > maxAWSRoles {
		return fmt.Errorf("roles has more than %d entries", maxAWSRoles)
	}
	seen := map[string]bool{}
	for i, role := range c.Roles {
		account := role.Account()
		switch {
		case account == "":
			return fmt.Errorf("roles[%d].arn is not the ARN of a role, such as arn:aws:iam::123456789012:role/1sec-reader. China and GovCloud are not supported", i)
		case role.ExternalID != "" && (len(role.ExternalID) > 1224 || !awsExternalIDRX.MatchString(role.ExternalID)):
			return fmt.Errorf("roles[%d].external_id needs 2 to 1224 letters, digits or the signs + = , . @ : / _ -", i)
		case seen[account]:
			return fmt.Errorf("roles[%d] is a second role in the account %s; name one for each account", i, account)
		}
		seen[account] = true
	}
	return nil
}
