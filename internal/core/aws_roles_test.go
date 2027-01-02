package core

import (
	"fmt"
	"strings"
	"testing"
)

func TestAWSRolesInTheSettings(t *testing.T) {
	role := func(account string) AWSRole { return AWSRole{ARN: "arn:aws:iam::" + account + ":role/team/reader"} }
	one, two := role("111111111111"), role("222222222222")
	named := two
	named.ExternalID = "our-word/7"
	many := make([]AWSRole, maxAWSRoles+1)
	for i := range many {
		many[i] = role(fmt.Sprintf("%012d", i))
	}
	for name, tc := range map[string]struct {
		kind, path string
		roles      []AWSRole
		want       string
	}{
		"two accounts":         {"aws_posture", "us-east-1", []AWSRole{one, named}, ""},
		"a bucket for each":    {"aws_s3", "s3://trail-{account}/AWSLogs/", []AWSRole{one, two}, ""},
		"a bucket of another":  {"aws_s3", "s3://trail/AWSLogs/", []AWSRole{one}, ""},
		"no roles":             {"aws_posture", "us-east-1", nil, ""},
		"read twice":           {"aws_s3", "s3://trail/AWSLogs/", []AWSRole{one, two}, "{account}"},
		"a place without role": {"aws_s3", "s3://trail/{account}/", nil, "needs roles"},
		"another source":       {"okta", "a.okta.com", []AWSRole{one}, "only with"},
		"a user":               {"aws_posture", "us-east-1", []AWSRole{{ARN: "arn:aws:iam::111111111111:user/ana"}}, "not the ARN"},
		"another partition":    {"aws_posture", "us-east-1", []AWSRole{{ARN: "arn:aws-cn:iam::111111111111:role/a"}}, "not the ARN"},
		"a line break":         {"aws_posture", "us-east-1", []AWSRole{{ARN: one.ARN + "\n"}}, "not the ARN"},
		"the same account":     {"aws_posture", "us-east-1", []AWSRole{one, {ARN: "arn:aws:iam::111111111111:role/b"}}, "second role"},
		"short word":           {"aws_posture", "us-east-1", []AWSRole{{ARN: one.ARN, ExternalID: "x"}}, "external_id"},
		"strange word":         {"aws_posture", "us-east-1", []AWSRole{{ARN: one.ARN, ExternalID: "made up&x"}}, "external_id"},
		"too many":             {"aws_posture", "us-east-1", many, "more than"},
	} {
		source := CollectorConfig{Type: tc.kind, LogPath: tc.path, Roles: tc.roles}
		if tc.kind == "aws_s3" {
			source.Region = "us-east-1"
		}
		err := CollectorsConfig{Enabled: true, Sources: []CollectorConfig{source}}.Validate()
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "made up") {
			t.Errorf("%s: the error shows the external ID", name)
		}
	}

	each := CollectorConfig{Type: "aws_s3", LogPath: "s3://trail-{account}/", Roles: []AWSRole{one, two}}.EachAccount()
	if len(each) != 2 || each[1].LogPath != "s3://trail-222222222222/" || len(each[1].Roles) != 1 || each[1].Roles[0] != two {
		t.Errorf("got %+v", each)
	}
	if text := fmt.Sprint(RedactSecrets(CollectorConfig{Type: "aws_posture", Roles: []AWSRole{named}})); strings.Contains(text, named.ExternalID) || !strings.Contains(text, named.ARN) {
		t.Errorf("shown settings: %s", text)
	}
}

func TestAcceptedFindingsOfSeveralAccounts(t *testing.T) {
	roles := []AWSRole{{ARN: "arn:aws:iam::111111111111:role/a"}, {ARN: "arn:aws:iam::222222222222:role/a"}}
	entry := func(account string) AcceptedFinding {
		return AcceptedFinding{Finding: "user_without_mfa", Resource: "ana", Reason: "key card at the door", Until: "2027-06-30", Account: account}
	}
	for name, tc := range map[string]struct {
		roles    []AWSRole
		accepted []AcceptedFinding
		want     string
	}{
		"one for each": {roles, []AcceptedFinding{entry("111111111111"), entry("222222222222")}, ""},
		"which one":    {roles, []AcceptedFinding{entry("")}, "account is needed"},
		"no number":    {roles, []AcceptedFinding{entry("shop")}, "12 digits"},
		"twice":        {roles, []AcceptedFinding{entry("111111111111"), entry("111111111111")}, "repeats"},
		"one account":  {nil, []AcceptedFinding{entry("")}, ""},
	} {
		err := CollectorsConfig{Enabled: true, AcceptedFindings: tc.accepted, Sources: []CollectorConfig{{Type: "aws_posture", LogPath: "us-east-1", Roles: tc.roles}}}.Validate()
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
