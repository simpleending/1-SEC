package awspolicy

import "testing"

func TestLimits(t *testing.T) {
	one := func(operator, key string, values ...string) Condition { return Condition{operator: {key: values}} }
	for name, c := range map[string]Condition{
		"account":             one("StringEquals", "aws:SourceAccount", "123456789012"),
		"role of an account":  one("ArnLike", "aws:PrincipalArn", "arn:aws:iam::123456789012:role/*"),
		"bucket":              one("ArnLike", "aws:SourceArn", "arn:aws:s3:::mine"),
		"any region":          one("ArnLike", "aws:SourceArn", "arn:aws:sns:*:123456789012:*"),
		"other partition":     one("ArnLike", "aws:SourceArn", "arn:aws-cn:sns:cn-north-1:123456789012:t"),
		"organization":        one("ForAnyValue:StringLike", "aws:PrincipalOrgPaths", "o-abcdefghij/r-ab12/*"),
		"address":             one("IpAddress", "aws:SourceIp", "192.0.2.0/24", "198.51.100.7"),
		"network endpoint":    one("StringEquals", "aws:SourceVpce", "vpce-1a2b3c4d"),
		"small and large key": one("stringequals", "AWS:PRINCIPALORGID", "o-abcdefghij"),
	} {
		if !c.Limits().Named() {
			t.Errorf("%s: does not count as a limit", name)
		}
	}
	for name, c := range map[string]Condition{
		"role of every account": one("ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:role/*"),
		"topic of everybody":    one("ArnLike", "aws:SourceArn", "arn:aws:sns:*:*:*"),
		"any bucket":            one("ArnLike", "aws:SourceArn", "arn:aws:s3:::*"),
		"any organization":      one("StringLike", "aws:PrincipalOrgID", "o-*"),
		"one value is open":     one("StringLike", "aws:SourceAccount", "123456789012", "*"),
		"absent is enough":      one("ForAllValues:StringEquals", "aws:PrincipalOrgID", "o-abcdefghij"),
		"if it exists":          one("StringEqualsIfExists", "aws:SourceAccount", "123456789012"),
		"all but one":           one("StringNotEquals", "aws:SourceAccount", "123456789012"),
		"half and half":         one("IpAddress", "aws:SourceIp", "0.0.0.0/1", "128.0.0.0/1"),
		"many large ranges":     one("IpAddress", "aws:SourceIp", "8.0.0.0/8", "9.0.0.0/8", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/8"),
		"no address":            one("IpAddress", "aws:SourceIp", "everywhere"),
		"no values":             one("StringEquals", "aws:SourceAccount"),
		"external ID":           one("StringEquals", "sts:ExternalId", "abc"),
	} {
		if c.Limits().Named() {
			t.Errorf("%s: counts as a limit", name)
		}
	}
}

func TestNamesSource(t *testing.T) {
	sub := func(operator, value string) Condition { return Condition{operator: {GitHub + ":sub": {value}}} }
	for _, value := range []string{"repo:org/app:*", "repo:org/*", "repo:org/app:ref:refs/heads/main", "repository_owner:org"} {
		if !sub("StringLike", value).NamesGitHubSource() {
			t.Errorf("%s names its source", value)
		}
	}
	for _, value := range []string{"*", "repo:*", "repo:my*", "repo:*/app:*", "repo:*:ref:refs/heads/main", "repo:?rg/app:*", "environment:production", "ref:refs/heads/main", ""} {
		if sub("StringLike", value).NamesGitHubSource() {
			t.Errorf("%s does not name its source", value)
		}
	}
	for _, operator := range []string{"StringNotEquals", "StringNotLike", "StringEqualsIfExists", "ForAllValues:StringEquals", "Null"} {
		if sub(operator, "repo:org/app:*").NamesGitHubSource() {
			t.Errorf("%s demands no match", operator)
		}
	}
	gitlab := func(value string) Condition { return Condition{"StringLike": {"gitlab.com:sub": {value}}} }
	if !gitlab("project_path:group/app:ref_type:branch:ref:main").NamesSource("gitlab.com") || !gitlab("project_path:group/*").NamesSource("gitlab.com") {
		t.Error("a GitLab group is named")
	}
	if gitlab("project_path:*").NamesSource("gitlab.com") || gitlab("project_path:gro*").NamesSource("gitlab.com") {
		t.Error("no GitLab group is named")
	}
}

func TestMatch(t *testing.T) {
	for _, s := range []struct {
		pattern, text string
		want          bool
	}{
		{"iam:*", "iam:PassRole", true}, {"IAM:pass*", "iam:PassRole", true}, {"iam:*Policy", "iam:PutRolePolicy", true}, {"iam:P*Role*y", "iam:PutRolePolicy", true},
		{"iam:?assRole", "iam:PassRole", true}, {"*", "", true}, {"**", "a", true}, {"", "", true}, {"iam:PassRole", "iam:PassRole", true},
		{"iam:*Policy", "iam:PassRole", false}, {"iam:PassRole?", "iam:PassRole", false}, {"", "a", false}, {"a*b", "abc", false}, {"s3:*", "iam:PassRole", false}, {"i.m:*", "iam:x", false},
	} {
		if Match(s.pattern, s.text) != s.want {
			t.Errorf("Match(%q, %q) is %v", s.pattern, s.text, !s.want)
		}
	}
}
