package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAWSWaysToFullRights(t *testing.T) {
	const iam, aws = "arn:aws:iam::123456789012:", "arn:aws:iam::aws:policy/"
	rights := func(text string) []awsStatement {
		t.Helper()
		statements, err := parseAWSPolicy(`{"Statement":[` + text + `]}`)
		if err != nil {
			t.Fatal(err)
		}
		return climbing(statements)
	}
	allow := func(resource string, actions ...string) string {
		return `{"Effect":"Allow","Action":["` + strings.Join(actions, `","`) + `"],"Resource":"` + resource + `"}`
	}
	trust := func(principal string) []awsStatement {
		statements, err := parseAWSPolicy(`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":` + principal + `}}`)
		if err != nil {
			t.Fatal(err)
		}
		return statements
	}
	user := func(name, text string) awsIdentity {
		return awsIdentity{kind: "user", name: name, arn: iam + "user/" + name, rights: rights(text)}
	}
	admin := []string{aws + "AdministratorAccess"}
	standing := []awsIdentity{
		{kind: "user", name: "boss", arn: iam + "user/boss", managed: admin},
		{kind: "group", name: "admins", arn: iam + "group/admins", managed: admin},
		{kind: "role", name: "machine", arn: iam + "role/machine", managed: admin, trust: trust(`{"Service":"ec2.amazonaws.com"}`)},
		{kind: "role", name: "function", arn: iam + "role/function", managed: admin, trust: trust(`{"Service":"lambda.amazonaws.com"}`)},
		{kind: "role", name: "owner", arn: iam + "role/owner", managed: admin, trust: trust(`{"AWS":"` + iam + `root"}`)},
		{kind: "role", name: "small", arn: iam + "role/small", trust: trust(`{"AWS":"` + iam + `root"}`)},
	}
	pass := `{"Effect":"Allow","Action":"iam:PassRole","Resource":"*","Condition":{"StringEquals":{"iam:PassedToService":"ec2.amazonaws.com"}}}`
	for name, tc := range map[string]struct {
		who  awsIdentity
		want string // empty for no finding
	}{
		"gives itself a policy":     {user("x", allow(iam+"user/x", "iam:PutUserPolicy")), "itself another policy"},
		"same, by variable":         {user("x", allow(iam+"user/${aws:username}", "iam:AttachUserPolicy")), "itself another policy"},
		"policy of somebody else":   {user("x", allow(iam+"user/y", "iam:PutUserPolicy")), ""},
		"joins the admins":          {user("x", allow("*", "iam:AddUserToGroup")), "join the group admins"},
		"joins other groups":        {user("x", allow(iam+"group/staff", "iam:AddUserToGroup")), ""},
		"key for everybody":         {user("x", allow("*", "iam:Create*")), "an access key for the user boss"},
		"key for itself":            {user("x", allow(iam+"user/${aws:username}", "iam:CreateAccessKey", "iam:CreateLoginProfile")), ""},
		"sets passwords":            {user("x", allow(iam+"user/*", "iam:UpdateLoginProfile")), "password of the user boss"},
		"uses an admin role":        {user("x", allow("*", "sts:AssumeRole")), "use the role owner"},
		"uses a small role":         {user("x", allow(iam+"role/small", "sts:AssumeRole")), ""},
		"changes the trust":         {user("x", allow(iam+"role/machine", "iam:UpdateAssumeRolePolicy")), "change who can use the role machine"},
		"starts a machine":          {user("x", allow("*", "iam:PassRole", "ec2:RunInstances")), "start a machine with the role machine"},
		"passes, but starts none":   {user("x", allow("*", "iam:PassRole")), ""},
		"passes only to machines":   {user("x", pass+","+allow("*", "ec2:*")), "start a machine with"},
		"passes to another kind":    {user("x", pass+","+allow("*", "lambda:*")), ""},
		"function that nobody runs": {user("x", allow("*", "iam:PassRole", "lambda:CreateFunction")), ""},
		"refused again":             {user("x", allow("*", "iam:CreateAccessKey")+`,{"Effect":"Deny","Action":"iam:*","Resource":"*"}`), ""},
		"refused for the boss":      {user("x", allow("*", "iam:CreateAccessKey")+`,{"Effect":"Deny","Action":"iam:*","Resource":"`+iam+`user/boss"}`), ""},
		"allowed for all but him":   {user("x", `{"Effect":"Allow","Action":"iam:CreateAccessKey","NotResource":"`+iam+`user/boss"}`), ""},
		"only with a second factor": {user("x", `{"Effect":"Allow","Action":"iam:*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`), ""},
		"reads only":                {user("x", allow("*", "iam:Get*", "iam:List*", "s3:*")), ""},
		"all functions, by AWS":     {awsIdentity{kind: "user", name: "x", managed: []string{aws + "AWSLambda_FullAccess"}}, "make a function with the role function"},
		"all but IAM, by AWS":       {awsIdentity{kind: "role", name: "x", managed: []string{aws + "PowerUserAccess"}}, "use the role owner"},
		"limited by a boundary":     {awsIdentity{kind: "user", name: "x", bounded: true, rights: rights(allow("*", "iam:CreateAccessKey"))}, ""},
		"has full rights already":   {awsIdentity{kind: "user", name: "x", managed: admin}, ""},
	} {
		f := awsTestFacts()
		f.people = append(slices.Clone(standing), tc.who)
		found := findWaysUp(f)
		switch {
		case tc.want == "":
			if len(found) != 0 {
				t.Errorf("%s: %+v", name, found)
			}
		case len(found) != 1 || found[0].resource != tc.who.kind+"/x" || found[0].severity != core.SeverityMedium || !strings.Contains(found[0].detail, tc.want):
			t.Errorf("%s: %+v", name, found)
		}
	}

	// Through a group, over its own policy, and over two roles.
	f := awsTestFacts()
	f.policies = []awsPolicy{{arn: iam + "policy/team/staff", rights: rights(allow(iam+"policy/team/*", "iam:CreatePolicyVersion"))}}
	f.people = append(slices.Clone(standing),
		awsIdentity{kind: "group", name: "staff", managed: []string{iam + "policy/team/staff"}},
		awsIdentity{kind: "user", name: "ana", groups: []string{"staff"}},
		awsIdentity{kind: "role", name: "second", rights: rights(allow(iam+"role/owner", "sts:AssumeRole")), trust: trust(`{"AWS":"` + iam + `role/first"}`)},
		awsIdentity{kind: "role", name: "first"},
	)
	got := map[string]string{}
	for _, one := range findWaysUp(f) {
		got[one.resource] = one.detail
	}
	if len(got) != 3 || got["user/ana"] != "It may change its own policy staff." || got["role/second"] != "It may use the role owner." ||
		got["role/first"] != "It may use the role second. From there it is a step to full rights." {
		t.Errorf("%v", got)
	}
}
