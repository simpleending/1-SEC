package collect

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/awspolicy"
	"github.com/1sec-project/1sec/internal/core"
)

func awsTestFacts() *awsFacts {
	return newAWSFacts("123456789012", []string{"us-east-1"}, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
}

func awsJudged(found []awsFinding) []string {
	out := []string{}
	for _, f := range found {
		out = append(out, strings.TrimPrefix(f.resource, "role/x")+" "+f.severity.String())
	}
	slices.Sort(out)
	return out
}

func trustRole(t *testing.T, document string) *awsFacts {
	t.Helper()
	statements, err := parseAWSPolicy(url.PathEscape(document))
	if err != nil {
		t.Fatalf("%s: %v", document, err)
	}
	f := awsTestFacts()
	f.people = []awsIdentity{{kind: "role", name: "x", trust: statements}}
	return f
}

func TestAWSRoleTrust(t *testing.T) {
	allow := func(principal, condition string) string {
		if condition != "" {
			condition = `,"Condition":{` + condition + `}`
		}
		return `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"` + condition + `}]}`
	}
	for document, want := range map[string][]string{
		// Open to everybody, in the forms that a policy allows.
		allow(`"*"`, ""):                          {" CRITICAL"},
		allow(`{"AWS":"*"}`, ""):                  {" CRITICAL"},
		allow(`{"AWS":["123456789012","*"]}`, ""): {" CRITICAL"},
		`{"Statement":{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"sts:AssumeRole"}}`: {" CRITICAL"},
		`{"Statement":{"Effect":"allow","Principal":"*","Action":["sts:*"]}}`:                                                {" CRITICAL"},
		`{"Statement":{"Effect":"Allow","Principal":"*","NotAction":"s3:GetObject"}}`:                                        {" CRITICAL"},
		// Conditions that look like a limit and are none.
		allow(`"*"`, `"StringEquals":{"sts:ExternalId":"abc"}`):                                                               {" HIGH"},
		allow(`"*"`, `"StringLike":{"aws:PrincipalArn":"*"}`):                                                                 {" HIGH"},
		allow(`"*"`, `"StringNotEquals":{"aws:PrincipalAccount":"210987654321"}`):                                             {" HIGH"},
		allow(`"*"`, `"StringEqualsIfExists":{"aws:PrincipalOrgID":"o-abcdefghij"}`):                                          {" HIGH"},
		allow(`"*"`, `"StringLike":{"aws:PrincipalOrgID":"o-*"}`):                                                             {" HIGH"},
		allow(`"*"`, `"IpAddress":{"aws:SourceIp":["10.0.0.0/8","0.0.0.0/0"]}`):                                               {" HIGH"},
		allow(`"*"`, `"ForAllValues:StringEquals":{"aws:PrincipalOrgID":"o-abcdefghij"}`):                                     {" HIGH"},
		allow(`"*"`, `"StringEquals":{"aws:PrincipalAccount":["123456789012"]},"Bool":{"aws:MultiFactorAuthPresent":"true"}`): {},
		// One other account, or a set of accounts that this check cannot judge.
		allow(`{"AWS":"arn:aws:iam::210987654321:root"}`, ""):                                                  {"/trusts/210987654321 MEDIUM"},
		allow(`{"AWS":"210987654321"}`, ""):                                                                    {"/trusts/210987654321 MEDIUM"},
		allow(`{"AWS":["arn:aws:iam::210987654321:user/a","arn:aws:sts::333333333333:assumed-role/r/s"]}`, ""): {"/trusts/210987654321 MEDIUM", "/trusts/333333333333 MEDIUM"},
		allow(`{"AWS":"arn:aws:iam::210987654321:root"}`, `"StringEquals":{"sts:ExternalId":"abc"}`):           {"/trusts/210987654321 LOW"},
		allow(`{"AWS":"arn:aws:iam::210987654321:root"}`, `"StringLike":{"sts:ExternalId":"*"}`):               {"/trusts/210987654321 MEDIUM"},
		allow(`"*"`, `"StringEquals":{"aws:PrincipalAccount":"210987654321"}`):                                 {"/trusts/210987654321 MEDIUM"},
		allow(`"*"`, `"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::210987654321:role/*"}`):                      {"/trusts/210987654321 MEDIUM"},
		allow(`"*"`, `"StringEquals":{"aws:PrincipalOrgID":"o-abcdefghij"}`):                                   {"/trusts/o-abcdefghij LOW"},
		allow(`"*"`, `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-abcdefghij/r-ab12/*"}`):             {"/trusts/o-abcdefghij LOW"},
		allow(`"*"`, `"StringEquals":{"aws:SourceVpc":"vpc-0a"}`):                                              {"/trusts/one-network LOW"},
		// Ordinary roles.
		allow(`{"AWS":"arn:aws:iam::123456789012:root"}`, ""):                           {},
		allow(`{"AWS":"123456789012"}`, ""):                                             {},
		allow(`{"AWS":"arn:aws:iam::123456789012:user/ci"}`, ""):                        {},
		allow(`{"Service":"lambda.amazonaws.com"}`, ""):                                 {},
		allow(`{"Service":["ec2.amazonaws.com","ecs-tasks.amazonaws.com"]}`, ""):        {},
		allow(`{"Federated":"arn:aws:iam::123456789012:saml-provider/office"}`, ""):     {},
		allow(`{"AWS":"AIDAEXAMPLEDELETEDUSER"}`, ""):                                   {},
		`{"Statement":{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}}`:     {},
		`{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:TagSession"}}`:    {},
		`{"Statement":{"Effect":"Allow","Principal":"*","NotAction":"sts:AssumeRole"}}`: {},
		`{"Statement":[]}`: {},
	} {
		f := trustRole(t, document)
		got := append(awsJudged(findOpenRole(f)), awsJudged(findOutsideTrust(f))...)
		if !slices.Equal(got, want) {
			t.Errorf("%s\n got %q\nwant %q", document, got, want)
		}
	}
	f := trustRole(t, allow(`"*"`, ""))
	f.people[0].serviceRole = true
	if len(findOpenRole(f)) != 0 {
		t.Error("a role that AWS keeps was reported")
	}
}

func TestAWSGitHubTrust(t *testing.T) {
	trust := func(condition string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` + condition + `}}]}`
	}
	const aud, sub = `"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"`, `"token.actions.githubusercontent.com:sub"`
	for condition, open := range map[string]bool{
		`"StringEquals":{` + aud + `}`:        true,
		``:                                    true,
		`"StringLike":{` + sub + `:"*"}`:      true,
		`"StringLike":{` + sub + `:"repo:*"}`: true,
		`"StringLike":{` + sub + `:"repo:*/site:*"}`:                     true,
		`"StringLike":{` + sub + `:"repo:team*"}`:                        true,
		`"StringLike":{` + sub + `:["repo:team/site:*","repo:*:ref:x"]}`: true,
		`"StringNotLike":{` + sub + `:"repo:evil/*"}`:                    true,
		`"StringLikeIfExists":{` + sub + `:"repo:team/site:*"}`:          true,
		`"StringLike":{"token.actions.githubusercontent.com:actor":"*"}`: true,

		`"StringLike":{` + sub + `:"repo:team/*"}`:                                                  false,
		`"StringLike":{` + sub + `:"repo:team/site:*"}`:                                             false,
		`"StringEquals":{` + sub + `:"repo:team/site:ref:refs/heads/main",` + aud + `}`:             false,
		`"StringEquals":{` + aud + `},"StringLike":{` + sub + `:["repo:team/a:*","repo:team/b:*"]}`: false,
		`"ForAnyValue:StringLike":{` + sub + `:"repo:team/site:environment:prod"}`:                  false,
		`"StringLike":{` + sub + `:"repo:team@12345/site@67890:*"}`:                                 false,
		`"StringEquals":{"token.actions.githubusercontent.com:repository_owner_id":"12345"}`:        false,
		`"StringLike":{"token.actions.githubusercontent.com:job_workflow_ref":"team/ci/.github/*"}`: false,
		`"StringEqualsIgnoreCase":{` + sub + `:"repo:Team/site:pull_request"}`:                      false,
		`"StringLike":{` + sub + `:"repository_owner:team:*"}`:                                      false,
	} {
		if got := len(findAnyRepository(trustRole(t, trust(condition)))) == 1; got != open {
			t.Errorf("%s: open=%t", condition, got)
		}
	}
	other := strings.ReplaceAll(trust(""), awspolicy.GitHub, "oidc.eks.eu-west-1.amazonaws.com/id/AB")
	if len(findAnyRepository(trustRole(t, other))) != 0 {
		t.Error("another sign-in service was taken for GitHub")
	}
}

func TestAWSFullRights(t *testing.T) {
	for document, want := range map[string]bool{
		`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`:                                                                  true,
		`{"Statement":[{"Effect":"Allow","Action":["s3:Get*","*:*"],"Resource":["*"]}]}`:                                                true,
		`{"Statement":{"Effect":"Allow","Action":"iam:*","Resource":"*"}}`:                                                              true,
		`{"Statement":{"Effect":"Allow","Action":"IAM:*","Resource":"*"}}`:                                                              true,
		`{"Statement":{"Effect":"Allow","NotAction":"aws-portal:*","Resource":"*"}}`:                                                    true,
		`{"Statement":{"Effect":"Allow","Action":["iam:Attach*","iam:Pass*","iam:Create*","iam:Put*"],"Resource":"*"}}`:                 true,
		`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`:                                                               false,
		`{"Statement":{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::logs/*"}}`:                                                false,
		`{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`:                                                                   false,
		`{"Statement":{"Effect":"Allow","Action":["iam:Get*","iam:List*"],"Resource":"*"}}`:                                             false,
		`{"Statement":{"Effect":"Allow","NotAction":["iam:*","organizations:*"],"Resource":"*"}}`:                                       false,
		`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"eu-west-1"}}}}`: false,
		`{"Statement":{"Effect":"Allow","Action":"iam:ChangePassword","Resource":"*"}}`:                                                 false,
		`{"Statement":{"Effect":"Allow","Action":["ec2:*","rds:*","lambda:*"],"Resource":"*"}}`:                                         false,
		`{"Statement":{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}}`:                                                       false,
		`{"Statement":{"Effect":"Allow","Action":"logs:*","Resource":"*"}}`:                                                             false,
		`{"Statement":{"Effect":"Allow","Action":"iamx:*","Resource":"*"}}`:                                                             false,
	} {
		statements, err := parseAWSPolicy(document)
		if err != nil || allowsEverything(statements) != want {
			t.Errorf("%s: %t %v", document, !want, err)
		}
	}
	for _, bad := range []string{"", "{}", "[]", `{"Statement":7}`, `{"Statement":[{"Action":{"a":1}}]}`, `{"Statement":[{"Principal":7}]}`, "%zz", `{"Statement":`} {
		if _, err := parseAWSPolicy(bad); err == nil {
			t.Errorf("%q was read as a policy", bad)
		}
	}
}

func TestAWSAdmins(t *testing.T) {
	f := awsTestFacts()
	admin := []string{"arn:aws:iam::aws:policy/AdministratorAccess"}
	own := "arn:aws:iam::123456789012:policy/all"
	f.policies = []awsPolicy{{arn: own, open: true, attached: 1}, {arn: "arn:aws:iam::123456789012:policy/spare", open: true}, {arn: "arn:aws:iam::123456789012:policy/small", attached: 9}}
	f.people = []awsIdentity{
		{kind: "group", name: "admins", managed: admin}, {kind: "group", name: "inline", openInline: []string{"god"}},
		{kind: "user", name: "direct", managed: admin}, {kind: "user", name: "by-group", groups: []string{"staff", "admins"}},
		{kind: "user", name: "by-own", managed: []string{own}}, {kind: "user", name: "by-inline-group", groups: []string{"inline"}},
		{kind: "user", name: "iam", managed: []string{"arn:aws:iam::aws:policy/IAMFullAccess"}},
		{kind: "user", name: "fenced", managed: admin, bounded: true}, {kind: "user", name: "plain", managed: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}},
		{kind: "user", name: "fake", managed: []string{"arn:aws:iam::123456789012:policy/AdministratorAccess"}}, {kind: "user", name: "nobody"},
	}
	var names []string
	for name := range f.admins("user") {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"by-group", "by-inline-group", "by-own", "direct", "iam"}; !slices.Equal(names, want) {
		t.Errorf("%v, want %v", names, want)
	}
	// A spare policy that nobody has harms nobody.
	if got := awsJudged(findAdminPolicy(f)); !slices.Equal(got, []string{"group/inline/god MEDIUM", "policy/all MEDIUM"}) {
		t.Errorf("%v", got)
	}
}

func TestAWSUsersAndKeys(t *testing.T) {
	now := time.Now()
	report := func(rows ...string) *awsFacts {
		text := awsReport(rows...)
		content, _, _ := strings.Cut(text[strings.Index(text, "<Content>")+9:], "<")
		users, err := parseCredentialReport(content)
		if err != nil {
			t.Fatal(err)
		}
		f := awsTestFacts()
		f.now, f.users = now, users
		return f
	}
	for name, tc := range map[string]struct {
		row  string
		want []string
	}{
		"password only":             {awsRow("u", true, false, 1, -2, -1), []string{"user_without_mfa"}},
		"forgotten password":        {awsRow("u", true, true, 300, -2, -1), []string{"unused_console_password"}},
		"never signed in":           {awsRow("u", true, true, -1, -2, -1), []string{"unused_console_password"}},
		"key from years ago":        {awsRow("u", false, false, -1, 900, 1), []string{"old_access_key"}},
		"key that was never used":   {awsRow("u", false, false, -1, 91, -1), []string{"unused_access_key"}},
		"key not used any more":     {awsRow("u", false, false, -1, 500, 200), []string{"unused_access_key"}},
		"everything at once":        {awsRow("u", true, false, 200, 500, 200), []string{"user_without_mfa", "unused_access_key", "unused_console_password"}},
		"person with MFA":           {awsRow("u", true, true, 1, -2, -1), nil},
		"service without password":  {awsRow("u", false, false, -1, 20, 1), nil},
		"service, no MFA, no key":   {awsRow("u", false, false, -1, -2, -1), nil},
		"new key, not used yet":     {awsRow("u", false, false, -1, 3, -1), nil},
		"key just under the age":    {awsRow("u", false, false, -1, 89, 0), nil},
		"monthly job":               {awsRow("u", false, false, -1, 80, 31), nil},
		"sign-in last month":        {awsRow("u", true, true, 31, -2, -1), nil},
		"both, all well":            {awsRow("u", true, true, 1, 10, 1), nil},
		"old key that is off":       {strings.Replace(awsRow("u", false, false, -1, 900, 1), "false,true,", "false,false,", 1), nil},
		"emergency user, signed in": {awsRow("break-glass", true, true, 80, -2, -1), nil},
		"old sign-in, no password":  {awsRow("u", false, true, 900, -2, -1), nil},
	} {
		f := report(tc.row)
		var got []string
		for _, check := range awsChecks {
			if check.kind == "iam_user" && len(check.find(f)) > 0 {
				got = append(got, check.finding)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	f := report(awsRow("boss", true, false, 1, 10, 1))
	f.people = []awsIdentity{{kind: "user", name: "boss", managed: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}}}
	if findUserWithoutMFA(f)[0].severity != core.SeverityHigh || len(findAdminKey(f)) != 1 {
		t.Error("full rights do not count")
	}
	// A key keeps its name when another one is deleted and it moves to the first place.
	first := report(awsRow("u", false, false, -1, 900, 1)).users[0].keys[0]
	if !strings.HasPrefix(first.label, "key-20") {
		t.Errorf("label %q", first.label)
	}
	for _, bad := range []string{"", "!!", "dXNlcg==", "YSxiCiJ4"} {
		if _, err := parseCredentialReport(bad); err == nil {
			t.Errorf("%q was read as a report", bad)
		}
	}
}

func TestAWSRootUser(t *testing.T) {
	for name, tc := range map[string]struct {
		summary map[string]int
		want    int
	}{
		"no second factor":          {map[string]int{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0, "AccountPasswordPresent": 1}, 1},
		"older answer":              {map[string]int{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}, 1},
		"key but no password":       {map[string]int{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1, "AccountPasswordPresent": 0}, 1},
		"second factor":             {map[string]int{"AccountMFAEnabled": 1, "AccountPasswordPresent": 1}, 0},
		"member of an organization": {map[string]int{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0, "AccountPasswordPresent": 0}, 0},
		"not read":                  {nil, 0},
	} {
		f := awsTestFacts()
		f.summary = tc.summary
		if got := len(findRootWithoutMFA(f)); got != tc.want {
			t.Errorf("%s: %d", name, got)
		}
	}
}

func TestAWSBuckets(t *testing.T) {
	full, none := &awsBlock{true, true, true, true}, &awsBlock{}
	for name, tc := range map[string]struct {
		account, bucket *awsBlock
		policy          bool
		rights          []string
		want            string // open findings: b block, p policy, a list
	}{
		"website on purpose or not":     {none, none, true, nil, "bp"},
		"list for everybody":            {none, none, false, []string{"READ"}, "ba"},
		"both ways":                     {none, none, true, []string{"WRITE"}, "bpa"},
		"half closed bucket":            {none, &awsBlock{blockACLs: true}, true, nil, "bp"},
		"block stops only new policies": {none, &awsBlock{blockPolicy: true}, true, nil, "bp"},
		"public policy behind account":  {full, none, true, nil, ""},
		"public policy behind bucket":   {none, full, true, []string{"READ"}, ""},
		"list is ignored":               {none, &awsBlock{ignoreACLs: true}, false, []string{"READ"}, "b"},
		"policy is held back":           {none, &awsBlock{restrict: true}, true, nil, "b"},
		"two halves":                    {&awsBlock{true, true, false, false}, &awsBlock{false, false, true, true}, true, []string{"READ"}, ""},
		"closed":                        {full, full, false, nil, ""},
		"only not blocked":              {none, none, false, nil, "b"},
		"account not read":              {nil, none, true, []string{"READ"}, "b"},
		"account not read, closed":      {nil, full, true, nil, ""},
		"bucket not read":               {full, nil, true, []string{"READ"}, ""},
	} {
		f := awsTestFacts()
		f.accountBlock = tc.account
		f.buckets = []awsBucket{{"b", "us-east-1", tc.bucket, tc.policy, tc.rights}}
		got := ""
		if found := findBucketBlock(f); len(found) > 0 {
			got += "b"
			if found[0].quiet != (len(findBucketPolicy(f))+len(findBucketACL(f)) > 0) {
				t.Errorf("%s: two alerts for one bucket, or none", name)
			}
		}
		if len(findBucketPolicy(f)) > 0 {
			got += "p"
		}
		if len(findBucketACL(f)) > 0 {
			got += "a"
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestAWSOpenPorts(t *testing.T) {
	for name, tc := range map[string]struct {
		rule string
		use  string // public, private or none
		want []string
	}{
		"ssh":                  {rule("tcp", 22, 22, "0.0.0.0/0"), "public", []string{"sg-0a/22 HIGH"}},
		"database":             {rule("tcp", 5432, 5432, "0.0.0.0/0"), "public", []string{"sg-0a/5432 CRITICAL"}},
		"container control":    {rule("6", 2375, 2376, "0.0.0.0/0"), "public", []string{"sg-0a/2375 CRITICAL", "sg-0a/2376 CRITICAL"}},
		"half of the internet": {rule("tcp", 3389, 3389, "0.0.0.0/1"), "public", []string{"sg-0a/3389 HIGH"}},
		"all of IPv6":          {rule("tcp", 22, 22, "::/0"), "public", []string{"sg-0a/22 HIGH"}},
		"all public IPv6":      {rule("tcp", 22, 22, "2000::/3"), "public", []string{"sg-0a/22 HIGH"}},
		"every protocol":       {rule("-1", -1, -1, "0.0.0.0/0"), "public", []string{"sg-0a CRITICAL"}},
		"every port":           {rule("tcp", 0, 65535, "0.0.0.0/0"), "public", []string{"sg-0a CRITICAL"}},
		"nearly every port":    {rule("tcp", 1024, 65535, "0.0.0.0/0"), "public", []string{"sg-0a CRITICAL"}},
		"private machine":      {rule("tcp", 6379, 6379, "0.0.0.0/0"), "private", []string{"sg-0a/6379 MEDIUM"}},
		"not used":             {rule("tcp", 6379, 6379, "0.0.0.0/0"), "none", []string{"sg-0a/6379 LOW"}},

		"web":                    {rule("tcp", 443, 443, "0.0.0.0/0"), "public", nil},
		"web without encryption": {rule("tcp", 80, 80, "0.0.0.0/0"), "public", nil},
		"mail":                   {rule("tcp", 25, 25, "0.0.0.0/0"), "public", nil},
		"office":                 {rule("tcp", 22, 22, "203.0.113.7/32"), "public", nil},
		"own network":            {rule("tcp", 3306, 3306, "10.0.0.0/8"), "public", nil},
		"own IPv6 network":       {rule("tcp", 3306, 3306, "fd00::/8"), "public", nil},
		"all private IPv6":       {rule("tcp", 3306, 3306, "fc00::/7"), "public", nil},
		"time service":           {rule("udp", 123, 123, "0.0.0.0/0"), "public", nil},
		"ping":                   {rule("icmp", -1, -1, "0.0.0.0/0"), "public", nil},
		"passive file transfer":  {rule("tcp", 50000, 50100, "0.0.0.0/0"), "public", nil},
		"everything from office": {rule("-1", -1, -1, "203.0.113.0/24"), "public", nil},
		"high web port":          {rule("tcp", 8443, 8443, "0.0.0.0/0"), "public", nil},
		"unreadable range":       {rule("tcp", 22, 22, "everybody"), "public", nil},
		"VPN":                    {rule("udp", 51820, 51820, "0.0.0.0/0"), "public", nil},
	} {
		card := map[string]string{"public": strings.Replace(awsPublicCard, "</association>", "</association><ipv6AddressesSet><item><ipv6Address>2001:db8::1</ipv6Address></item></ipv6AddressesSet>", 1),
			"private": awsHealthy["ec2:DescribeNetworkInterfaces"], "none": `<DescribeNetworkInterfacesResponse><networkInterfaceSet/></DescribeNetworkInterfacesResponse>`}[tc.use]
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"ec2:DescribeSecurityGroups": respond(200, ingress("sg-0a", tc.rule)), "ec2:DescribeNetworkInterfaces": respond(200, card)})
		f := awsTestFacts()
		c.readNetwork(t.Context(), f, "us-east-1")
		got := append(awsJudged(findOpenPorts(f)), awsJudged(findAllPorts(f))...)
		if !slices.Equal(got, append([]string{}, tc.want...)) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// A public IPv4 address does not make an IPv6 rule reachable.
	f := awsTestFacts()
	f.note(callInterfaces, "us-east-1", nil)
	f.groups = []awsGroup{{"us-east-1", "sg-0a", []awsRule{{"tcp", 22, 22, false, true}}}}
	f.groupUse["sg-0a"] = awsGroupUse{true, true, false}
	if got := awsJudged(findOpenPorts(f)); !slices.Equal(got, []string{"sg-0a/22 MEDIUM"}) {
		t.Errorf("%v", got)
	}
}

func TestAWSTrails(t *testing.T) {
	yes, no := true, false
	trail := func(name string, logging, records *bool, regions ...string) awsTrail {
		return awsTrail{arn: name, home: "us-east-1", regions: regions, validated: true, own: true, logging: logging, records: records}
	}
	both := []string{"us-east-1", "eu-west-1"}
	for name, tc := range map[string]struct {
		trails []awsTrail
		want   string // n none, o off, g gaps
	}{
		"nothing":                       {nil, "nn"},
		"one region without":            {[]awsTrail{trail("a", &yes, &yes, "us-east-1")}, "n"},
		"stopped":                       {[]awsTrail{trail("a", &no, &yes, both...)}, "o"},
		"stopped in one of two regions": {[]awsTrail{trail("a", &no, &yes, both...), trail("b", &yes, &yes, "us-east-1")}, "o"},
		"records reads only":            {[]awsTrail{trail("a", &yes, &no, both...)}, "gg"},
		"all well":                      {[]awsTrail{trail("a", &yes, &yes, both...)}, ""},
		"old one stopped, new one runs": {[]awsTrail{trail("a", &no, &yes, "us-east-1"), trail("b", &yes, &yes, both...)}, ""},
		"one for data, one for changes": {[]awsTrail{trail("a", &yes, &no, both...), trail("b", &yes, &yes, both...)}, ""},
		"state not readable":            {[]awsTrail{trail("a", nil, nil, both...)}, ""},
		"other state not readable":      {[]awsTrail{trail("a", &no, &yes, both...), trail("b", nil, nil, both...)}, ""},
		"selectors not readable":        {[]awsTrail{trail("a", &yes, nil, both...)}, ""},
	} {
		f := awsTestFacts()
		f.regions, f.trails = both, tc.trails
		for _, region := range both {
			f.note(callTrails, region, nil)
		}
		got := strings.Repeat("n", len(findNoTrail(f))) + strings.Repeat("o", len(findTrailOff(f))) + strings.Repeat("g", len(findTrailGaps(f)))
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for selectors, want := range map[string]bool{
		`{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":true}]}`:                                                                 true,
		`{"EventSelectors":[{"ReadWriteType":"WriteOnly","IncludeManagementEvents":true}]}`:                                                           true,
		`{"EventSelectors":[{"ReadWriteType":"All"}]}`:                                                                                                true,
		`{"EventSelectors":[{"ReadWriteType":"ReadOnly","IncludeManagementEvents":true}]}`:                                                            false,
		`{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":false}]}`:                                                                false,
		`{"AdvancedEventSelectors":[{"FieldSelectors":[{"Field":"eventCategory","Equals":["Management"]}]}]}`:                                         true,
		`{"AdvancedEventSelectors":[{"FieldSelectors":[{"Field":"eventCategory","Equals":["Management"]},{"Field":"readOnly","Equals":["false"]}]}]}`: true,
		`{"AdvancedEventSelectors":[{"FieldSelectors":[{"Field":"eventCategory","Equals":["Management"]},{"Field":"readOnly","Equals":["true"]}]}]}`:  false,
		`{"AdvancedEventSelectors":[{"FieldSelectors":[{"Field":"eventCategory","Equals":["Data"]}]}]}`:                                               false,
	} {
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"cloudtrail:GetEventSelectors": respond(200, selectors)})
		f := awsTestFacts()
		c.readTrails(t.Context(), f)
		if f.trails[0].records == nil || *f.trails[0].records != want {
			t.Errorf("%s: want %t", selectors, want)
		}
	}
}

func TestAWSFunctionAccess(t *testing.T) {
	const arn = "arn:aws:lambda:us-east-1:123456789012:function:mail"
	address := func(auth, alias string) string {
		return `{"FunctionUrlConfigs":[{"AuthType":"` + auth + `","FunctionArn":"` + arn + alias + `"}]}`
	}
	s := func(sid, principal, action, condition string) string {
		if condition != "" {
			condition = `,"Condition":{` + condition + `}`
		}
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":` + principal + `,"Action":"` + action + `","Resource":"` + arn + `"` + condition + `}`
	}
	openURL := s("url", `"*"`, "lambda:InvokeFunctionUrl", `"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}`)
	for name, tc := range map[string]struct {
		address string
		rules   []string
		want    []string
	}{
		"open address":                 {address("NONE", ""), []string{openURL}, []string{"us-east-1/mail MEDIUM"}},
		"open address, new form":       {address("NONE", ""), []string{openURL, s("run", `"*"`, "lambda:InvokeFunction", `"Bool":{"lambda:InvokedViaFunctionUrl":"true"}`)}, []string{"us-east-1/mail MEDIUM"}},
		"open alias":                   {address("NONE", ":live"), []string{openURL}, []string{"us-east-1/mail:live MEDIUM"}},
		"everybody may run it":         {address("AWS_IAM", ""), []string{s("all", `"*"`, "lambda:InvokeFunction", "")}, []string{"us-east-1/mail/all HIGH"}},
		"everybody, other form":        {address("AWS_IAM", ""), []string{s("all", `{"AWS":"*"}`, "lambda:*", "")}, []string{"us-east-1/mail/all HIGH"}},
		"condition that limits nobody": {address("AWS_IAM", ""), []string{s("all", `"*"`, "lambda:InvokeFunction", `"StringLike":{"aws:SourceArn":"*"}`)}, []string{"us-east-1/mail/all HIGH"}},

		"address with sign-in":      {address("AWS_IAM", ""), []string{openURL}, nil},
		"open address, no rule":     {address("NONE", ""), nil, nil},
		"bucket may run it":         {address("AWS_IAM", ""), []string{s("s3", `{"Service":"s3.amazonaws.com"}`, "lambda:InvokeFunction", `"ArnLike":{"AWS:SourceArn":"arn:aws:s3:::logs"}`)}, nil},
		"web gateway":               {address("AWS_IAM", ""), []string{s("api", `{"Service":"apigateway.amazonaws.com"}`, "lambda:InvokeFunction", "")}, nil},
		"one other account":         {address("AWS_IAM", ""), []string{s("x", `{"AWS":"arn:aws:iam::210987654321:root"}`, "lambda:InvokeFunction", "")}, nil},
		"own organization":          {address("AWS_IAM", ""), []string{s("o", `"*"`, "lambda:InvokeFunction", `"StringEquals":{"aws:PrincipalOrgID":"o-abcdefghij"}`)}, nil},
		"one source account":        {address("AWS_IAM", ""), []string{s("a", `"*"`, "lambda:InvokeFunction", `"StringEquals":{"aws:SourceAccount":"123456789012"}`)}, nil},
		"one bucket":                {address("AWS_IAM", ""), []string{s("b", `"*"`, "lambda:InvokeFunction", `"ArnLike":{"aws:SourceArn":"arn:aws:s3:::logs"}`)}, nil},
		"everybody may look":        {address("AWS_IAM", ""), []string{s("g", `"*"`, "lambda:GetFunction", "")}, nil},
		"open address, own account": {address("NONE", ""), []string{s("u", `{"AWS":"123456789012"}`, "lambda:InvokeFunctionUrl", "")}, nil},
		"no rules at all":           {`{"FunctionUrlConfigs":[]}`, nil, nil},
	} {
		// Lambda puts the code of an error into a header.
		policy := func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
			w.WriteHeader(404)
			fmt.Fprint(w, `{"Type":"User","Message":"none"}`)
		}
		if len(tc.rules) > 0 {
			policy = respond(200, fmt.Sprintf(`{"Policy":%q}`, `{"Statement":[`+strings.Join(tc.rules, ",")+`]}`))
		}
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"lambda:ListFunctionUrlConfigs": respond(200, tc.address), "lambda:GetPolicy": policy})
		f := awsTestFacts()
		c.readFunctions(t.Context(), f, "us-east-1")
		got := append(awsJudged(findFunctionURL(f)), awsJudged(findFunctionPolicy(f))...)
		if !slices.Equal(got, append([]string{}, tc.want...)) || !f.known(callFunctionPolicy, "us-east-1") {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// Each alias and version has a policy of its own, and AWS shows it only when asked for it.
func TestAWSFunctionAliasesAndVersions(t *testing.T) {
	const open = `{"Policy":"{\"Statement\":[{\"Sid\":\"all\",\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunction\"}]}"}`
	const missing = `{"Type":"User","Message":"none"}`
	aliases, versions := `{"Aliases":[{"Name":"live","FunctionVersion":"2"},{"Name":"_test","FunctionVersion":"1"}]}`, `{"Versions":[{"Version":"$LATEST"},{"Version":"1"},{"Version":"2"}]}`
	for name, tc := range map[string]struct {
		aliases, versions awsOverride
		open              string // the qualifier with an open policy
		want              []string
		refused, failed   string
	}{
		"function":              {open: "", want: []string{"us-east-1/mail/all HIGH"}},
		"alias":                 {open: "live", want: []string{"us-east-1/mail:live/all HIGH"}},
		"version":               {open: "1", want: []string{"us-east-1/mail:1/all HIGH"}},
		"nothing open":          {open: "other"},
		"aliases refused":       {aliases: respond(403, `{}`), open: "live", refused: "lambda:ListAliases"},
		"versions refused":      {versions: respond(403, `{}`), open: "1", refused: "lambda:ListVersionsByFunction"},
		"versions refused, but": {versions: respond(403, `{}`), open: "live", want: []string{"us-east-1/mail:live/all HIGH"}, refused: "lambda:ListVersionsByFunction"},
		"no list of aliases":    {aliases: respond(200, `{}`), open: "live", failed: "lambda:ListAliases"},
		"hostile alias":         {aliases: respond(200, `{"Aliases":[{"Name":"a&b=c"}]}`), open: "a&b=c", failed: "lambda:ListAliases"},
		"empty version":         {versions: respond(200, `{"Versions":[{"Version":""}]}`), open: "1", failed: "lambda:ListVersionsByFunction"},
	} {
		asked := map[string]int{}
		overrides := map[string]awsOverride{"lambda:ListAliases": respond(200, aliases), "lambda:ListVersionsByFunction": respond(200, versions),
			"lambda:GetPolicy": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
				qualifier := r.URL.Query().Get("Qualifier")
				if asked[qualifier]++; qualifier == tc.open {
					fmt.Fprint(w, open)
					return
				}
				w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
				w.WriteHeader(404)
				fmt.Fprint(w, missing)
			}}
		if tc.aliases != nil {
			overrides["lambda:ListAliases"] = tc.aliases
		}
		if tc.versions != nil {
			overrides["lambda:ListVersionsByFunction"] = tc.versions
		}
		c, _ := awsFixture(t, "us-east-1", overrides)
		_, events := pollAWS(c)
		var got []string
		for _, e := range events {
			got = append(got, fmt.Sprint(e.Details["resource"], " ", e.Severity))
		}
		r := awsResult(t, c, "public_function_policy")
		result := "pass"
		if tc.refused+tc.failed != "" {
			result = "unknown"
		}
		if len(tc.want) > 0 {
			result = "fail"
		}
		if !slices.Equal(got, tc.want) || r.Result != result || strings.Join(r.Refused, ",") != tc.refused || strings.Join(r.Failed, ",") != tc.failed {
			t.Errorf("%s: %q %+v", name, got, r)
		}
		if name == "nothing open" && !maps.Equal(asked, map[string]int{"": 1, "live": 1, "_test": 1, "1": 1, "2": 1}) {
			t.Errorf("asked for %v", asked)
		}
	}
}

// Too many versions are unknown, and the newest are still read.
func TestAWSFunctionVersionLimit(t *testing.T) {
	asked := map[string]bool{}
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{
		"lambda:ListVersionsByFunction": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
			var list []string
			for i := range awsMaxQualified + 5 {
				list = append(list, fmt.Sprintf(`{"Version":"%d"}`, i+1))
			}
			fmt.Fprint(w, `{"Versions":[`+strings.Join(list, ",")+`]}`)
		},
		"lambda:GetPolicy": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
			asked[r.URL.Query().Get("Qualifier")] = true
			fmt.Fprint(w, awsHealthy["lambda:GetPolicy"])
		},
	})
	f := awsTestFacts()
	c.readFunctions(t.Context(), f, "us-east-1")
	if len(asked) != awsMaxQualified+1 || !asked[fmt.Sprint(awsMaxQualified+5)] || asked["5"] || !asked["6"] || f.known(callVersions, "us-east-1") || !f.known(callAliases, "us-east-1") {
		t.Errorf("%d policies were read", len(asked))
	}
}

func TestAWSClustersMachinesAndPasswords(t *testing.T) {
	for config, open := range map[string]bool{
		`"endpointPublicAccess":true,"publicAccessCidrs":["0.0.0.0/0"]`:                 true,
		`"endpointPublicAccess":true`:                                                   true,
		`"endpointPublicAccess":true,"publicAccessCidrs":["10.1.1.1/32","128.0.0.0/1"]`: true,
		`"endpointPublicAccess":true,"publicAccessCidrs":["::/0"]`:                      true,
		`"endpointPublicAccess":true,"publicAccessCidrs":["203.0.113.0/24"]`:            false,
		`"endpointPublicAccess":false,"publicAccessCidrs":["0.0.0.0/0"]`:                false,
		`"endpointPublicAccess":false`:                                                  false,
	} {
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"eks:DescribeCluster": respond(200, `{"cluster":{"resourcesVpcConfig":{`+config+`}}}`)})
		f := awsTestFacts()
		if c.readClusters(t.Context(), f, "us-east-1"); len(findOpenCluster(f)) == 1 != open {
			t.Errorf("%s: want open=%t", config, open)
		}
	}
	for options, old := range map[string]bool{"optional enabled running": true, "optional enabled stopped": true, "optional disabled running": false, "required enabled running": false, "optional enabled terminated": false} {
		part := strings.Fields(options)
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"ec2:DescribeInstances": respond(200, strings.NewReplacer(">required<", ">"+part[0]+"<", ">enabled<", ">"+part[1]+"<", ">running<", ">"+part[2]+"<").Replace(awsHealthy["ec2:DescribeInstances"]))})
		f := awsTestFacts()
		if c.readMachines(t.Context(), f, "us-east-1"); len(findOldMetadata(f)) == 1 != old {
			t.Errorf("%s: want old=%t", options, old)
		}
	}
	// No policy means the eight characters of AWS, unless nobody has a password.
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"iam:GetAccountPasswordPolicy": respond(404, `<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>`)})
	f := awsTestFacts()
	c.readAccount(t.Context(), f)
	f.users = []awsUser{{name: "ana", password: true}}
	f.note(callReport, awsGlobal, nil)
	if len(findWeakPasswords(f)) != 1 {
		t.Error("the default of AWS passed")
	}
	f.users[0].password = false
	if len(findWeakPasswords(f)) != 0 {
		t.Error("a rule that nobody uses was reported")
	}
}
