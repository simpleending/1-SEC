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

	"github.com/1sec-project/1sec/internal/core"
)

func TestAWSWideServices(t *testing.T) {
	for policy, want := range map[string]string{
		awsOpenPolicy: "*",
		`{"Statement":{"Effect":"Allow","Action":"*:*","Resource":"*"}}`:                                                                "*",
		`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`:                                                               "s3",
		`{"Statement":{"Effect":"allow","Action":["S3:*","sqs:*"],"Resource":["*"]}}`:                                                   "s3 sqs",
		`{"Statement":{"Effect":"Allow","NotAction":["iam:*"],"Resource":"*"}}`:                                                         "*",
		`{"Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`:  "ec2",
		`{"Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}}`:                                                            "",
		`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`:                                                       "",
		`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::one/*"}}`:                                              "",
		`{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`:                                                                   "",
		`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}}`:    "",
		`{"Statement":{"Effect":"Allow","Action":"*Tags","Resource":"*"}}`:                                                              "",
		`{"Statement":{"Effect":"Allow","Action":"","Resource":"*"}}`:                                                                   "",
		`{"Statement":{"Effect":"Allow","Action":"s3","Resource":"*"}}`:                                                                 "",
		`{"Statement":{"Effect":"Allow","Action":"s*:*","Resource":"*"}}`:                                                               "",
		`{"Statement":{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":["*"]}}`: "",
	} {
		statements, err := parseAWSPolicy(policy)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(wideServices(statements), " "); got != want {
			t.Errorf("%s: %q, want %q", policy, got, want)
		}
	}
}

func TestAWSWideRights(t *testing.T) {
	f := awsTestFacts()
	own, aws := "arn:aws:iam::123456789012:policy/queue", "arn:aws:iam::aws:policy/"
	f.policies = []awsPolicy{{arn: own, wide: []string{"sqs"}}}
	f.people = []awsIdentity{
		{kind: "user", name: "ana", groups: []string{"staff"}}, {kind: "group", name: "staff", managed: []string{own}, wide: []string{"s3"}},
		{kind: "role", name: "all", managed: []string{aws + "PowerUserAccess", own}}, {kind: "role", name: "disk", managed: []string{aws + "AmazonS3FullAccess"}},
		{kind: "role", name: "reader", managed: []string{aws + "ReadOnlyAccess"}}, {kind: "role", name: "fake", managed: []string{"arn:aws:iam::123456789012:policy/PowerUserAccess"}},
		{kind: "role", name: "fenced", bounded: true, wide: []string{"*"}}, {kind: "role", name: "aws", serviceRole: true, wide: []string{"*"}},
		{kind: "role", name: "sso", arn: "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/sso", wide: []string{"*"}},
	}
	want := map[string][]string{"user/ana": {"s3", "sqs"}, "role/all": {"*"}, "role/disk": {"s3"}}
	if got := f.wideRights(); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestAWSUnusedRights(t *testing.T) {
	f := awsTestFacts()
	f.now = time.Now()
	ago := func(days int) time.Time { return f.now.AddDate(0, 0, -days) }
	never := time.Time{}
	for name, tc := range map[string]struct {
		wide   []string
		use    []awsServiceUse
		want   core.Severity // INFO for no finding
		detail string
	}{
		"full rights, nothing used":      {[]string{"*"}, []awsServiceUse{{"s3", never}, {"ec2", ago(91)}}, core.SeverityMedium, "none of them"},
		"full rights, little used":       {[]string{"*"}, []awsServiceUse{{"s3", ago(1)}, {"ec2", never}, {"sqs", never}}, core.SeverityLow, "only 1 of 3 in the last 90 days: s3."},
		"one service, never used":        {[]string{"sqs"}, []awsServiceUse{{"sqs", never}}, core.SeverityLow, ": sqs."},
		"one service, used last year":    {[]string{"sqs"}, []awsServiceUse{{"sqs", ago(365)}}, core.SeverityLow, ": sqs."},
		"one of two":                     {[]string{"s3", "sqs"}, []awsServiceUse{{"s3", ago(2)}, {"sqs", ago(100)}}, core.SeverityLow, ": sqs."},
		"all used":                       {[]string{"s3"}, []awsServiceUse{{"s3", ago(2)}}, core.SeverityInfo, ""},
		"used 89 days ago":               {[]string{"s3"}, []awsServiceUse{{"s3", ago(89)}}, core.SeverityInfo, ""},
		"narrow right to another unused": {[]string{"s3"}, []awsServiceUse{{"s3", ago(2)}, {"kms", never}}, core.SeverityInfo, ""},
		"no service in the report":       {[]string{"s3"}, nil, core.SeverityInfo, ""},
		"monthly job":                    {[]string{"rds"}, []awsServiceUse{{"rds", ago(31)}}, core.SeverityInfo, ""},
		"full rights, all used":          {[]string{"*"}, []awsServiceUse{{"s3", ago(1)}}, core.SeverityInfo, ""},
	} {
		who := awsIdentity{kind: "role", name: "r", arn: "arn:aws:iam::123456789012:role/r", wide: tc.wide, use: tc.use, useKnown: true}
		f.people = []awsIdentity{who}
		found := findUnusedRights(f)
		switch {
		case tc.want == core.SeverityInfo:
			if len(found) != 0 {
				t.Errorf("%s: %+v", name, found)
			}
		case len(found) != 1 || found[0].severity != tc.want || found[0].quiet || found[0].resource != "role/r" || !strings.Contains(found[0].detail, tc.detail):
			t.Errorf("%s: %+v", name, found)
		}
		f.people[0].useKnown = false
		if len(findUnusedRights(f)) != 0 {
			t.Errorf("%s: judged without an answer", name)
		}
		// An alert that already names the full rights is enough.
		who.openInline = []string{"god"}
		f.people = []awsIdentity{who}
		if found := findUnusedRights(f); tc.want == core.SeverityLow && (len(found) != 1 || !found[0].quiet) || tc.want == core.SeverityMedium && found[0].quiet {
			t.Errorf("%s with a full-rights finding: %+v", name, found)
		}
	}
}

func usePeople(names ...string) awsOverride {
	var roles strings.Builder
	for _, name := range names {
		roles.WriteString(awsRole(name, "/", awsTrustEC2, awsOld("role/"+name)+awsInlineXML("wide", "sqs:*")))
	}
	return respond(200, awsRights("", "", roles.String(), ""))
}

func TestAWSUnusedRightsIsOffByDefault(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"iam:GetAccountAuthorizationDetails": usePeople("queue")})
	_, findings := pollAWS(c)
	if len(findings) != 0 || slices.ContainsFunc(fake.calls, func(call string) bool { return strings.Contains(call, "ServiceLastAccessed") }) {
		t.Errorf("%v %v", findings, fake.calls)
	}
	listed := func() bool {
		return slices.ContainsFunc(c.postureReport(time.Now()).Checks, func(r AWSCheckReport) bool { return r.Finding == awsUnusedRights })
	}
	if listed() {
		t.Error("a check that did not run is in the status")
	}
	c.unusedRights = true
	if _, findings = pollAWS(c); len(findings) != 1 || findings[0].Details["resource"] != "role/queue" || findings[0].Severity != core.SeverityLow || !listed() {
		t.Errorf("%+v", findings)
	}
	if _, findings = pollAWS(c); len(findings) != 0 {
		t.Error("a standing finding was repeated")
	}
	// Switched off again, the finding goes, but nobody says that it was fixed.
	c.unusedRights = false
	pollAWS(c)
	if r := c.postureReport(time.Now()); r.OpenTotal != 0 || len(r.Resolved) != 0 {
		t.Errorf("%+v", r)
	}
}

func TestAWSServiceUse(t *testing.T) {
	const wait = `<GetServiceLastAccessedDetailsResponse><GetServiceLastAccessedDetailsResult><JobStatus>IN_PROGRESS</JobStatus></GetServiceLastAccessedDetailsResult></GetServiceLastAccessedDetailsResponse>`
	done := awsUse(map[string]int{"sqs": -1})
	polls := 0
	for name, tc := range map[string]struct {
		call, result string
		override     awsOverride
	}{
		"ready after a while": {"iam:GetServiceLastAccessedDetails", "fail", func(w http.ResponseWriter, _ *http.Request, form url.Values) {
			if polls++; polls < 4 {
				fmt.Fprint(w, wait)
			} else {
				fmt.Fprint(w, done)
			}
		}},
		"in two pages": {"iam:GetServiceLastAccessedDetails", "fail", func(w http.ResponseWriter, _ *http.Request, form url.Values) {
			if form.Get("Marker") == "" {
				fmt.Fprint(w, strings.Replace(awsUse(map[string]int{"kms": 1}), "<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated><Marker>next</Marker>", 1))
			} else {
				fmt.Fprint(w, done)
			}
		}},
		"never ready":          {"iam:GetServiceLastAccessedDetails", "unknown", respond(200, wait)},
		"failed":               {"iam:GetServiceLastAccessedDetails", "unknown", respond(200, strings.Replace(done, "COMPLETED", "FAILED", 1))},
		"cut list":             {"iam:GetServiceLastAccessedDetails", "unknown", respond(200, strings.Replace(done, ">false<", ">true<", 1))},
		"hostile service":      {"iam:GetServiceLastAccessedDetails", "unknown", respond(200, strings.Replace(done, ">sqs<", ">sqs; $(id)<", 1))},
		"no date":              {"iam:GetServiceLastAccessedDetails", "unknown", respond(200, strings.Replace(awsUse(map[string]int{"sqs": 1}), "<LastAuthenticated>", "<LastAuthenticated>x", 1))},
		"no job":               {"iam:GenerateServiceLastAccessedDetails", "unknown", respond(200, `<GenerateServiceLastAccessedDetailsResponse/>`)},
		"role is gone":         {"iam:GenerateServiceLastAccessedDetails", "pass", respond(404, `<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>`)},
		"role without a date":  {"iam:GetAccountAuthorizationDetails", "unknown", respond(200, awsRights("", "", awsRole("queue", "/", awsTrustEC2, awsInlineXML("wide", "sqs:*")), ""))},
		"role of another name": {"iam:GetAccountAuthorizationDetails", "unknown", respond(200, awsRights("", "", awsRole("queue", "/", awsTrustEC2, strings.Replace(awsOld("role/queue"), "123456789012", "210987654321", 1)+awsInlineXML("wide", "sqs:*")), ""))},
		"new role": {"iam:GetAccountAuthorizationDetails", "pass", respond(200, awsRights("", "", awsRole("queue", "/", awsTrustEC2,
			strings.Replace(awsOld("role/queue"), "2020-01-01T00:00:00Z", time.Now().AddDate(0, 0, -5).UTC().Format(time.RFC3339), 1)+awsInlineXML("wide", "sqs:*")), ""))},
	} {
		overrides := map[string]awsOverride{"iam:GetAccountAuthorizationDetails": usePeople("queue"), "iam:GetServiceLastAccessedDetails": respond(200, done)}
		overrides[tc.call] = tc.override
		c, _ := awsFixture(t, "us-east-1", overrides)
		c.unusedRights = true
		_, findings := pollAWS(c)
		if r := awsResult(t, c, awsUnusedRights); r.Result != tc.result || len(findings) != r.Open {
			t.Errorf("%s: %+v, %d findings", name, r, len(findings))
		}
	}
}

func TestAWSUnusedRightsBounds(t *testing.T) {
	var names []string
	for i := range awsMaxReports + 5 {
		names = append(names, fmt.Sprintf("queue-%03d", i))
	}
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"iam:GetAccountAuthorizationDetails": usePeople(names...)})
	c.unusedRights = true
	pollAWS(c)
	count := func(call string) (n int) {
		for _, made := range fake.calls {
			if strings.HasPrefix(made, call+"@") {
				n++
			}
		}
		return n
	}
	r := awsResult(t, c, awsUnusedRights)
	if n := count("iam:GenerateServiceLastAccessedDetails"); n != awsMaxReports || r.Open != awsMaxReports || !slices.Contains(r.Failed, string(callUse)) {
		t.Errorf("%d reports, %+v", n, r)
	}
	// A refused call is not repeated for each role.
	c, fake = awsFixture(t, "us-east-1", map[string]awsOverride{"iam:GetAccountAuthorizationDetails": usePeople(names...),
		"iam:GenerateServiceLastAccessedDetails": respond(403, `<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`)})
	c.unusedRights = true
	pollAWS(c)
	if r := awsResult(t, c, awsUnusedRights); count("iam:GenerateServiceLastAccessedDetails") != 1 || r.Result != "unknown" || !slices.Contains(r.Refused, string(callMakeUse)) {
		t.Errorf("%+v", r)
	}
}
