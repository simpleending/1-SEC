package collect

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Published AWS vectors: the signing key and ListUsers request from the IAM
// "signing process" documentation, and get-vanilla and
// get-vanilla-query-order-key-case from the SigV4 test suite.
func TestSigV4PublishedVectors(t *testing.T) {
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	if got := hex.EncodeToString(awsSigningKey(secret, "20150830", "us-east-1", "iam")); got != "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9" {
		t.Errorf("signing key %s", got)
	}
	for _, tc := range []struct{ target, contentType, service, headers, signature string }{
		{"https://example.amazonaws.com/", "", "service", "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"https://example.amazonaws.com/?Param1=value1&Param2=value2", "", "service", "host;x-amz-date", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", "application/x-www-form-urlencoded; charset=utf-8", "iam", "content-type;host;x-amz-date", "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.contentType != "" {
			req.Header.Set("Content-Type", tc.contentType)
		}
		signAWS(req, nil, awsCredentials{accessKey: "AKIDEXAMPLE", secretKey: secret}, "us-east-1", tc.service, time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
		want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/" + tc.service + "/aws4_request, SignedHeaders=" + tc.headers + ", Signature=" + tc.signature
		if got := req.Header.Get("Authorization"); got != want {
			t.Errorf("%s\n got %s\nwant %s", tc.target, got, want)
		}
	}
}

type fakeAWS struct {
	mu        sync.Mutex
	calls     []string
	overrides map[string]func(http.ResponseWriter, *http.Request, url.Values)
}

// ServeHTTP rejects anything outside the read-only allowlist or badly signed.
func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	service, call := strings.SplitN(r.Host, ".", 2)[0], form.Get("Action")
	region := "us-east-1"
	if parts := strings.Split(r.Host, "."); len(parts) == 4 {
		region = parts[1]
	}
	switch {
	case service == "s3" && r.URL.Path == "/":
		call = "ListBuckets"
	case service == "s3" && r.URL.RawQuery == "publicAccessBlock=":
		call = "GetPublicAccessBlock"
	case service == "cloudtrail" && r.Header.Get("X-Amz-Target") == awsCloudTrailName:
		call = "DescribeTrails"
	}
	name := service + ":" + call
	f.mu.Lock()
	f.calls = append(f.calls, name+"@"+region)
	override := f.overrides[name]
	f.mu.Unlock()

	again, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), nil)
	for _, h := range []string{"Content-Type", "X-Amz-Target"} {
		if v := r.Header.Get(h); v != "" {
			again.Header.Set(h, v)
		}
	}
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	signAWS(again, body, awsCredentials{"AKIDEXAMPLE", "secret", "session"}, region, service, at)
	if _, ok := awsCalls[awsCall(name)]; !ok || again.Header.Get("Authorization") != r.Header.Get("Authorization") || r.Header.Get("X-Amz-Security-Token") != "session" {
		w.WriteHeader(http.StatusTeapot)
		return
	}
	if override != nil {
		override(w, r, form)
		return
	}
	switch name {
	case "sts:GetCallerIdentity":
		fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case "iam:GetAccountSummary":
		fmt.Fprint(w, `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>1</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`)
	case "s3:ListBuckets":
		fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-one</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`)
	case "s3:GetPublicAccessBlock":
		fmt.Fprint(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
	case "ec2:DescribeSecurityGroups":
		fmt.Fprint(w, `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-0a</groupId><ipPermissions/></item></securityGroupInfo></DescribeSecurityGroupsResponse>`)
	case "cloudtrail:DescribeTrails":
		fmt.Fprint(w, `{"trailList":[{"TrailARN":"arn","IsMultiRegionTrail":true}]}`)
	}
}

type awsOverride = func(http.ResponseWriter, *http.Request, url.Values)

func awsFixture(t *testing.T, target string, overrides map[string]awsOverride) (*AWSPostureCollector, *fakeAWS) {
	t.Helper()
	fake := &fakeAWS{overrides: overrides}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	c := NewAWSPostureCollector(target, "")
	c.endpoint, c.creds = server.URL, awsCredentials{"AKIDEXAMPLE", "secret", "session"}
	var err error
	if c.regions, err = parseAWSRegions(target); err != nil {
		t.Fatal(err)
	}
	return c, fake
}

func pollAWS(c *AWSPostureCollector) (snapshots map[string]*core.SecurityEvent, findings []*core.SecurityEvent) {
	snapshots = map[string]*core.SecurityEvent{}
	c.poll(context.Background(), func(e *core.SecurityEvent) error {
		if e.Type == "posture_check" {
			findings = append(findings, e)
		} else {
			snapshots[e.Details["resource_type"].(string)+"@"+e.Details["region"].(string)] = e
		}
		return nil
	}, zerolog.Nop())
	return snapshots, findings
}

func respond(status int, body string) awsOverride {
	return func(w http.ResponseWriter, _ *http.Request, _ url.Values) { w.WriteHeader(status); fmt.Fprint(w, body) }
}

func TestAWSPostureCompleteSnapshot(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1, eu-west-1", nil)
	snapshots, findings := pollAWS(c)
	if len(snapshots) != 7 || len(findings) != 0 || c.pollState(time.Now()) != "current" {
		t.Fatalf("snapshots=%d findings=%d state=%s calls=%v", len(snapshots), len(findings), c.pollState(time.Now()), fake.calls)
	}
	e := snapshots["aws_security_group@eu-west-1"]
	if e == nil || !e.ObservationOnly || e.Details["scope_id"] != "123456789012" || e.Details["scan_complete"] != true || e.Details["resource_count"] != 1 ||
		e.Details["calls_ok"] != "ec2:DescribeSecurityGroups" || core.ReportAge(e, "observed_at", time.Now(), time.Minute) != core.InputReported {
		t.Fatalf("incomplete evidence: %+v", e)
	}
}

func TestAWSPostureFindings(t *testing.T) {
	group := func(rule string) string {
		return `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-0b</groupId><ipPermissions>` + rule + `</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`
	}
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{
		"iam:GetAccountSummary":      respond(200, `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`),
		"s3:GetPublicAccessBlock":    respond(404, `<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>`),
		"cloudtrail:DescribeTrails":  respond(200, `{"trailList":[]}`),
		"ec2:DescribeSecurityGroups": respond(200, group(`<item><ipProtocol>tcp</ipProtocol><fromPort>20</fromPort><toPort>25</toPort><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>`)),
	})
	snapshots, findings := pollAWS(c)
	got := map[string]string{}
	for _, f := range findings {
		got[f.Details["finding"].(string)] = f.Details["resource"].(string)
		if f.Details["resource_finding"] != true || !f.ObservationOnly {
			t.Error("finding is not marked as a single observed fact")
		}
	}
	if len(got) != 5 || got["open_ingress"] != "sg-0b" || got["public_access_block_incomplete"] != "logs-one" || c.pollState(time.Now()) != "current" {
		t.Fatalf("findings %v, state %s", got, c.pollState(time.Now()))
	}
	if e := snapshots["aws_security_group@us-east-1"]; e.Details["critical_count"] != 1 || e.Details["findings"] != "open_ingress: 1" {
		t.Fatalf("snapshot counts %v", e.Details)
	}
	if _, again := pollAWS(c); len(again) != 0 {
		t.Fatal("a standing finding was repeated")
	}
	// A failed read must not look like a fix, and a real return must be reported.
	open := fake.overrides["ec2:DescribeSecurityGroups"]
	set := func(o awsOverride) {
		fake.mu.Lock()
		fake.overrides["ec2:DescribeSecurityGroups"] = o
		fake.mu.Unlock()
	}
	set(respond(500, ""))
	pollAWS(c)
	set(open)
	if _, again := pollAWS(c); len(again) != 0 {
		t.Fatal("a failed read was treated as a fix")
	}
	set(nil)
	pollAWS(c)
	set(open)
	if _, again := pollAWS(c); len(again) != 1 {
		t.Fatal("a finding that came back was not reported")
	}
}

func TestAWSPosturePartialNeverReadsAsClean(t *testing.T) {
	for name, tc := range map[string]struct {
		call, snapshot, list, value string
		override                    awsOverride
	}{
		"denied":         {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_denied", "ec2:DescribeSecurityGroups", respond(403, `<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>arn:secret-role</Message></Error></Errors></Response>`)},
		"denied json":    {"cloudtrail:DescribeTrails", "aws_cloudtrail@us-east-1", "calls_denied", "cloudtrail:DescribeTrails", respond(400, `{"__type":"com.amazon.coral#AccessDeniedException"}`)},
		"throttled":      {"iam:GetAccountSummary", "aws_account@global", "calls_failed", "iam:GetAccountSummary", respond(400, `<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>`)},
		"cut XML":        {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, `<DescribeSecurityGroupsResponse><securityGroupInfo>`)},
		"other document": {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, `<html/>`)},
		"no list":        {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, `<DescribeSecurityGroupsResponse/>`)},
		"oversized":      {"s3:ListBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListBuckets", respond(200, strings.Repeat(" ", awsMaxBodyBytes+1))},
		"redirect": {"s3:ListBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListBuckets", func(w http.ResponseWriter, r *http.Request, _ url.Values) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}},
		"bucket denied":    {"s3:GetPublicAccessBlock", "aws_storage_bucket@us-east-1", "calls_denied", "s3:GetPublicAccessBlock", respond(403, `<Error><Code>AccessDenied</Code></Error>`)},
		"bucket gone":      {"s3:GetPublicAccessBlock", "aws_storage_bucket@us-east-1", "calls_failed", "s3:GetPublicAccessBlock", respond(404, `<Error><Code>NoSuchBucket</Code></Error>`)},
		"half a block":     {"s3:GetPublicAccessBlock", "aws_storage_bucket@us-east-1", "calls_failed", "s3:GetPublicAccessBlock", respond(200, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>`)},
		"region unknown":   {"s3:ListBuckets", "aws_storage_bucket@us-east-1", "calls_ok", "s3:ListBuckets", respond(200, `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-one</Name></Bucket></Buckets></ListAllMyBucketsResult>`)},
		"hostile region":   {"s3:ListBuckets", "aws_storage_bucket@us-east-1", "calls_ok", "s3:ListBuckets", respond(200, `<ListAllMyBucketsResult><Buckets><Bucket><Name>../x</Name><BucketRegion>us-east-1.evil.example/</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`)},
		"null trail list":  {"cloudtrail:DescribeTrails", "aws_cloudtrail@us-east-1", "calls_failed", "cloudtrail:DescribeTrails", respond(200, `{"trailList":null}`)},
		"summary too thin": {"iam:GetAccountSummary", "aws_account@global", "calls_failed", "iam:GetAccountSummary", respond(200, `<GetAccountSummaryResponse/>`)},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{tc.call: tc.override})
			snapshots, findings := pollAWS(c)
			e := snapshots[tc.snapshot]
			if e == nil || e.Details["scan_complete"] != false || e.Details[tc.list] != tc.value || len(findings) != 0 || c.pollState(time.Now()) != "partial" {
				t.Fatalf("state=%s event=%+v", c.pollState(time.Now()), e)
			}
			if strings.Contains(fmt.Sprint(e.Details), "secret-role") {
				t.Fatal("provider message leaked")
			}
			if len(snapshots) != 4 {
				t.Fatalf("one failure hid the other snapshots: %d", len(snapshots))
			}
		})
	}
}

func TestAWSPostureUnconfirmedAccountStopsTheRead(t *testing.T) {
	for _, override := range []awsOverride{respond(403, `<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>`),
		respond(200, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>root</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)} {
		c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"sts:GetCallerIdentity": override})
		snapshots, _ := pollAWS(c)
		e := snapshots["aws_account@global"]
		if len(fake.calls) != 1 || len(snapshots) != 1 || e.Details["scan_complete"] != false || e.Details["scope_id"] != nil || c.pollState(time.Now()) != "fetch_failed" {
			t.Fatalf("calls=%v state=%s", fake.calls, c.pollState(time.Now()))
		}
	}
}

func TestAWSPosturePagingIsBounded(t *testing.T) {
	page := func(next string) string {
		return `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-0a</groupId></item></securityGroupInfo><nextToken>` + next + `</nextToken></DescribeSecurityGroupsResponse>`
	}
	for name, tc := range map[string]struct {
		pages    int
		complete bool
		next     func(n int) string
	}{
		"three pages":   {3, true, func(n int) string { return []string{"a+/ =", "b", ""}[n] }},
		"endless":       {awsMaxPages, false, func(n int) string { return fmt.Sprint("t", n) }},
		"stuck on self": {2, false, func(int) string { return "same" }},
	} {
		t.Run(name, func(t *testing.T) {
			n, last := 0, ""
			c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"ec2:DescribeSecurityGroups": func(w http.ResponseWriter, _ *http.Request, form url.Values) {
				if form.Get("NextToken") != last {
					t.Errorf("page %d token %q, want %q", n, form.Get("NextToken"), last)
				}
				last = tc.next(n)
				n++
				fmt.Fprint(w, page(last))
			}})
			snapshots, _ := pollAWS(c)
			e := snapshots["aws_security_group@us-east-1"]
			if n != tc.pages || e.Details["resource_count"] != tc.pages || e.Details["scan_complete"] != tc.complete {
				t.Fatalf("pages=%d %v", n, e.Details)
			}
		})
	}
	// An S3 continuation token goes in a signed query, so its escaping matters.
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"s3:ListBuckets": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		next := ""
		if strings.Contains(r.URL.RawQuery, "+") {
			t.Errorf("SigV4 needs %%20 for a space: %s", r.URL.RawQuery)
		}
		if r.URL.Query().Get("continuation-token") == "" {
			next = "<ContinuationToken>a+/ ~=</ContinuationToken>"
		} else if r.URL.Query().Get("continuation-token") != "a+/ ~=" {
			t.Errorf("token changed: %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets/>`+next+`</ListAllMyBucketsResult>`)
	}})
	if pollAWS(c); c.pollState(time.Now()) != "current" {
		t.Fatal(c.pollState(time.Now()))
	}
}

func TestAWSPostureOpenPorts(t *testing.T) {
	from, to := 0, 65535
	rule := awsPermission{Protocol: "tcp", From: &from, To: &to}
	rule.IPv4 = append(rule.IPv4, struct {
		CIDR string `xml:"cidrIp"`
	}{"10.0.0.0/8"})
	if len(rule.openPorts()) != 0 {
		t.Fatal("private range read as open")
	}
	rule.IPv4[0].CIDR = "0.0.0.0/0"
	if len(rule.openPorts()) != len(awsSensitivePorts) {
		t.Fatal("wide open range missed")
	}
	rule.Protocol = "udp"
	if len(rule.openPorts()) != 0 {
		t.Fatal("UDP read as an open TCP service")
	}
	rule.Protocol, rule.From, rule.To = "-1", nil, nil
	if len(rule.openPorts()) != len(awsSensitivePorts) {
		t.Fatal("all-protocol rule missed")
	}
}

func TestAWSPostureStart(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_SESSION_TOKEN", "session")
	for _, target := range []string{"", "us-east-1,", "us-east-1.evil.example", "https://sts.amazonaws.com", "us-gov-west-1", "cn-north-1"} {
		if NewAWSPostureCollector(target, "").Start(t.Context(), nil, zerolog.Nop()) == nil {
			t.Errorf("target %q accepted", target)
		}
	}
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"sts:GetCallerIdentity": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		<-r.Context().Done() // hold the first poll until Stop
	}})
	var _ Collector = c
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil || c.pollState(time.Now()) != "stopped" {
		t.Fatal("collector did not stop")
	}
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if NewAWSPostureCollector("us-east-1", "").Start(t.Context(), nil, zerolog.Nop()) == nil {
		t.Fatal("started without credentials")
	}
}

func TestAWSPostureFollowsNoRedirect(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"sts:GetCallerIdentity": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}})
	if pollAWS(c); len(fake.calls) != 1 || c.pollState(time.Now()) != "fetch_failed" {
		t.Fatalf("a signed request was sent on: %v", fake.calls)
	}
}
