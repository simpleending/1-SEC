package collect

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/awsfindings"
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

// fakeAWS answers like a small, well-kept account. It refuses anything outside
// the allowlist and anything with a wrong signature or host.
type fakeAWS struct {
	mu        sync.Mutex
	calls     []string
	overrides map[string]awsOverride
}

type awsOverride = func(http.ResponseWriter, *http.Request, url.Values)

const awsBlockedXML = `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`

func awsReport(rows ...string) string {
	table := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated,additional_credentials_info\n" +
		"<root_account>,arn:aws:iam::123456789012:root,2020-01-01T00:00:00+00:00,not_supported,no_information,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A,N/A\n" + strings.Join(rows, "\n")
	return "<GetCredentialReportResponse><GetCredentialReportResult><Content>" + base64.StdEncoding.EncodeToString([]byte(table)) + "</Content></GetCredentialReportResult></GetCredentialReportResponse>"
}

// awsRow is a user of the report. Days count back from now; -1 means never, and
// a key of -2 does not exist.
func awsRow(name string, password, mfa bool, signIn, keyAge, keyUsed int) string {
	at := func(days int, none string) string {
		if days < 0 {
			return none
		}
		return time.Now().AddDate(0, 0, -days).UTC().Format("2006-01-02T15:04:05+00:00")
	}
	changed := "N/A"
	if password {
		changed = at(400, "")
	}
	return fmt.Sprintf("%s,arn:aws:iam::123456789012:user/%s,2020-01-01T00:00:00+00:00,%t,%s,%s,N/A,%t,%t,%s,%s,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A,N/A",
		name, name, password, at(signIn, "no_information"), changed, mfa, keyAge >= 0, at(keyAge, "N/A"), at(keyUsed, "N/A"))
}

func awsRole(name, path, trust, more string) string {
	return "<member><RoleName>" + name + "</RoleName><Path>" + path + "</Path><AssumeRolePolicyDocument>" + url.PathEscape(trust) + "</AssumeRolePolicyDocument>" + more + "</member>"
}

func awsRights(users, groups, roles, policies string) string {
	return "<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated><UserDetailList>" + users + "</UserDetailList><GroupDetailList>" + groups +
		"</GroupDetailList><RoleDetailList>" + roles + "</RoleDetailList><Policies>" + policies + "</Policies></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>"
}

// awsOld is the head of a user or role from long ago.
func awsOld(name string) string {
	return "<Arn>arn:aws:iam::123456789012:" + name + "</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>"
}

// awsInlineXML is an inline policy of a role that allows these actions everywhere.
func awsInlineXML(name string, actions ...string) string {
	return "<RolePolicyList><member><PolicyName>" + name + "</PolicyName><PolicyDocument>" + url.PathEscape(`{"Statement":[{"Effect":"Allow","Action":["`+strings.Join(actions, `","`)+`"],"Resource":"*"}]}`) + "</PolicyDocument></member></RolePolicyList>"
}

// awsUse is a finished report. Days count back from now; -1 means never used.
func awsUse(services map[string]int) string {
	var members strings.Builder
	for _, name := range slices.Sorted(maps.Keys(services)) {
		last := ""
		if days := services[name]; days >= 0 {
			last = "<LastAuthenticated>" + time.Now().AddDate(0, 0, -days).UTC().Format("2006-01-02T15:04:05Z") + "</LastAuthenticated>"
		}
		members.WriteString("<member><ServiceName>x</ServiceName>" + last + "<ServiceNamespace>" + name + "</ServiceNamespace><TotalAuthenticatedEntities>1</TotalAuthenticatedEntities></member>")
	}
	return "<GetServiceLastAccessedDetailsResponse><GetServiceLastAccessedDetailsResult><IsTruncated>false</IsTruncated><JobStatus>COMPLETED</JobStatus><ServicesLastAccessed>" + members.String() + "</ServicesLastAccessed></GetServiceLastAccessedDetailsResult></GetServiceLastAccessedDetailsResponse>"
}

const awsTrustEC2 = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`

var awsHealthy = map[string]string{
	"sts:GetCallerIdentity":                   `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
	"iam:GetAccountSummary":                   `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>1</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`,
	"iam:GenerateCredentialReport":            `<GenerateCredentialReportResponse><GenerateCredentialReportResult><State>COMPLETE</State></GenerateCredentialReportResult></GenerateCredentialReportResponse>`,
	"iam:GetCredentialReport":                 awsReport(awsRow("ana", true, true, 2, -2, -1), awsRow("backup", false, false, -1, 30, 1)),
	"iam:GetAccountAuthorizationDetails":      awsRights("<member><UserName>ana</UserName></member>", "", awsRole("web", "/", awsTrustEC2, "")+awsRole("files", "/", awsTrustEC2, awsOld("role/files")+awsInlineXML("files", "s3:*")), ""),
	"iam:GenerateServiceLastAccessedDetails":  `<GenerateServiceLastAccessedDetailsResponse><GenerateServiceLastAccessedDetailsResult><JobId>examplef-1305-c245-eba4-71fe298bcda7</JobId></GenerateServiceLastAccessedDetailsResult></GenerateServiceLastAccessedDetailsResponse>`,
	"iam:GetServiceLastAccessedDetails":       awsUse(map[string]int{"s3": 3, "sqs": -1}),
	"iam:GetAccountPasswordPolicy":            `<GetAccountPasswordPolicyResponse><GetAccountPasswordPolicyResult><PasswordPolicy><MinimumPasswordLength>16</MinimumPasswordLength></PasswordPolicy></GetAccountPasswordPolicyResult></GetAccountPasswordPolicyResponse>`,
	"s3:GetAccountPublicAccessBlock":          awsBlockedXML,
	"s3:ListAllMyBuckets":                     `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-one</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`,
	"s3:GetBucketPublicAccessBlock":           awsBlockedXML,
	"s3:GetBucketPolicyStatus":                `<PolicyStatus><IsPublic>false</IsPublic></PolicyStatus>`,
	"s3:GetBucketAcl":                         `<AccessControlPolicy><Owner><ID>1</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>1</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`,
	"ec2:DescribeSecurityGroups":              `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-0a</groupId><ipPermissions/></item></securityGroupInfo></DescribeSecurityGroupsResponse>`,
	"ec2:DescribeNetworkInterfaces":           `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><groupSet><item><groupId>sg-0a</groupId></item></groupSet></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`,
	"ec2:DescribeSnapshots":                   `<DescribeSnapshotsResponse><snapshotSet/></DescribeSnapshotsResponse>`,
	"ec2:DescribeImages":                      `<DescribeImagesResponse><imagesSet/></DescribeImagesResponse>`,
	"ec2:DescribeInstances":                   `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0a</instanceId><instanceState><name>running</name></instanceState><metadataOptions><httpTokens>required</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`,
	"ec2:GetEbsEncryptionByDefault":           `<GetEbsEncryptionByDefaultResponse><ebsEncryptionByDefault>true</ebsEncryptionByDefault></GetEbsEncryptionByDefaultResponse>`,
	"rds:DescribeDBInstances":                 `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>shop</DBInstanceIdentifier><PubliclyAccessible>false</PubliclyAccessible><StorageEncrypted>true</StorageEncrypted></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`,
	"rds:DescribeDBSnapshots":                 `<DescribeDBSnapshotsResponse><DescribeDBSnapshotsResult><DBSnapshots><DBSnapshot><DBSnapshotIdentifier>shop-may</DBSnapshotIdentifier><Encrypted>false</Encrypted></DBSnapshot></DBSnapshots></DescribeDBSnapshotsResult></DescribeDBSnapshotsResponse>`,
	"rds:DescribeDBSnapshotAttributes":        awsSnapshotAttributes("DB", "210987654321"),
	"rds:DescribeDBClusterSnapshots":          `<DescribeDBClusterSnapshotsResponse><DescribeDBClusterSnapshotsResult><DBClusterSnapshots><DBClusterSnapshot><DBClusterSnapshotIdentifier>big-may</DBClusterSnapshotIdentifier><StorageEncrypted>false</StorageEncrypted></DBClusterSnapshot></DBClusterSnapshots></DescribeDBClusterSnapshotsResult></DescribeDBClusterSnapshotsResponse>`,
	"rds:DescribeDBClusterSnapshotAttributes": awsSnapshotAttributes("DBCluster", "210987654321"),
	"cloudtrail:DescribeTrails":               `{"trailList":[{"TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/all","HomeRegion":"us-east-1","S3BucketName":"logs-one","IsMultiRegionTrail":true,"LogFileValidationEnabled":true}]}`,
	"cloudtrail:GetTrailStatus":               `{"IsLogging":true}`,
	"cloudtrail:GetEventSelectors":            `{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":true}]}`,
	"guardduty:ListDetectors":                 `{"detectorIds":["12abc"]}`,
	"guardduty:GetDetector":                   `{"status":"ENABLED"}`,
	"lambda:ListFunctions":                    `{"Functions":[{"FunctionName":"mail","Environment":{"Variables":{"TOKEN":"lambda-secret"}}}]}`,
	"lambda:ListFunctionUrlConfigs":           `{"FunctionUrlConfigs":[{"AuthType":"AWS_IAM","FunctionArn":"arn:aws:lambda:us-east-1:123456789012:function:mail"}]}`,
	"lambda:GetPolicy":                        `{"Policy":"{\"Statement\":[{\"Sid\":\"s3\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"s3.amazonaws.com\"},\"Action\":\"lambda:InvokeFunction\",\"Resource\":\"*\"}]}"}`,
	"lambda:ListAliases":                      `{"Aliases":[]}`,
	"lambda:ListVersionsByFunction":           `{"Versions":[{"Version":"$LATEST","Environment":{"Variables":{"TOKEN":"lambda-secret"}}}]}`,
	"eks:ListClusters":                        `{"clusters":["main"]}`,
	"eks:DescribeCluster":                     `{"cluster":{"resourcesVpcConfig":{"endpointPublicAccess":true,"publicAccessCidrs":["203.0.113.0/24"]}}}`,
}

func awsSnapshotAttributes(kind, with string) string {
	action := "Describe" + kind + "SnapshotAttributes"
	return "<" + action + "Response><" + action + "Result><" + kind + "SnapshotAttributesResult><" + kind + "SnapshotAttributes><" + kind + "SnapshotAttribute><AttributeName>restore</AttributeName><AttributeValues><AttributeValue>" + with +
		"</AttributeValue></AttributeValues></" + kind + "SnapshotAttribute></" + kind + "SnapshotAttributes></" + kind + "SnapshotAttributesResult></" + action + "Result></" + action + "Response>"
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	parts := strings.Split(strings.TrimSuffix(r.Host, ".amazonaws.com"), ".")
	service, call, region := parts[0], form.Get("Action"), parts[len(parts)-1]
	query := r.URL.Query()
	switch {
	case r.Host == "iam.amazonaws.com":
		region = "us-east-1"
	case r.Host == "123456789012.s3-control."+region+".amazonaws.com" && r.URL.Path == "/v20180820/configuration/publicAccessBlock" && r.Header.Get("X-Amz-Account-Id") == "123456789012":
		service, call = "s3", "GetAccountPublicAccessBlock"
	case service == "s3" && r.URL.Path == "/":
		call = "ListAllMyBuckets"
	case service == "s3" && query.Has("publicAccessBlock"):
		call = "GetBucketPublicAccessBlock"
	case service == "s3" && query.Has("policyStatus"):
		call = "GetBucketPolicyStatus"
	case service == "s3" && query.Has("acl"):
		call = "GetBucketAcl"
	case service == "cloudtrail":
		call = strings.TrimPrefix(r.Header.Get("X-Amz-Target"), awsCloudTrailTarget)
	case service == "guardduty" && r.URL.Path == "/detector":
		call = "ListDetectors"
	case service == "guardduty":
		call = "GetDetector"
	case service == "lambda" && r.URL.Path == "/2015-03-31/functions":
		call = "ListFunctions"
	case service == "lambda" && strings.HasPrefix(r.URL.Path, "/2021-10-31/functions/") && strings.HasSuffix(r.URL.Path, "/urls"):
		call = "ListFunctionUrlConfigs"
	case service == "lambda" && strings.HasSuffix(r.URL.Path, "/policy"):
		call = "GetPolicy"
	case service == "lambda" && strings.HasSuffix(r.URL.Path, "/aliases"):
		call = "ListAliases"
	case service == "lambda" && strings.HasSuffix(r.URL.Path, "/versions"):
		call = "ListVersionsByFunction"
	case service == "eks" && r.URL.Path == "/clusters":
		call = "ListClusters"
	case service == "eks":
		call = "DescribeCluster"
	}
	name := service + ":" + call
	f.mu.Lock()
	f.calls = append(f.calls, name+"@"+region)
	override := f.overrides[name]
	f.mu.Unlock()

	again, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), nil)
	for _, h := range []string{"Content-Type", "X-Amz-Target", "X-Amz-Account-Id"} {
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
	fmt.Fprint(w, awsHealthy[name])
}

func (f *fakeAWS) set(call string, override awsOverride) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.overrides == nil {
		f.overrides = map[string]awsOverride{}
	}
	f.overrides[call] = override
}

func awsFixture(t *testing.T, target string, overrides map[string]awsOverride) (*AWSPostureCollector, *fakeAWS) {
	t.Helper()
	fake := &fakeAWS{overrides: overrides}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	c := NewAWSPostureCollector(target, "")
	c.endpoint, c.signIn = server.URL, &awsSignIn{now: time.Now, kind: awsFromEnvironment, creds: awsCredentials{"AKIDEXAMPLE", "secret", "session"}}
	c.pause = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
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

func awsResult(t *testing.T, c *AWSPostureCollector, finding string) AWSCheckReport {
	t.Helper()
	for _, check := range c.postureReport(time.Now()).Checks {
		if check.Finding == finding {
			return check
		}
	}
	t.Fatalf("no result for %s", finding)
	return AWSCheckReport{}
}

func TestAWSPostureCompleteSnapshot(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1, eu-west-1", nil)
	c.unusedRights = true
	snapshots, findings := pollAWS(c)
	if len(findings) != 0 || c.pollState(time.Now()) != "current" {
		t.Fatalf("findings=%v state=%s", findings, c.pollState(time.Now()))
	}
	e := snapshots["aws_security_group@eu-west-1"]
	if e == nil || !e.ObservationOnly || e.Details["scope_id"] != "123456789012" || e.Details["scan_complete"] != true || e.Details["resource_count"] != 1 ||
		e.Details["calls_ok"] != "ec2:DescribeSecurityGroups,ec2:DescribeNetworkInterfaces" || core.ReportAge(e, "observed_at", time.Now(), time.Minute) != core.InputReported {
		t.Fatalf("incomplete evidence: %+v", e)
	}
	if snapshots["aws_disk_snapshot@eu-west-1"] != nil {
		t.Error("an empty region sent a snapshot")
	}
	for _, check := range c.postureReport(time.Now()).Checks {
		if check.Result != "pass" || len(check.Refused)+len(check.Failed) > 0 {
			t.Errorf("%+v", check)
		}
	}
	// The allowlist, and so the documented policy, holds nothing that is not used.
	for call := range awsCalls {
		if !slices.ContainsFunc(fake.calls, func(made string) bool { return strings.HasPrefix(made, string(call)+"@") }) {
			t.Errorf("%s is allowed but was not used", call)
		}
	}
	for _, e := range snapshots {
		if strings.Contains(fmt.Sprint(e.Details), "lambda-secret") {
			t.Fatal("an environment variable of a function left the collector")
		}
	}
}

func ingress(id, rules string) string {
	return `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>` + id + `</groupId><ipPermissions>` + rules + `</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`
}

func rule(protocol string, from, to int, cidr string) string {
	field := "ipRanges><item><cidrIp>" + cidr + "</cidrIp></item></ipRanges"
	if strings.Contains(cidr, ":") {
		field = "ipv6Ranges><item><cidrIpv6>" + cidr + "</cidrIpv6></item></ipv6Ranges"
	}
	ports := ""
	if from >= 0 {
		ports = fmt.Sprintf("<fromPort>%d</fromPort><toPort>%d</toPort>", from, to)
	}
	return "<item><ipProtocol>" + protocol + "</ipProtocol>" + ports + "<" + field + "></item>"
}

const awsOpenPolicy = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`

// awsFaulty makes every check of the list find something.
func awsFaulty() map[string]awsOverride {
	trust := func(principal, condition string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":["sts:AssumeRole","sts:AssumeRoleWithWebIdentity"]` + condition + `}]}`
	}
	answers := map[string]string{
		"iam:GetAccountSummary":        `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>1</value></entry><entry><key>AccountPasswordPresent</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`,
		"iam:GetAccountPasswordPolicy": `<GetAccountPasswordPolicyResponse><GetAccountPasswordPolicyResult><PasswordPolicy><MinimumPasswordLength>6</MinimumPasswordLength></PasswordPolicy></GetAccountPasswordPolicyResult></GetAccountPasswordPolicyResponse>`,
		"iam:GetCredentialReport": awsReport(awsRow("ana", true, false, 1, -2, -1), awsRow("left", true, true, 200, -2, -1),
			awsRow("old-key", false, false, -1, 400, 1), awsRow("lost-key", false, false, -1, 400, 300)),
		"iam:GetAccountAuthorizationDetails": awsRights(
			"<member><UserName>old-key</UserName>"+awsOld("user/old-key")+"<GroupList><member>admins</member></GroupList></member>"+
				"<member><UserName>helper</UserName>"+strings.ReplaceAll(awsInlineXML("keys", "iam:CreateAccessKey"), "RolePolicyList", "UserPolicyList")+"</member>",
			"<member><GroupName>admins</GroupName><AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies></member>",
			awsRole("server", "/", awsTrustEC2, awsOld("role/server")+"<AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies>")+
				awsRole("anyone", "/", trust(`"*"`, ""), "")+
				awsRole("partner", "/", trust(`{"AWS":"arn:aws:iam::210987654321:root"}`, ""), "")+
				awsRole("deploy", "/", trust(`{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`, ""), ""),
			"<member><Arn>arn:aws:iam::123456789012:policy/team/all</Arn><AttachmentCount>2</AttachmentCount><PolicyVersionList><member><Document>"+url.PathEscape(awsOpenPolicy)+"</Document><IsDefaultVersion>true</IsDefaultVersion></member></PolicyVersionList></member>"),
		"iam:GetServiceLastAccessedDetails":       awsUse(map[string]int{"s3": 200, "sqs": -1}),
		"s3:ListAllMyBuckets":                     `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-one</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`,
		"s3:GetBucketPolicyStatus":                `<PolicyStatus><IsPublic>TRUE</IsPublic></PolicyStatus>`,
		"s3:GetBucketAcl":                         `<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>WRITE</Permission></Grant></AccessControlList></AccessControlPolicy>`,
		"ec2:DescribeSecurityGroups":              ingress("sg-0a", rule("tcp", 20, 25, "::/0")+rule("-1", -1, -1, "0.0.0.0/0")),
		"ec2:DescribeNetworkInterfaces":           `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><groupSet><item><groupId>sg-0a</groupId></item></groupSet><association><publicIp>203.0.113.5</publicIp></association><ipv6AddressesSet><item><ipv6Address>2001:db8::1</ipv6Address></item></ipv6AddressesSet></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`,
		"ec2:DescribeSnapshots":                   `<DescribeSnapshotsResponse><snapshotSet><item><snapshotId>snap-0a</snapshotId></item></snapshotSet></DescribeSnapshotsResponse>`,
		"ec2:DescribeImages":                      `<DescribeImagesResponse><imagesSet><item><imageId>ami-0a</imageId><isPublic>true</isPublic></item></imagesSet></DescribeImagesResponse>`,
		"ec2:DescribeInstances":                   strings.Replace(awsHealthy["ec2:DescribeInstances"], ">required<", ">optional<", 1),
		"ec2:GetEbsEncryptionByDefault":           strings.Replace(awsHealthy["ec2:GetEbsEncryptionByDefault"], ">true<", ">false<", 1),
		"rds:DescribeDBInstances":                 strings.NewReplacer(">false<", ">true<", ">true<", ">false<").Replace(awsHealthy["rds:DescribeDBInstances"]),
		"rds:DescribeDBSnapshotAttributes":        awsSnapshotAttributes("DB", "all"),
		"rds:DescribeDBClusterSnapshotAttributes": awsSnapshotAttributes("DBCluster", "all"),
		"guardduty:ListDetectors":                 `{"detectorIds":[]}`,
		"lambda:ListFunctionUrlConfigs":           `{"FunctionUrlConfigs":[{"AuthType":"NONE","FunctionArn":"arn:aws:lambda:us-east-1:123456789012:function:mail"}]}`,
		"lambda:GetPolicy":                        `{"Policy":"{\"Statement\":[{\"Sid\":\"url\",\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunctionUrl\",\"Resource\":\"*\",\"Condition\":{\"StringEquals\":{\"lambda:FunctionUrlAuthType\":\"NONE\"}}},{\"Sid\":\"all\",\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"},\"Action\":\"lambda:InvokeFunction\",\"Resource\":\"*\"}]}"}`,
		"eks:DescribeCluster":                     `{"cluster":{"resourcesVpcConfig":{"endpointPublicAccess":true,"publicAccessCidrs":["0.0.0.0/0"]}}}`,
	}
	overrides := map[string]awsOverride{
		"s3:GetAccountPublicAccessBlock": respond(404, `<ErrorResponse><Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error></ErrorResponse>`),
		"s3:GetBucketPublicAccessBlock":  respond(404, `<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>`),
	}
	// Each region has its own trail trouble.
	trails := map[string]string{"us-east-1": "off", "eu-west-1": "", "eu-central-1": "failing"}
	overrides["cloudtrail:DescribeTrails"] = func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		region := strings.Split(r.Host, ".")[1]
		list := ""
		if name := trails[region]; name != "" {
			list = `{"TrailARN":"arn:aws:cloudtrail:` + region + `:123456789012:trail/` + name + `","HomeRegion":"` + region + `","S3BucketName":"logs-one"}`
		}
		fmt.Fprint(w, `{"trailList":[`+list+`]}`)
	}
	overrides["cloudtrail:GetTrailStatus"] = func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		if strings.Contains(r.Host, "us-east-1") {
			fmt.Fprint(w, `{"IsLogging":false}`)
			return
		}
		fmt.Fprint(w, `{"IsLogging":true,"LatestDeliveryError":"AccessDenied"}`)
	}
	overrides["cloudtrail:GetEventSelectors"] = respond(200, `{"EventSelectors":[{"ReadWriteType":"ReadOnly","IncludeManagementEvents":true}]}`)
	for call, answer := range answers {
		overrides[call] = respond(200, answer)
	}
	return overrides
}

const awsFaultyRegions = "us-east-1,eu-west-1,eu-central-1"

func TestAWSPostureFindsEveryFault(t *testing.T) {
	c, _ := awsFixture(t, awsFaultyRegions, awsFaulty())
	c.unusedRights = true
	snapshots, findings := pollAWS(c)
	got := map[string][]string{}
	for _, f := range findings {
		id := f.Details["finding"].(string)
		got[id] = append(got[id], f.Details["resource"].(string))
		about, known := awsfindings.Lookup(id)
		if !known || f.Severity > core.ParseSeverity(about.Highest) || f.Severity == core.SeverityInfo || f.Details["resource_finding"] != true || !f.ObservationOnly {
			t.Errorf("%s has severity %s: %+v", id, f.Severity, f.Details)
		}
	}
	for _, id := range awsfindings.IDs() {
		if id == "public_access_block_incomplete" {
			continue // the stronger findings of the same bucket speak for it
		}
		if len(got[id]) == 0 {
			t.Errorf("%s was not found", id)
		}
	}
	all := "us-east-1, eu-west-1, eu-central-1"
	for id, want := range map[string]string{
		"guardduty_off": all, "disk_encryption_default_off": all, "no_trail": "eu-west-1", "trail_misses_management_events": "eu-central-1",
		"open_ingress": "sg-0a", "trail_not_logging": "arn:aws:cloudtrail:us-east-1:123456789012:trail/off", "trail_delivery_failing": "arn:aws:cloudtrail:eu-central-1:123456789012:trail/failing",
		"role_trusts_anyone": "role/anyone", "role_trusts_outside_account": "role/partner/trusts/210987654321", "role_trusts_any_github_repo": "role/deploy",
		"admin_policy_custom": "policy/team/all", "admin_compute_role": "role/server", "rights_lead_to_admin": "user/helper", "admin_access_key": "old-key", "user_without_mfa": "ana", "unused_console_password": "left",
		"root_without_mfa": "123456789012", "bucket_policy_public": "logs-one",
	} {
		if len(got[id]) != 1 || got[id][0] != want {
			t.Errorf("%s: %q, want %q", id, got[id], want)
		}
	}
	if len(got["public_function_policy"]) != 3 || got["public_function_policy"][0] != "us-east-1/mail/all" || got["public_function_url"][1] != "eu-west-1/mail" {
		t.Errorf("functions: %v %v", got["public_function_policy"], got["public_function_url"])
	}
	// The check without an alert is still open in the status.
	if r := awsResult(t, c, "public_access_block_incomplete"); r.Result != "fail" || r.Open != 1 {
		t.Errorf("%+v", r)
	}
	if e := snapshots["aws_security_group@us-east-1"]; e.Details["critical_count"] != 1 || e.Details["high_count"] != 2 || e.Details["findings"] != "all_ports_open: 1; open_ingress: 2" {
		t.Errorf("snapshot counts %v", e.Details)
	}
	if _, again := pollAWS(c); len(again) != 0 {
		t.Errorf("standing findings were repeated: %d", len(again))
	}
	report := c.postureReport(time.Now())
	if report.State != "current" || report.OpenTotal != len(report.Open) || report.Open[0].Severity != "CRITICAL" || len(report.Open[0].Fix) == 0 || report.Open[0].Since == nil || !*report.Open[0].Confirmed {
		t.Errorf("report %+v", report)
	}
}

// Every refused or broken call must make each check that rests on it unknown,
// name the call, and never read as a pass.
func TestAWSPostureMissingCallIsNeverAPass(t *testing.T) {
	for call := range awsCalls {
		if call == callIdentity {
			continue
		}
		for name, override := range map[string]awsOverride{
			"denied":    respond(403, `<Response><Errors><Error><Code>AccessDenied</Code><Message>arn:secret-role</Message></Error></Errors></Response>`),
			"broken":    respond(500, ""),
			"html":      respond(200, `<html/>`),
			"empty":     respond(200, ``),
			"no fields": respond(200, `{}`),
		} {
			c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{string(call): override})
			c.unusedRights = true
			snapshots, findings := pollAWS(c)
			if len(findings) != 0 || c.pollState(time.Now()) != "partial" {
				t.Errorf("%s %s: state %s, findings %v", call, name, c.pollState(time.Now()), findings)
			}
			needed := false
			for _, check := range awsChecks {
				result := awsResult(t, c, check.finding)
				named := result.Failed
				if name == "denied" {
					named = result.Refused
				}
				if slices.Contains(check.needs, call) {
					needed = true
					if result.Result != "unknown" || !slices.Contains(named, string(call)) {
						t.Errorf("%s %s: %+v", call, name, result)
					}
				} else if slices.Contains(check.helps, call) && !slices.Contains(named, string(call)) {
					t.Errorf("%s %s is not named: %+v", call, name, result)
				}
			}
			if !needed && call != callInterfaces {
				t.Errorf("no check rests on %s", call)
			}
			for _, e := range snapshots {
				if strings.Contains(fmt.Sprint(e.Details), "secret-role") {
					t.Fatal("provider message leaked")
				}
			}
		}
	}
}

func TestAWSPosturePartialNeverReadsAsClean(t *testing.T) {
	for name, tc := range map[string]struct {
		call, snapshot, list, value string
		override                    awsOverride
	}{
		"denied":      {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_denied", "ec2:DescribeSecurityGroups", respond(403, `<Response><Errors><Error><Code>UnauthorizedOperation</Code></Error></Errors></Response>`)},
		"denied json": {"cloudtrail:DescribeTrails", "aws_cloudtrail@us-east-1", "calls_denied", "cloudtrail:DescribeTrails", respond(400, `{"__type":"com.amazon.coral#AccessDeniedException"}`)},
		"denied header": {"lambda:ListFunctions", "aws_function@us-east-1", "calls_denied", "lambda:ListFunctions", func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException:http://internal.amazon.com/")
			w.WriteHeader(400)
			fmt.Fprint(w, `{"Message":"no"}`)
		}},
		"throttled":     {"iam:GetAccountSummary", "aws_account@global", "calls_failed", "iam:GetAccountSummary", respond(400, `<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>`)},
		"cut XML":       {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, `<DescribeSecurityGroupsResponse><securityGroupInfo>`)},
		"two documents": {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, strings.Repeat(awsHealthy["ec2:DescribeSecurityGroups"], 2))},
		"no list":       {"ec2:DescribeSecurityGroups", "aws_security_group@us-east-1", "calls_failed", "ec2:DescribeSecurityGroups", respond(200, `<DescribeSecurityGroupsResponse/>`)},
		"oversized":     {"s3:ListAllMyBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListAllMyBuckets", respond(200, strings.Repeat(" ", awsMaxBodyBytes+1))},
		"redirect": {"s3:ListAllMyBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListAllMyBuckets", func(w http.ResponseWriter, r *http.Request, _ url.Values) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}},
		"bucket gone":      {"s3:GetBucketPublicAccessBlock", "aws_storage_bucket@us-east-1", "calls_failed", "s3:GetBucketPublicAccessBlock", respond(404, `<Error><Code>NoSuchBucket</Code></Error>`)},
		"half a block":     {"s3:GetBucketPublicAccessBlock", "aws_storage_bucket@us-east-1", "calls_failed", "s3:GetBucketPublicAccessBlock", respond(200, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>`)},
		"region unknown":   {"s3:ListAllMyBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListAllMyBuckets", respond(200, `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-one</Name></Bucket></Buckets></ListAllMyBucketsResult>`)},
		"hostile region":   {"s3:ListAllMyBuckets", "aws_storage_bucket@us-east-1", "calls_failed", "s3:ListAllMyBuckets", respond(200, `<ListAllMyBucketsResult><Buckets><Bucket><Name>../x</Name><BucketRegion>us-east-1.evil.example/</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`)},
		"hostile function": {"lambda:ListFunctions", "aws_function@us-east-1", "calls_failed", "lambda:ListFunctionUrlConfigs,lambda:GetPolicy,lambda:ListAliases,lambda:ListVersionsByFunction", respond(200, `{"Functions":[{"FunctionName":"../../2015-03-31/functions?x"}]}`)},
		"null trail list":  {"cloudtrail:DescribeTrails", "aws_cloudtrail@us-east-1", "calls_failed", "cloudtrail:DescribeTrails", respond(200, `{"trailList":null}`)},
		"summary too thin": {"iam:GetAccountSummary", "aws_account@global", "calls_failed", "iam:GetAccountSummary", respond(200, `<GetAccountSummaryResponse/>`)},
		"broken policy":    {"iam:GetAccountAuthorizationDetails", "aws_iam_rights@global", "calls_failed", "iam:GetAccountAuthorizationDetails", respond(200, awsRights("", "", awsRole("x", "/", "{not json", ""), ""))},
		"more keys": {"iam:GetCredentialReport", "aws_iam_user@global", "calls_failed", "iam:GetCredentialReport",
			respond(200, awsReport(strings.TrimSuffix(awsRow("ana", true, true, 1, 3, 1), "N/A")+"2 more"))},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{tc.call: tc.override})
			snapshots, findings := pollAWS(c)
			e := snapshots[tc.snapshot]
			if e == nil || e.Details["scan_complete"] != false || e.Details[tc.list] != tc.value || len(findings) != 0 || c.pollState(time.Now()) != "partial" {
				t.Fatalf("state=%s findings=%v event=%+v", c.pollState(time.Now()), findings, e)
			}
			if len(snapshots) < 11 {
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
				if form.Get("NextToken") != last || form.Get("MaxResults") != "1000" {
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
}

// Each service names its page token differently, and a fault on a later page counts.
func TestAWSPosturePagingOfEveryService(t *testing.T) {
	token := "a+/ ~="
	for call, tc := range map[string]struct{ field, first, last, finding string }{
		"s3:ListAllMyBuckets": {"continuation-token", `<ListAllMyBucketsResult><Buckets/><ContinuationToken>` + token + `</ContinuationToken></ListAllMyBucketsResult>`, awsHealthy["s3:ListAllMyBuckets"], ""},
		"rds:DescribeDBInstances": {"Marker", strings.Replace(awsHealthy["rds:DescribeDBInstances"], "</DBInstances>", "</DBInstances><Marker>"+token+"</Marker>", 1),
			strings.Replace(strings.Replace(awsHealthy["rds:DescribeDBInstances"], ">true<", ">false<", 1), ">shop<", ">second<", 1), "database_unencrypted"},
		"iam:GetAccountAuthorizationDetails": {"Marker", strings.Replace(awsHealthy["iam:GetAccountAuthorizationDetails"], "<Policies>", "<Marker>"+token+"</Marker><Policies>", 1),
			awsRights("", "", awsRole("late", "/", `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}}`, ""), ""), "role_trusts_anyone"},
		"lambda:ListFunctions":          {"Marker", `{"Functions":[],"NextMarker":"` + token + `"}`, awsHealthy["lambda:ListFunctions"], ""},
		"lambda:ListAliases":            {"Marker", `{"Aliases":[],"NextMarker":"` + token + `"}`, `{"Aliases":[{"Name":"live"}]}`, ""},
		"lambda:ListVersionsByFunction": {"Marker", `{"Versions":[{"Version":"$LATEST"}],"NextMarker":"` + token + `"}`, `{"Versions":[{"Version":"1"}]}`, ""},
		"eks:ListClusters":              {"nextToken", `{"clusters":[],"nextToken":"` + token + `"}`, awsHealthy["eks:ListClusters"], ""},
		"guardduty:ListDetectors":       {"nextToken", `{"detectorIds":[],"nextToken":"` + token + `"}`, awsHealthy["guardduty:ListDetectors"], ""},
	} {
		n := 0
		c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{call: func(w http.ResponseWriter, r *http.Request, form url.Values) {
			if strings.Contains(r.URL.RawQuery, "+") {
				t.Errorf("SigV4 needs %%20 for a space: %s", r.URL.RawQuery)
			}
			sent := form.Get(tc.field) + r.URL.Query().Get(tc.field)
			if n++; n == 1 && sent == "" {
				fmt.Fprint(w, tc.first)
			} else if n == 2 && sent == token {
				fmt.Fprint(w, tc.last)
			} else {
				t.Errorf("%s page %d has token %q", call, n, sent)
			}
		}})
		_, findings := pollAWS(c)
		if n != 2 || c.pollState(time.Now()) != "current" || (len(findings) == 1) != (tc.finding != "") || tc.finding != "" && findings[0].Details["finding"] != tc.finding {
			t.Errorf("%s: pages=%d state=%s findings=%v", call, n, c.pollState(time.Now()), findings)
		}
	}
}

func TestAWSPostureWaitsWhenThrottled(t *testing.T) {
	for name, answer := range map[string]awsOverride{
		"query": respond(400, `<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>`),
		"ec2":   respond(503, `<Response><Errors><Error><Code>RequestLimitExceeded</Code></Error></Errors></Response>`),
		"json":  respond(400, `{"__type":"ThrottlingException"}`),
		"rest": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			w.Header().Set("Retry-After", "20")
			w.WriteHeader(429)
		},
		"refused with a throttle code": respond(403, `<Error><Code>SlowDown</Code></Error>`),
	} {
		n := 0
		var mu sync.Mutex
		c, fake := awsFixture(t, "us-east-1", nil)
		fake.set("eks:ListClusters", func(w http.ResponseWriter, r *http.Request, form url.Values) {
			mu.Lock()
			defer mu.Unlock()
			if n++; n < 4 {
				answer(w, r, form)
				return
			}
			fmt.Fprint(w, awsHealthy["eks:ListClusters"])
		})
		var pauses []time.Duration
		c.pause = func(_ context.Context, d time.Duration) error { pauses = append(pauses, d); return nil }
		pollAWS(c)
		if c.pollState(time.Now()) != "current" || len(pauses) != 3 || pauses[0] < time.Second || pauses[2] < 4*time.Second || pauses[2] > awsMaxPause {
			t.Errorf("%s: state %s after pauses %v", name, c.pollState(time.Now()), pauses)
		}
		if name == "rest" && pauses[0] != 20*time.Second {
			t.Errorf("Retry-After was not used: %v", pauses)
		}
		// Busy for good is unknown, after a fixed number of tries.
		n = -1000
		pollAWS(c)
		if r := awsResult(t, c, "eks_public_endpoint"); r.Result != "unknown" || n != -1000+awsAttempts || len(r.Refused) != 0 {
			t.Errorf("%s: %+v after %d tries", name, r, n+1000)
		}
	}
	// A plain refusal is not repeated.
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"eks:ListClusters": respond(403, `{}`)})
	pollAWS(c)
	if n := strings.Count(strings.Join(fake.calls, " "), "eks:ListClusters"); n != 1 {
		t.Errorf("a refused call was made %d times", n)
	}
}

func TestAWSPostureStopsAtTheTimeLimit(t *testing.T) {
	c, _ := awsFixture(t, "us-east-1,eu-west-1", map[string]awsOverride{"ec2:DescribeSecurityGroups": func(_ http.ResponseWriter, r *http.Request, _ url.Values) { <-r.Context().Done() }})
	c.limit = time.Second
	started := time.Now()
	_, findings := pollAWS(c)
	r := awsResult(t, c, "open_ingress")
	if time.Since(started) > 20*time.Second || c.pollState(time.Now()) != "partial" || r.Result != "unknown" || len(findings) != 0 {
		t.Fatalf("after %s: %s %+v", time.Since(started), c.pollState(time.Now()), r)
	}
	if r := awsResult(t, c, "root_without_mfa"); r.Result != "pass" {
		t.Errorf("what was read in time is lost: %+v", r)
	}
}

// A name from the account goes into a path. One that could change the path must
// not leave this computer.
func TestAWSPostureHostileNameIsNotSent(t *testing.T) {
	for list, tc := range map[string]struct{ answer, service, finding string }{
		"lambda:ListFunctions":    {`{"Functions":[{"FunctionName":"%s"}]}`, "lambda", "public_function_policy"},
		"eks:ListClusters":        {`{"clusters":["%s"]}`, "eks", "eks_public_endpoint"},
		"guardduty:ListDetectors": {`{"detectorIds":["%s"]}`, "guardduty", "guardduty_off"},
	} {
		for _, name := range []string{"..", "../../clusters", "a/b", "a?x=1", "a%2e", "a b", "a#b", ".", ""} {
			c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{list: respond(200, fmt.Sprintf(tc.answer, name))})
			_, findings := pollAWS(c)
			sent := 0
			for _, call := range fake.calls {
				if strings.HasPrefix(call, tc.service+":") {
					sent++
				}
			}
			if r := awsResult(t, c, tc.finding); sent != 1 || r.Result != "unknown" || len(findings) != 0 {
				t.Errorf("%s with the name %q: %d requests, %+v", list, name, sent, r)
			}
		}
	}
}

// The report is made in the background, so the first answers say that it is not ready.
func TestAWSPostureWaitsForTheReport(t *testing.T) {
	n, ready := 0, 3
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"iam:GenerateCredentialReport": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
		state := "INPROGRESS"
		if n++; n >= ready {
			state = "COMPLETE"
		}
		fmt.Fprint(w, `<GenerateCredentialReportResponse><GenerateCredentialReportResult><State>`+state+`</State></GenerateCredentialReportResult></GenerateCredentialReportResponse>`)
	}})
	if pollAWS(c); n != 3 || c.pollState(time.Now()) != "current" {
		t.Fatalf("%d calls, state %s", n, c.pollState(time.Now()))
	}
	ready = 1 << 30
	if pollAWS(c); awsResult(t, c, "user_without_mfa").Result != "unknown" || n > 40 {
		t.Fatalf("a report that never comes: %d calls", n)
	}
}

// The documented policy gives exactly the calls that are used, no more and no less.
func TestAWSPostureDocumentedPolicy(t *testing.T) {
	data, err := os.ReadFile("../../docs/optional-checks.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(strings.ReplaceAll(string(data), "\r", ""), "## Read AWS account settings")
	_, after, _ = strings.Cut(after, "```json\n")
	text, after, _ := strings.Cut(after, "```")
	_, more, _ := strings.Cut(after, "```json\n")
	more, _, _ = strings.Cut(more, "```")
	type statement struct {
		Effect, Resource string
		Action           []string
	}
	var policy struct{ Statement []statement }
	var extra statement // only for unused_rights
	if err := json.Unmarshal([]byte(more), &extra); err != nil || extra.Effect != "Allow" || !slices.Equal(extra.Action, []string{string(callMakeUse), string(callUse)}) {
		t.Fatalf("no statement for unused_rights in the docs: %v %v", err, extra)
	}
	if err := json.Unmarshal([]byte(text), &policy); err != nil || len(policy.Statement) != 1 || policy.Statement[0].Effect != "Allow" {
		t.Fatalf("no policy with one statement in the docs: %v", err)
	}
	for _, id := range awsfindings.IDs() {
		if !strings.Contains(string(data), "| `"+id+"` |") {
			t.Errorf("the docs do not list %s", id)
		}
	}
	documented := slices.Concat(policy.Statement[0].Action, extra.Action)
	var used []string
	for call := range awsCalls {
		used = append(used, string(call))
	}
	slices.Sort(documented)
	slices.Sort(used)
	if !slices.Equal(documented, used) {
		t.Errorf("documented %v\nused       %v", documented, used)
	}
}

// Each finding has one check, in the order of the list, and each check is described.
func TestAWSChecksMatchTheList(t *testing.T) {
	var checks []string
	for _, check := range awsChecks {
		checks = append(checks, check.finding)
	}
	if !slices.Equal(checks, awsfindings.IDs()) {
		t.Errorf("checks %v\nlist   %v", checks, awsfindings.IDs())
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
