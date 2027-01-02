package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/rs/zerolog"
)

// tests/real/aws_posture.py runs this on a throwaway machine against Moto, an
// imitation of AWS. It scans once and writes the status and the alerts to a
// file. The program itself has no setting for another endpoint.
func TestAWSPostureAgainstAnImitation(t *testing.T) {
	endpoint, out := os.Getenv("ONESEC_TEST_AWS_ENDPOINT"), os.Getenv("ONESEC_TEST_AWS_OUT")
	if endpoint == "" || out == "" {
		t.Skip("needs the imitation that tests/real/aws_posture.py starts")
	}
	if at, err := url.Parse(endpoint); err != nil || at.Hostname() != "127.0.0.1" {
		t.Fatal("the imitation must run on 127.0.0.1")
	}
	days, _ := strconv.Atoi(os.Getenv("ONESEC_TEST_AWS_DAYS"))
	c := NewAWSPostureCollector("us-east-1,eu-west-1", "")
	c.endpoint, c.signIn = endpoint, &awsSignIn{now: time.Now, kind: awsFromEnvironment, creds: awsCredentials{accessKey: "testing", secretKey: "testing"}}
	c.now = func() time.Time { return time.Now().AddDate(0, 0, days) } // the imitation makes only new keys
	c.unusedRights = os.Getenv("ONESEC_TEST_AWS_UNUSED") != ""
	later := time.Duration(0)
	if instance := os.Getenv("ONESEC_TEST_AWS_INSTANCE"); instance != "" { // the keys come from where the environment says
		c.signIn = newAWSSignIn("us-east-1")
		c.signIn.now = func() time.Time { return time.Now().Add(later) }
		c.signIn.stsAddress, c.signIn.instanceAddress = endpoint, instance
	}
	c.pause = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	c.regions = []string{"us-east-1", "eu-west-1"}
	c.client.Transport = likeS3{cmp.Or(c.client.Transport, http.DefaultTransport)}
	c.useStateDir(os.Getenv("ONESEC_TEST_AWS_STATE"))
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	manager := cloudposture.New()
	pipeline := startModule(t, manager, map[string]interface{}{})
	c.poll(t.Context(), manager.HandleEvent, zerolog.New(zerolog.NewTestWriter(t)))
	if minutes, _ := strconv.Atoi(os.Getenv("ONESEC_TEST_AWS_LATER")); minutes > 0 { // a second scan, when the keys of the first have ended
		later = time.Duration(minutes) * time.Minute
		c.poll(t.Context(), manager.HandleEvent, zerolog.New(zerolog.NewTestWriter(t)))
	}

	type alert struct {
		Type, Severity, Description string
		Steps                       []string
	}
	result := struct {
		Status   *AWSPostureReport
		Alerts   []alert
		Commands map[string][]string // for every finding, to check them with the real AWS CLI
	}{Status: c.postureReport(time.Now()), Commands: map[string][]string{}}
	for _, id := range awsfindings.IDs() {
		about, _ := awsfindings.Lookup(id)
		result.Commands[id] = about.Commands(awsfindings.Place{Account: "123456789012", Region: "us-east-1", Name: "sample-name", Part: "sample-part"})
	}
	for _, a := range slices.Backward(pipeline.GetAlerts(core.SeverityInfo, 1000)) {
		result.Alerts = append(result.Alerts, alert{a.Type, a.Severity.String(), a.Description, a.Mitigations})
	}
	if result.Status == nil || result.Status.Account == "" {
		t.Fatal("the imitation did not answer, so nothing was read")
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The same script gives roles in several accounts. One of them refuses. The keys
// of a role come from a small server of the script, which reads the trust policy
// that Moto keeps, because Moto itself lets everybody in.
func TestAWSAccountsAgainstAnImitation(t *testing.T) {
	endpoint, sts, out := os.Getenv("ONESEC_TEST_AWS_ENDPOINT"), os.Getenv("ONESEC_TEST_AWS_STS"), os.Getenv("ONESEC_TEST_AWS_OUT")
	if endpoint == "" || sts == "" || out == "" {
		t.Skip("needs the imitation that tests/real/aws_posture.py starts")
	}
	var roles []core.AWSRole
	if err := json.Unmarshal([]byte(os.Getenv("ONESEC_TEST_AWS_ROLES")), &roles); err != nil {
		t.Fatal(err)
	}
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{
		{Type: "aws_posture", LogPath: "us-east-1", Roles: roles},
		{Type: "aws_s3", LogPath: "s3://trail-of-{account}/AWSLogs/", Region: "us-east-1", Roles: roles}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	result := struct {
		Status  []AWSPostureReport
		Alerts  []string
		Logs    map[string][]string // the changes that were read, by account
		States  map[string]string
		Problem string
	}{Logs: map[string][]string{}, States: map[string]string{}}
	log := zerolog.New(zerolog.NewTestWriter(t))
	module := cloudposture.New()
	pipeline := startModule(t, module, map[string]interface{}{})
	posture := awsPostures(cfg.Sources[0], cfg).(*awsAccounts)
	for _, one := range posture.all {
		c := one.(*AWSPostureCollector)
		c.endpoint, c.signIn.base.stsAddress, c.signIn.stsAddress, c.regions = endpoint, sts, sts, []string{"us-east-1"}
		c.pause = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
		c.client.Transport = likeS3{cmp.Or(c.client.Transport, http.DefaultTransport)}
		c.poll(t.Context(), module.HandleEvent, log)
		result.Status = append(result.Status, *c.postureReport(time.Now()))
	}
	result.Problem = posture.problem(time.Now())
	for _, a := range pipeline.GetAlerts(core.SeverityInfo, 1000) {
		result.Alerts = append(result.Alerts, a.Type+": "+a.Description)
	}
	logs := awsLogs(cfg.Sources[1], "").(*awsAccounts)
	for i, one := range logs.all {
		c, account := one.(*AWSLogsCollector), logs.accounts[i]
		c.endpoint, c.signIn.stsAddress = endpoint, sts
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		result.States[account] = c.poll(t.Context(), func(e *core.SecurityEvent) error {
			result.Logs[account] = append(result.Logs[account], core.DetailText(e, "change_type"))
			return nil
		}, log)
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// likeS3 corrects what Moto answers otherwise than S3: two lists have another
// outermost element, and the buckets come without their region.
type likeS3 struct{ next http.RoundTripper }

func (l likeS3) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err != nil || r.Method != http.MethodGet || r.URL.Path != "/" && !r.URL.Query().Has("acl") {
		return resp, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	data = []byte(strings.NewReplacer("ListBucketsResponse", "ListAllMyBucketsResult", "GetBucketAclResponse", "AccessControlPolicy",
		"</Bucket>", "<BucketRegion>us-east-1</BucketRegion></Bucket>").Replace(string(data)))
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
	return resp, nil
}
