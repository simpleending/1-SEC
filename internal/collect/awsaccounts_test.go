package collect

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/rs/zerolog"
)

const shopAccount, labAccount = "111111111111", "222222222222"

func twoRoles() []core.AWSRole {
	return []core.AWSRole{{ARN: "arn:aws:iam::" + shopAccount + ":role/reader", ExternalID: "made-up-word"}, {ARN: "arn:aws:iam::" + labAccount + ":role/reader"}}
}

// fakeRoles answers sts:AssumeRole. The keys of a role carry its account.
type fakeRoles struct {
	mu     sync.Mutex
	asked  []url.Values
	signed []string
	refuse map[string]string // account to error code
	status int
	until  time.Time
}

func (f *fakeRoles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked, f.signed = append(f.asked, form), append(f.signed, r.Host+" "+r.Header.Get("Authorization"))
	account := strings.Split(form.Get("RoleArn"), ":")[4]
	if code := f.refuse[account]; code != "" {
		w.WriteHeader(f.status)
		fmt.Fprintf(w, `<ErrorResponse><Error><Code>%s</Code><Message>%s made-up-word</Message></Error></ErrorResponse>`, code, form.Get("RoleArn"))
		return
	}
	fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>of-%s</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
		account, len(f.asked), f.until.UTC().Format(time.RFC3339))
}

func startRoles(t *testing.T) (*fakeRoles, string) {
	t.Helper()
	awsNoKeys(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "own")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s")
	f := &fakeRoles{refuse: map[string]string{}, status: http.StatusForbidden, until: time.Now().Add(time.Hour)}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	return f, server.URL
}

func TestAWSRoleSignIn(t *testing.T) {
	f, address := startRoles(t)
	base := newAWSSignIn("eu-west-1")
	base.stsAddress = address
	s := base.as(twoRoles()[0])
	creds, err := s.keys(t.Context())
	if err != nil || creds.accessKey != "of-"+shopAccount || creds.sessionToken != "t1" || s.used() != "role from the list, asked for with the keys in the environment" {
		t.Fatalf("%+v %v %q", creds, err, s.used())
	}
	want := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {twoRoles()[0].ARN}, "RoleSessionName": {"1sec"}, "DurationSeconds": {"3600"}, "ExternalId": {"made-up-word"}}
	if f.asked[0].Encode() != want.Encode() {
		t.Errorf("asked %v", f.asked[0])
	}
	if !strings.HasPrefix(f.signed[0], "sts.eu-west-1.amazonaws.com AWS4-HMAC-SHA256 Credential=own/") || !strings.Contains(f.signed[0], "/eu-west-1/sts/aws4_request") {
		t.Errorf("signed %s", f.signed[0])
	}
	if _, err := base.as(twoRoles()[1]).keys(t.Context()); err != nil || f.asked[1].Has("ExternalId") {
		t.Errorf("%v %v", err, f.asked[1])
	}

	// The keys are used again, and renewed before they end.
	if again, _ := s.keys(t.Context()); again != creds || len(f.asked) != 2 {
		t.Errorf("%+v after %d calls", again, len(f.asked))
	}
	s.now = func() time.Time { return time.Now().Add(56 * time.Minute) }
	f.until = time.Now().Add(2 * time.Hour)
	if next, err := s.keys(t.Context()); err != nil || next == creds {
		t.Errorf("%+v %v", next, err)
	}

	f.refuse[shopAccount] = "AccessDenied"
	refused := base.as(twoRoles()[0])
	_, err = refused.keys(t.Context())
	if !roleRefused(err) || err.Error() != "sts:AssumeRole returned 403 AccessDenied" {
		t.Errorf("got %v", err)
	}
	if err := refused.start(); err != nil { // the others have to go on
		t.Errorf("start: %v", err)
	}
	// What passes by itself is asked again at once.
	f.refuse[shopAccount], f.status = "Throttling", http.StatusBadRequest
	busy := base.as(twoRoles()[0])
	_, _ = busy.keys(t.Context())
	delete(f.refuse, shopAccount)
	if _, err := busy.keys(t.Context()); err != nil {
		t.Errorf("after a pause: %v", err)
	}

	t.Setenv("AWS_ACCESS_KEY_ID", "")
	if err := newAWSSignIn("eu-west-1").as(twoRoles()[0]).start(); err == nil {
		t.Error("started without any way to sign in")
	}
}

// Keys of the base that ended are renewed, and the role is asked for again.
func TestAWSRoleAfterExpiredBase(t *testing.T) {
	awsNoKeys(t)
	given := 0
	own := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		given++
		fmt.Fprintf(w, `{"AccessKeyId":"k%d","SecretAccessKey":"s","Token":"t","Expiration":"2999-01-01T00:00:00Z"}`, given)
	}))
	defer own.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", own.URL)
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "=k2/") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>`)
			return
		}
		(&fakeRoles{until: time.Now().Add(time.Hour)}).ServeHTTP(w, r)
	}))
	defer sts.Close()
	base := newAWSSignIn("")
	base.stsAddress = sts.URL
	if creds, err := base.as(twoRoles()[0]).keys(t.Context()); err != nil || creds.accessKey != "of-"+shopAccount || given != 2 {
		t.Errorf("%+v %v after %d", creds, err, given)
	}
}

// accountsFixture is an aws_posture source with two accounts. Both have the same
// faults, in resources with the same names.
func accountsFixture(t *testing.T, cfg core.CollectorsConfig) (*awsAccounts, *fakeRoles) {
	t.Helper()
	f, address := startRoles(t)
	fake := &fakeAWS{overrides: awsFaulty()}
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, account, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=of-")
		account, _, _ = strings.Cut(account, "/")
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("GetCallerIdentity")) {
			fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, account)
			return
		}
		// The rest of the imitation knows only its own keys.
		again := r.Clone(r.Context())
		again.Body = io.NopCloser(bytes.NewReader(body))
		at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		scope := strings.Split(strings.Split(r.Header.Get("Authorization"), ",")[0], "/")
		signed, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), nil)
		for _, h := range []string{"Content-Type", "X-Amz-Target", "X-Amz-Account-Id"} {
			if v := r.Header.Get(h); v != "" {
				signed.Header.Set(h, v)
			}
		}
		signAWS(signed, body, awsCredentials{"AKIDEXAMPLE", "secret", "session"}, scope[2], scope[3], at)
		for name, values := range signed.Header {
			again.Header[name] = values
		}
		fake.ServeHTTP(w, again)
	}))
	t.Cleanup(aws.Close)
	group := awsPostures(core.CollectorConfig{Type: "aws_posture", LogPath: awsFaultyRegions, Roles: twoRoles()}, cfg).(*awsAccounts)
	for _, one := range group.all {
		c := one.(*AWSPostureCollector)
		c.endpoint, c.signIn.stsAddress, c.regions = aws.URL, address, strings.Split(strings.ReplaceAll(awsFaultyRegions, " ", ""), ",")
		c.pause = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	}
	return group, f
}

func TestAWSPostureOfSeveralAccounts(t *testing.T) {
	until := time.Now().AddDate(0, 1, 0).Format(time.DateOnly)
	group, f := accountsFixture(t, core.CollectorsConfig{StateDir: t.TempDir(), AcceptedFindings: []core.AcceptedFinding{
		{Finding: "root_without_mfa", Resource: labAccount, Reason: "no root password", Until: until, Account: labAccount}}})
	m := &Manager{collectors: []Collector{group}}
	module := cloudposture.New()
	pipeline := startModule(t, module, map[string]interface{}{})
	var log bytes.Buffer
	scan := func() (accounts map[string]AWSPostureReport) {
		for _, one := range group.all {
			one.(*AWSPostureCollector).poll(t.Context(), module.HandleEvent, zerolog.New(&log))
		}
		accounts = map[string]AWSPostureReport{}
		for _, report := range m.AWSPosture() {
			accounts[report.Account] = report
		}
		return accounts
	}

	// One account refuses from the start. The other one is read.
	f.refuse[labAccount] = "AccessDenied"
	got := scan()
	lab, shop := got[labAccount], got[shopAccount]
	if len(got) != 2 || shop.State == "fetch_failed" || shop.OpenTotal == 0 || lab.State != "fetch_failed" || !lab.LastScan.IsZero() || lab.OpenTotal != 0 {
		t.Fatalf("shop %s %d, lab %+v", shop.State, shop.OpenTotal, lab)
	}
	for _, c := range lab.Checks {
		if c.Result != "unknown" || !slices.Equal(c.Refused, []string{"sts:AssumeRole"}) {
			t.Fatalf("got %+v", c)
		}
	}
	if problem := remoteProblem(group, time.Now()); !strings.Contains(problem, labAccount+" with fetch_failed") || strings.Contains(problem, shopAccount+" with fetch_failed") {
		t.Errorf("problem %q", problem)
	}
	if polls := m.RemotePolls(); len(polls) != 1 || polls[0].Kind != "aws_posture" || polls[0].State == "current" {
		t.Errorf("polls %+v", polls)
	}
	if text := log.String(); !strings.Contains(text, "compare its trust policy") || strings.Contains(text, "made-up-word") {
		t.Errorf("log %s", text)
	}

	// Then it lets 1-SEC in. The same resource name in two accounts is two findings.
	before := len(pipeline.GetAlerts(core.SeverityInfo, 100))
	delete(f.refuse, labAccount)
	for _, one := range group.all {
		one.(*AWSPostureCollector).signIn.tried = time.Time{}
	}
	got = scan()
	lab = got[labAccount]
	if lab.OpenTotal == 0 || lab.LastScan.IsZero() || lab.SignIn == "" {
		t.Fatalf("lab %+v", lab)
	}
	named := map[string]int{}
	for _, a := range pipeline.GetAlerts(core.SeverityInfo, 100) {
		for _, account := range []string{shopAccount, labAccount} {
			if strings.Contains(a.Description, "AWS account "+account) {
				named[account]++
			}
		}
	}
	if named[labAccount] != before-1 { // the same faults, and one is accepted there
		t.Errorf("alerts %v, %d before", named, before)
	}
	if lab.AcceptedTotal != 1 || got[shopAccount].AcceptedTotal != 0 || len(got[shopAccount].UnusedAccepted) != 0 {
		t.Errorf("accepted: lab %d, shop %d %v", lab.AcceptedTotal, got[shopAccount].AcceptedTotal, got[shopAccount].UnusedAccepted)
	}

	// When it refuses later, its findings stay open and not confirmed.
	f.refuse[labAccount] = "AccessDenied"
	for _, one := range group.all {
		s := one.(*AWSPostureCollector).signIn
		s.until, s.tried = time.Now(), time.Time{}
	}
	again := scan()[labAccount]
	if again.OpenTotal != lab.OpenTotal || *again.Open[0].Confirmed || len(again.Resolved) != 0 || !again.LastScan.Equal(lab.LastScan) {
		t.Errorf("open %d of %d, %+v", again.OpenTotal, lab.OpenTotal, again.Open[0])
	}
	if one, two := group.all[0].(*AWSPostureCollector), group.all[1].(*AWSPostureCollector); one.file == two.file || one.Name() == two.Name() {
		t.Error("the accounts share a file or a name")
	}
}

func TestAWSRoleOfAnotherAccount(t *testing.T) {
	group, _ := accountsFixture(t, core.CollectorsConfig{})
	c := group.all[0].(*AWSPostureCollector)
	c.signIn = group.all[1].(*AWSPostureCollector).signIn
	if _, err := c.identity(t.Context()); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Errorf("got %v", err)
	}
}

func TestAWSLogsOfSeveralAccounts(t *testing.T) {
	f, address := startRoles(t)
	f.refuse[shopAccount] = "AccessDenied"
	now := time.Now().UTC()
	b := &bucket{files: map[string]bucketFile{}, page: 100}
	for _, account := range []string{shopAccount, labAccount} {
		b.put("AWSLogs/"+account+"/CloudTrail/eu-west-1/"+now.Format("2006/01/02/")+"a.json.gz", now, trailFile("StopLogging"))
	}
	s3 := httptest.NewServer(b)
	defer s3.Close()
	group := awsLogs(core.CollectorConfig{Type: "aws_s3", LogPath: "s3://trail/AWSLogs/{account}/", Region: "eu-west-1", Roles: twoRoles()}, t.TempDir()).(*awsAccounts)
	var log bytes.Buffer
	states := map[string]string{}
	events := 0
	for i, one := range group.all {
		c := one.(*AWSLogsCollector)
		c.endpoint, c.signIn.stsAddress = s3.URL, address
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		states[group.accounts[i]] = c.poll(t.Context(), func(*core.SecurityEvent) error { events++; return nil }, zerolog.New(&log))
	}
	if states[shopAccount] != "fetch_failed" || states[labAccount] != "current" || events != 1 {
		t.Errorf("%v, %d events", states, events)
	}
	if slices.ContainsFunc(b.asked, func(r string) bool { return strings.Contains(r, shopAccount) }) {
		t.Errorf("asked %q", b.asked)
	}
	if text := log.String(); !strings.Contains(text, "compare its trust policy") || strings.Contains(text, "s3:ListBucket for") || strings.Contains(text, "made-up-word") {
		t.Errorf("log %s", text)
	}
}

// The whole source starts and stops, and stays in its place among the others.
func TestAWSAccountsInTheManager(t *testing.T) {
	startRoles(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // no call leaves this test
	m := NewManager(zerolog.Nop())
	cfg := core.CollectorsConfig{Enabled: true, StateDir: t.TempDir(), Sources: []core.CollectorConfig{
		{Type: "aws_posture", LogPath: "us-east-1", Roles: twoRoles()},
		{Type: "aws_s3", LogPath: "s3://trail/{account}/", Region: "us-east-1", Roles: twoRoles()}}}
	if err := m.StartAll(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	if rows := m.Readings(cfg); m.Count() != 2 || len(rows) != 2 {
		t.Errorf("%d collectors, %+v", m.Count(), rows)
	}
	if kinds := m.RunningTypes(); !slices.Equal(kinds, []string{"aws_posture", "jsonlog"}) {
		t.Errorf("types %q", kinds)
	}
	for _, c := range m.Status() {
		if strings.Contains(fmt.Sprint(c), "made-up-word") {
			t.Errorf("status %v", c)
		}
	}
}
