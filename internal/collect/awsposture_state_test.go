package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func awsSeen(events []*core.SecurityEvent) []string {
	var seen []string
	for _, e := range events {
		seen = append(seen, fmt.Sprintf("%v %v %s", e.Details["finding"], e.Details["resource"], e.Severity))
	}
	return seen
}

const awsPublicCard = `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><groupSet><item><groupId>sg-0a</groupId></item></groupSet><association><publicIp>203.0.113.5</publicIp></association></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`

// One alert for each new finding, none for a standing one, and a fixed one is
// resolved only when the check could see that.
func TestAWSPostureLifeOfAFinding(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1", nil)
	open := respond(200, ingress("sg-0a", rule("tcp", 22, 22, "0.0.0.0/0")))
	step := func(name string, groups awsOverride, want []string, result string, resolved int) {
		t.Helper()
		fake.set("ec2:DescribeSecurityGroups", groups)
		_, findings := pollAWS(c)
		r, report := awsResult(t, c, "open_ingress"), c.postureReport(time.Now())
		if got := awsSeen(findings); !slices.Equal(got, want) || r.Result != result || len(report.Resolved) != resolved {
			t.Fatalf("%s: alerts %v, want %v; %+v; resolved %v", name, got, want, r, report.Resolved)
		}
	}
	step("closed", nil, nil, "pass", 0)
	step("opened", open, []string{"open_ingress sg-0a MEDIUM"}, "fail", 0)
	since := *c.postureReport(time.Now()).Open[0].Since
	step("standing", open, nil, "fail", 0)
	if !c.postureReport(time.Now()).Open[0].Since.Equal(since) {
		t.Error("the age of a standing finding changed")
	}
	step("refused", respond(403, ""), nil, "fail", 0)
	if entry := c.postureReport(time.Now()).Open[0]; *entry.Confirmed {
		t.Error("a finding that could not be checked reads as confirmed")
	}
	step("readable again", open, nil, "fail", 0)
	step("one more port", respond(200, ingress("sg-0a", rule("tcp", 22, 22, "0.0.0.0/0")+rule("tcp", 3306, 3306, "0.0.0.0/0"))), []string{"open_ingress sg-0a MEDIUM"}, "fail", 0)
	step("fixed", nil, nil, "pass", 2)
	if gone := c.postureReport(time.Now()).Resolved[0]; gone.Finding != "open_ingress" || gone.Resource != "sg-0a/22" || gone.Resolved == nil || gone.Resolved.IsZero() {
		t.Errorf("resolved %+v", gone)
	}
	step("back", open, []string{"open_ingress sg-0a MEDIUM"}, "fail", 2)

	// The same open port gets serious when a public machine starts to use it.
	fake.set("ec2:DescribeNetworkInterfaces", respond(200, awsPublicCard))
	step("public", open, []string{"open_ingress sg-0a HIGH"}, "fail", 2)
	step("still public", open, nil, "fail", 2)
	fake.set("ec2:DescribeNetworkInterfaces", nil)
	step("private again", open, nil, "fail", 2)
}

// A refused helper call makes the severity a guess. That must not raise a
// standing finding, but a new one keeps the serious reading.
func TestAWSPostureGuessDoesNotRaiseAStandingFinding(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{"ec2:DescribeSecurityGroups": respond(200, ingress("sg-0a", rule("tcp", 6379, 6379, "0.0.0.0/0")))})
	if _, findings := pollAWS(c); !slices.Equal(awsSeen(findings), []string{"open_ingress sg-0a MEDIUM"}) {
		t.Fatal(awsSeen(findings))
	}
	fake.set("ec2:DescribeNetworkInterfaces", respond(403, ""))
	if _, findings := pollAWS(c); len(findings) != 0 {
		t.Fatal(awsSeen(findings))
	}
	c, fake = awsFixture(t, "us-east-1", fake.overrides)
	if _, findings := pollAWS(c); !slices.Equal(awsSeen(findings), []string{"open_ingress sg-0a CRITICAL"}) || !strings.Contains(findings[0].Details["detail"].(string), "could not be read") {
		t.Fatal(awsSeen(findings))
	}
}

func TestAWSPostureAcceptedFindings(t *testing.T) {
	c, fake := awsFixture(t, "us-east-1", map[string]awsOverride{
		"ec2:DescribeSecurityGroups": respond(200, ingress("sg-0a", rule("tcp", 22, 23, "0.0.0.0/0"))),
		"guardduty:ListDetectors":    respond(200, `{"detectorIds":[]}`),
	})
	tomorrow, yesterday := time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	c.accepted = []core.AcceptedFinding{
		{Finding: "open_ingress", Resource: "sg-0a/22", Reason: "jump host", Until: tomorrow},
		{Finding: "guardduty_off", Resource: "us-east-1", Reason: "other product", Until: yesterday},
		{Finding: "no_trail", Resource: "us-east-1", Reason: "not needed", Until: tomorrow},
	}
	_, findings := pollAWS(c)
	// Port 23 was not accepted, and the second exception is over.
	if got := awsSeen(findings); !slices.Equal(got, []string{"open_ingress sg-0a MEDIUM", "guardduty_off us-east-1 MEDIUM"}) || findings[0].Details["port"] != "23" {
		t.Fatalf("%v", got)
	}
	report := c.postureReport(time.Now())
	if report.AcceptedTotal != 1 || report.Accepted[0].Reason != "jump host" || report.Accepted[0].Until != tomorrow || report.OpenTotal != 2 ||
		!slices.Equal(report.ExpiredAccepted, []string{"guardduty_off us-east-1"}) || !slices.Equal(report.UnusedAccepted, []string{"no_trail us-east-1"}) {
		t.Errorf("%+v", report)
	}
	if r := awsResult(t, c, "open_ingress"); r.Result != "fail" || r.Open != 1 || r.Accepted != 1 {
		t.Errorf("%+v", r)
	}
	// The last day passes: the finding counts again and raises its alert.
	c.accepted[0].Until = yesterday
	if _, findings := pollAWS(c); !slices.Equal(awsSeen(findings), []string{"open_ingress sg-0a MEDIUM"}) || findings[0].Details["port"] != "22" {
		t.Errorf("after the end: %v", awsSeen(findings))
	}
	// Accepting an open finding is not the same as fixing it.
	c.accepted[0].Until = tomorrow
	if pollAWS(c); len(c.postureReport(time.Now()).Resolved) != 0 {
		t.Error("an accepted finding was called resolved")
	}
	fake.set("ec2:DescribeSecurityGroups", nil)
	pollAWS(c)
	if report := c.postureReport(time.Now()); report.AcceptedTotal != 0 || !slices.Contains(report.UnusedAccepted, "open_ingress sg-0a/22") {
		t.Errorf("an exception without a finding is not shown: %+v", report.UnusedAccepted)
	}
}

func TestAcceptedFindingLastDay(t *testing.T) {
	a := core.AcceptedFinding{Until: "2027-06-30"}
	for text, want := range map[string]bool{"2027-06-30T23:59:59Z": false, "2027-07-01T00:00:00Z": true, "2027-01-01T00:00:00Z": false, "2027-07-01T01:00:00+02:00": false} {
		now, err := time.Parse(time.RFC3339, text)
		if err != nil || a.Expired(now) != want {
			t.Errorf("%s: %v", text, a.Expired(now))
		}
	}
	if !(core.AcceptedFinding{Until: "soon"}).Expired(time.Now()) {
		t.Error("an unreadable day never ends")
	}
}

func TestAWSPostureRestartRepeatsNothing(t *testing.T) {
	dir := t.TempDir()
	faulty := awsFaulty()
	start := func(target string) (*AWSPostureCollector, *fakeAWS) {
		c, fake := awsFixture(t, target, faulty)
		c.useStateDir(dir)
		if err := c.load(); err != nil {
			t.Fatal(err)
		}
		return c, fake
	}
	c, _ := start("us-east-1")
	_, first := pollAWS(c)
	c, _ = start("us-east-1")
	if _, again := pollAWS(c); len(first) < 20 || len(again) != 0 {
		t.Fatalf("first %d, after a restart %v", len(first), awsSeen(again))
	}
	// Another account under the same settings starts from nothing.
	faulty["sts:GetCallerIdentity"] = respond(200, strings.Replace(awsHealthy["sts:GetCallerIdentity"], "123456789012", "210987654321", 1))
	delete(faulty, "s3:GetAccountPublicAccessBlock")
	c, _ = start("us-east-1")
	if _, other := pollAWS(c); len(other) < 15 || len(c.postureReport(time.Now()).Resolved) != 0 {
		t.Fatalf("another account reported %d", len(other))
	}
	if err := os.WriteFile(c.file, []byte(`{"version":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.load() == nil {
		t.Error("a state file of another kind was accepted")
	}
}

func TestAWSPostureUnsentAlertIsTriedAgain(t *testing.T) {
	c, _ := awsFixture(t, "us-east-1", awsFaulty())
	sent, broken := map[string]int{}, true
	publish := func(e *core.SecurityEvent) error {
		if e.Type != "posture_check" {
			return nil
		}
		if broken && len(sent) == 3 {
			return errors.New("the bus is away")
		}
		sent[fmt.Sprint(e.Details["finding"], e.Details["resource"])]++
		return nil
	}
	c.poll(context.Background(), publish, zerolog.Nop())
	report := c.postureReport(time.Now())
	if c.pollState(time.Now()) != "publish_failed" || report.AlertsNotSentYet == 0 || report.OpenTotal < 20 {
		t.Fatalf("state %s, %+v", c.pollState(time.Now()), report)
	}
	broken = false
	c.poll(context.Background(), publish, zerolog.Nop())
	for name, n := range sent {
		if n != 1 {
			t.Errorf("%s was sent %d times", name, n)
		}
	}
	if report := c.postureReport(time.Now()); len(sent) < 25 || report.AlertsNotSentYet != 0 {
		t.Errorf("%d alerts, %d missing", len(sent), report.AlertsNotSentYet)
	}
}

// Three hundred old machines must not become three hundred alerts, and none may
// be lost without a word.
func TestAWSPostureManyFindingsShareTheLastAlert(t *testing.T) {
	var machines strings.Builder
	for i := range 300 {
		fmt.Fprintf(&machines, `<item><instanceId>i-%04d</instanceId><instanceState><name>running</name></instanceState><metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item>`, i)
	}
	c, _ := awsFixture(t, "us-east-1", map[string]awsOverride{"ec2:DescribeInstances": respond(200, `<DescribeInstancesResponse><reservationSet><item><instancesSet>`+machines.String()+`</instancesSet></item></reservationSet></DescribeInstancesResponse>`)})
	_, findings := pollAWS(c)
	last := findings[len(findings)-1].Details
	if len(findings) != awsMaxAlerts || last["finding_count"] != 281 || !strings.Contains(last["resource"].(string), "i-0019, i-0020") || !strings.HasSuffix(last["resource"].(string), "and 261 more") {
		t.Fatalf("%d alerts, last %v", len(findings), last)
	}
	if report := c.postureReport(time.Now()); report.OpenTotal != 300 || len(report.Open) != awsMaxShown {
		t.Errorf("%d open, %d shown", report.OpenTotal, len(report.Open))
	}
	if _, again := pollAWS(c); len(again) != 0 {
		t.Errorf("%d repeated", len(again))
	}
}

func TestAWSPostureLimitOfKeptFindings(t *testing.T) {
	c, _ := awsFixture(t, "us-east-1", nil)
	facts := newAWSFacts("123456789012", c.regions, time.Now())
	for i := range awsMaxOpen + 7 {
		facts.instances = append(facts.instances, awsInstance{"us-east-1", fmt.Sprint("i-", i), true})
	}
	if round := c.judge(facts); round.cut != 7 || len(round.found) != awsMaxOpen {
		t.Errorf("cut %d of %d", round.cut, len(round.found))
	}
}

// The limit holds for everything that is kept, also while regions fail in turn.
// What was reported keeps its place, and a start can read the file again.
func TestAWSPostureStateStaysReadable(t *testing.T) {
	dir := t.TempDir()
	c, _ := awsFixture(t, "us-east-1,eu-west-1", nil)
	c.useStateDir(dir)
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	round := func(read, failed string, from, n int) *awsRound {
		facts := newAWSFacts("123456789012", c.regions, time.Now())
		facts.note(callInstances, read, nil)
		facts.note(callInstances, failed, errors.New("down"))
		for i := range n {
			facts.instances = append(facts.instances, awsInstance{read, fmt.Sprint("i-", from+i), true})
		}
		r := c.judge(facts)
		for _, finding := range r.fresh {
			r.told(finding)
		}
		if c.memory = r.memory; len(r.memory.Open) > awsMaxOpen {
			t.Fatalf("%d findings kept", len(r.memory.Open))
		}
		if err := c.save(); err != nil {
			t.Fatal(err)
		}
		again, _ := awsFixture(t, "us-east-1,eu-west-1", nil)
		again.useStateDir(dir)
		if err := again.load(); err != nil || len(again.memory.Open) != len(c.memory.Open) {
			t.Fatalf("a restart reads %d of %d: %v", len(again.memory.Open), len(c.memory.Open), err)
		}
		return r
	}
	const us, eu = "us-east-1", "eu-west-1"
	if r := round(us, eu, 0, 7000); r.cut != 0 || len(r.fresh) != 7000 {
		t.Fatalf("cut %d, new %d", r.cut, len(r.fresh))
	}
	if r := round(eu, us, 0, 7000); r.cut != 4000 || len(r.fresh) != 3000 || len(r.memory.Open) != awsMaxOpen {
		t.Fatalf("cut %d, new %d, kept %d", r.cut, len(r.fresh), len(r.memory.Open))
	}
	// 5000 new ones come first in the list and must not push out the known ones behind them.
	if r := round(us, eu, -5000, 12000); r.cut != 5000 || len(r.fresh) != 0 || len(r.resolved) != 0 || len(r.memory.Open) != awsMaxOpen {
		t.Fatalf("cut %d, new %d, resolved %d", r.cut, len(r.fresh), len(r.resolved))
	}
	if r := round(us, eu, 0, 100); r.cut != 0 || len(r.resolved) != 6900 || len(r.memory.Open) != 3100 {
		t.Fatalf("resolved %d, kept %d", len(r.resolved), len(r.memory.Open))
	}

	// A file that a start would refuse is not written over a good one.
	good, _ := os.ReadFile(c.file)
	c.memory.Open[0].Detail = strings.Repeat("x", awsMaxStateLen)
	if err := c.save(); err == nil {
		t.Error("an unreadable file was written")
	}
	if now, _ := os.ReadFile(c.file); !bytes.Equal(now, good) || len(good) == 0 {
		t.Error("the good file is gone")
	}
}

// A region that somebody removes from the settings is not a fixed region.
func TestAWSPostureRemovedRegionIsNotResolved(t *testing.T) {
	c, _ := awsFixture(t, "us-east-1,eu-west-1", map[string]awsOverride{"ec2:GetEbsEncryptionByDefault": func(w http.ResponseWriter, r *http.Request, _ url.Values) {
		fmt.Fprint(w, strings.Replace(awsHealthy["ec2:GetEbsEncryptionByDefault"], ">true<", ">"+fmt.Sprint(strings.Contains(r.Host, "us-east-1"))+"<", 1))
	}})
	if _, findings := pollAWS(c); len(findings) != 1 || findings[0].Details["region"] != "eu-west-1" {
		t.Fatal(awsSeen(findings))
	}
	c.regions = c.regions[:1]
	if pollAWS(c); len(c.postureReport(time.Now()).Resolved) != 0 || c.postureReport(time.Now()).OpenTotal != 0 {
		t.Errorf("%+v", c.postureReport(time.Now()).Resolved)
	}
}
