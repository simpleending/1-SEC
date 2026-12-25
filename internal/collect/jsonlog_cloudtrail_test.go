package collect

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/rs/zerolog"
)

// What a CloudTrail record asks for decides whether it is dangerous.
func TestCloudTrailRequestsAreJudged(t *testing.T) {
	record := func(name, more string) string {
		return `{"eventName":"` + name + `","eventSource":"iam.amazonaws.com","awsRegion":"eu-west-1","sourceIPAddress":"192.0.2.19","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/a"}` + more + `}`
	}
	for _, c := range []struct{ name, line, want string }{
		{"recording stopped", record("StopLogging", ""), "cloud_logging_stopped"},
		{"refused", record("StopLogging", `,"errorCode":"AccessDenied"`), ""},
		{"administrator", record("AttachUserPolicy", `,"requestParameters":{"userName":"b","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}`), "cloud_admin_granted"},
		{"reader", record("AttachUserPolicy", `,"requestParameters":{"userName":"b","policyArn":"arn:aws:iam::aws:policy/ReadOnlyAccess"}`), ""},
		{"public bucket", record("PutBucketPolicy", `,"requestParameters":{"bucketName":"b","bucketPolicy":{"Statement":[{"Effect":"Allow","Principal":"*"}]}}`), "public_bucket"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal([]byte(c.line), &raw); err != nil {
				t.Fatal(err)
			}
			var got []string
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 10)
			pipeline.AddHandler(func(a *core.Alert) { got = append(got, a.Type) })
			m := cloudposture.New()
			if err := m.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			event := NewJSONLogCollector("fixture", "fixture").classifyAndBuild(raw)
			if event.Details["region"] != "eu-west-1" {
				t.Error("region lost")
			}
			if err := m.HandleEvent(event); err != nil {
				t.Fatal(err)
			}
			if s := strings.Join(got, ","); s != c.want {
				t.Errorf("%s: got %q, want %q", event.Type, s, c.want)
			}
		})
	}
}

func TestCloudTrailNamesBothAccounts(t *testing.T) {
	c := &JSONLogCollector{tag: "cloudtrail"}
	event := c.buildCloudTrailEvent(map[string]interface{}{
		"eventSource": "sts.amazonaws.com", "eventName": "AssumeRole", "recipientAccountId": "112233445566",
		"userIdentity": map[string]interface{}{"type": "AWSAccount", "accountId": "998877665544"},
	}, "AssumeRole")
	if event.Details["recipient_account"] != "112233445566" || event.Details["actor_account"] != "998877665544" {
		t.Errorf("details %v", event.Details)
	}
}
