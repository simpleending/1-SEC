package collect

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// bucket answers like S3 for the two calls that the reader makes.
type bucket struct {
	files map[string]bucketFile
	deny  string // the code for the next answers
	asked []string
	page  int
}

type bucketFile struct {
	at   time.Time
	data []byte
}

func (b *bucket) put(key string, at time.Time, text string) {
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	b.files[key] = bucketFile{at, packed.Bytes()}
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.asked = append(b.asked, r.URL.RequestURI())
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>arn:aws:iam::1:user/secret</Message></Error>", code)
	}
	if b.deny != "" {
		refuse(http.StatusForbidden, b.deny)
		return
	}
	if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/s3/aws4_request") {
		refuse(http.StatusForbidden, "SignatureDoesNotMatch")
		return
	}
	if key := strings.TrimPrefix(r.URL.Path, "/trail/"); key != r.URL.Path {
		if f, ok := b.files[key]; ok {
			_, _ = w.Write(f.data)
		} else {
			refuse(http.StatusNotFound, "NoSuchKey")
		}
		return
	}
	q := r.URL.Query()
	prefix, after := q.Get("prefix"), q.Get("continuation-token")
	var keys []string
	folders := map[string]bool{}
	for key := range b.files {
		rest, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		if name, _, deeper := strings.Cut(rest, "/"); deeper && q.Get("delimiter") == "/" {
			folders[prefix+name+"/"] = true
		} else if key > after {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	more := len(keys) > b.page
	keys = keys[:min(len(keys), b.page)]
	escape := func(s string) string {
		var out bytes.Buffer
		_ = xml.EscapeText(&out, []byte(strings.ReplaceAll(s, " ", "+")))
		return out.String()
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>%t</IsTruncated>`, more)
	if more {
		_, _ = fmt.Fprintf(w, "<NextContinuationToken>%s</NextContinuationToken>", keys[len(keys)-1]) // no names to escape here
	}
	for _, key := range keys {
		_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size></Contents>", escape(key), b.files[key].at.UTC().Format("2006-01-02T15:04:05.000Z"), len(b.files[key].data))
	}
	for name := range folders {
		_, _ = fmt.Fprintf(w, "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", escape(name))
	}
	_, _ = fmt.Fprint(w, "</ListBucketResult>")
}

func trailFile(names ...string) string {
	var rows []string
	for _, name := range names {
		rows = append(rows, `{"eventVersion":"1.08","eventTime":"2027-01-01T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"`+name+`","awsRegion":"eu-west-1","sourceIPAddress":"192.0.2.19","eventID":"`+name+`"}`)
	}
	return `{"Records":[` + strings.Join(rows, ",") + `]}`
}

func TestAWSLogsFromABucket(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	b := &bucket{files: map[string]bucketFile{}, page: 2}
	server := httptest.NewServer(b)
	defer server.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "testing")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "testing")
	t.Setenv("AWS_SESSION_TOKEN", "")
	folder := t.TempDir()
	open := func() *AWSLogsCollector {
		c := NewAWSLogsCollector("s3://trail/our logs", "eu-west-1", "")
		c.useCheckpointDir(folder)
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		c.endpoint, c.now = server.URL, func() time.Time { return now }
		return c
	}
	var got []string
	var broken error
	publish := func(e *core.SecurityEvent) error {
		if broken != nil {
			return broken
		}
		if !e.ObservationOnly {
			t.Error("a record of a cloud can start a response here")
		}
		got = append(got, core.DetailText(e, "change_type"))
		return nil
	}
	c := open()
	poll := func(state string, want ...string) {
		t.Helper()
		got = nil
		if s := c.poll(t.Context(), publish, zerolog.Nop()); s != state || !slices.Equal(got, want) {
			t.Fatalf("%s %q, want %s %q", s, got, state, want)
		}
	}
	at := "our logs/AWSLogs/123456789012/CloudTrail/eu-west-1/"
	b.put(at+"2026/12/31/old.json.gz", now.Add(-time.Hour), trailFile("Old"))
	b.put("our logs/AWSLogs/123456789012/CloudTrail-Digest/eu-west-1/2026/12/31/digest.json.gz", now, `{"digestStartTime":"x"}`)
	b.put("our logs/AWSLogs/123456789012/vpcflowlogs/eu-west-1/2026/12/31/flow.log.gz", now, "version srcaddr")
	poll("current")

	// The file of the evening stands in the folder of yesterday. Order is by time.
	b.put(at+"2026/12/31/a.json.gz", now.Add(-time.Minute), trailFile("Second", "Third"))
	b.put(at+"2027/01/01/b.json.gz", now.Add(-2*time.Minute), trailFile("First"))
	b.put(at+"2027/01/01/c.json.gz", now, trailFile("Fourth"))
	poll("current", "First", "Second", "Third", "Fourth")
	poll("current")
	c = open()
	poll("current") // the place survives a restart

	// What comes while the event bus is down is not lost.
	now = now.Add(5 * time.Minute)
	b.put(at+"2027/01/01/d.json.gz", now, trailFile("Fifth"))
	broken = errors.New("no bus")
	poll("publish_failed")
	broken = nil
	poll("current", "Fifth")

	// One bad file holds nothing up, a missing right does.
	now = now.Add(5 * time.Minute)
	b.files[at+"2027/01/01/e.json.gz"] = bucketFile{now, []byte("\x1f\x8bbroken")}
	b.put(at+"2027/01/01/f.json.gz", now, trailFile("Sixth"))
	poll("partial_response", "Sixth")
	b.put(at+"2027/01/01/g.json.gz", now, trailFile("Seventh"))
	b.deny = "AccessDenied"
	poll("fetch_failed")
	b.deny = ""
	poll("current", "Seventh")

	// A late list entry, a new region, and a place that does not grow.
	now = now.Add(2 * time.Hour)
	b.put("our logs/AWSLogs/123456789012/CloudTrail/us-east-1/2027/01/01/h.json.gz", now.Add(-14*time.Minute), trailFile("Eighth"))
	poll("current", "Eighth")
	now = now.Add(time.Hour)
	poll("current")
	if len(c.state.Done) != 0 || !c.state.Since.Equal(now.Add(-awsLogsOverlap)) {
		t.Errorf("%+v", c.state)
	}
	if all, _ := filepath.Glob(filepath.Join(folder, "*")); len(all) != 1 {
		t.Errorf("files: %v", all)
	}
	for _, one := range b.asked {
		if strings.Contains(one, "digest") || strings.Contains(one, "flow.log") {
			t.Errorf("read %s", one)
		}
	}
}

func TestAWSLogsSettings(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "testing")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "testing")
	t.Setenv("AWS_SESSION_TOKEN", "")
	for target, region := range map[string]string{"trail/AWSLogs": "eu-west-1", "s3://": "eu-west-1", "s3://Trail/x": "eu-west-1", "s3://trail/*": "eu-west-1", "s3://trail": "", "s3://trail/a": "eu-west-1,us-east-1", "s3://trail/b": "cn-north-1", "s3://tr@evil/c": "eu-west-1"} {
		if NewAWSLogsCollector(target, region, "").prepare() == nil {
			t.Errorf("%s in %q was taken", target, region)
		}
	}
	source := core.CollectorConfig{Type: "aws_s3", LogPath: "s3://trail/AWSLogs/", Region: "eu-west-1"}
	check := func(s core.CollectorConfig) error {
		return core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{s}}.Validate()
	}
	if err := check(source); err != nil {
		t.Error(err)
	}
	source.Region = ""
	if check(source) == nil {
		t.Error("no region")
	}
	if check(core.CollectorConfig{Type: "json", LogPath: "x", Region: "eu-west-1"}) == nil {
		t.Error("a region for a file")
	}
}

// Every reader in the cloud tells the source watch when its calls fail.
func TestFailingCallsAreAProblem(t *testing.T) {
	now := time.Now()
	failed := &remotePollReceipt{now, "fetch_failed"}
	keycloak, entra, logs := NewKeycloakCollector("https://id.example/realms/a", ""), NewEntraCollector("a.example", ""), NewAWSLogsCollector("s3://trail", "eu-west-1", "")
	keycloak.last.Store(failed)
	entra.last.Store(failed)
	logs.last.Store(failed)
	for _, c := range []Collector{keycloak, entra, logs} {
		if remoteProblem(c, now) == "" {
			t.Errorf("%s fails quietly", c.Name())
		}
	}
}

// tests/real/aws_posture.py runs this against Moto, an imitation of AWS, with
// files that the AWS command line put there.
func TestAWSLogsAgainstAnImitation(t *testing.T) {
	endpoint, target := os.Getenv("ONESEC_TEST_AWS_ENDPOINT"), os.Getenv("ONESEC_TEST_AWS_LOGS")
	if endpoint == "" || target == "" {
		t.Skip("needs the imitation that tests/real/aws_posture.py starts")
	}
	c := NewAWSLogsCollector(target, "us-east-1", "")
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	c.endpoint = endpoint
	var got []string
	publish := func(e *core.SecurityEvent) error {
		got = append(got, core.DetailText(e, "change_type"))
		return nil
	}
	for _, want := range [][]string{{"StopLogging", "CreateUser"}, nil} {
		got = nil
		if state := c.poll(t.Context(), publish, zerolog.New(zerolog.NewTestWriter(t))); state != "current" || !slices.Equal(got, want) {
			t.Errorf("%s %q, want %q", state, got, want)
		}
	}
}
