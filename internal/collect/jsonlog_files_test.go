package collect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// The file form of https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html :
// one object in one line without an end, packed.

func trailRecord(name string) string {
	return `{"eventVersion":"1.11","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/a"},"eventTime":"2027-01-01T00:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"` + name + `","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.9","requestParameters":{"name":"t","items":[{"a":"]}"}]}}`
}

func zipped(t *testing.T, text string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = io.WriteString(w, text)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRecordReader(t *testing.T) {
	long := `{"eventName":"` + strings.Repeat("x", maxListRecordBytes) + `"}`
	for name, c := range map[string]struct {
		text    string
		want    []string
		tooLong int
		bad     bool
	}{
		"delivered file":        {`{"Records":[{"a":1},{"b":"}],["}]}`, []string{`{"a":1}`, `{"b":"}],["}`}, 0, false},
		"fields around it":      {`{"kind":"EventList","metadata":{"x":[1]},"items":[{"a":1}],"z":{"y":"]"}}`, []string{`{"a":1}`}, 0, false},
		"several lists":         {`{"records":[{"a":1}]}{"records":[{"b":2}]}` + "\n" + `{"records":[]}`, []string{`{"a":1}`, `{"b":2}`}, 0, false},
		"bare list":             {"[\n  {\"a\": 1},\n  {\"b\": [1, 2]}\n]\n", []string{`{"a": 1}`, `{"b": [1, 2]}`}, 0, false},
		"lines":                 {"{\"a\":1}\n{\"b\":\"\\\"{\"}\n", []string{`{"a":1}`, `{"b":"\"{"}`}, 0, false},
		"list deeper inside":    {`{"request":{"items":[{"a":1}]}}`, []string{`{"request":{"items":[{"a":1}]}}`}, 0, false},
		"list inside a record":  {`{"Records":[{"items":[{"a":1}]}]}`, []string{`{"items":[{"a":1}]}`}, 0, false},
		"mark of Windows first": {"\xEF\xBB\xBF[{\"a\":1}]", []string{`{"a":1}`}, 0, false},
		"empty":                 {"", nil, 0, false},
		"one far too long":      {`{"Records":[{"a":1},` + long + `,{"b":2}]}`, []string{`{"a":1}`, `{"b":2}`}, 1, false},
		"cut off":               {`{"Records":[{"a":1},{"b":`, []string{`{"a":1}`}, 0, true},
		"cut off after one":     {`{"Records":[{"a":1}]`, []string{`{"a":1}`}, 0, true},
		"no JSON":               {"time,user\n1,2", nil, 0, true},
		"texts":                 {`{"Records":["a"]}`, nil, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := recordReader{in: bufio.NewReader(strings.NewReader(c.text))}
			var got []string
			tooLong := 0
			var end error
			for {
				text, err := r.next()
				if err == errTooLong {
					tooLong++
					continue
				}
				if err != nil {
					end = err
					break
				}
				got = append(got, string(text))
			}
			if !slices.Equal(got, c.want) || tooLong != c.tooLong || (end != io.EOF) != c.bad {
				t.Errorf("got %q, %d too long, end %v", got, tooLong, end)
			}
		})
	}
}

// reading runs the reader over a folder and collects what it sends.
type reading struct {
	mu     sync.Mutex
	events []*core.SecurityEvent
	files  fileCounters
	source sourceWitness
}

func (r *reading) names() (names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		name, _ := e.Details["change_type"].(string)
		names = append(names, name)
	}
	return names
}

func (r *reading) left() (records, files uint64) {
	r.files.mu.Lock()
	defer r.files.mu.Unlock()
	return r.files.summary.RecordsLeft, r.files.summary.FilesLeft
}

func (r *reading) start(t *testing.T, pattern string, fromStart bool) {
	t.Helper()
	old := wholeFilePause
	wholeFilePause = 20 * time.Millisecond
	ctx := context.WithValue(t.Context(), fileCountersKey{}, &r.files)
	ctx = context.WithValue(ctx, sourceWitnessKey{}, &r.source)
	if fromStart {
		ctx = context.WithValue(ctx, fromStartKey{}, true)
	}
	c := NewJSONLogCollector(pattern, "trail")
	err := c.startWholeFiles(ctx, func(e *core.SecurityEvent) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.events = append(r.events, e)
		return true
	}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Stop()
		wholeFilePause = old
	})
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

func TestDeliveredFilesAreReadOnce(t *testing.T) {
	folder := t.TempDir()
	at := func(day, name string) string {
		return filepath.Join(folder, "AWSLogs", "111122223333", "CloudTrail", "eu-west-1", "2027", "01", day, name)
	}
	write(t, at("01", "old.json.gz"), zipped(t, `{"Records":[`+trailRecord("DeleteTrail")+`]}`))
	r := &reading{}
	r.start(t, filepath.Join(folder, "AWSLogs", "*", "CloudTrail", "*", "*", "*", "*", "*.json*"), false)
	time.Sleep(100 * time.Millisecond)

	write(t, at("02", "111122223333_CloudTrail_eu-west-1_20270102T0000Z_a.json.gz"), zipped(t, `{"Records":[`+trailRecord("StopLogging")+`,`+trailRecord("DescribeTrails")+`]}`))
	eventually(t, "packed file in a new folder", func() bool { return len(r.names()) == 2 })
	write(t, at("02", "plain.json"), []byte(`{"Records":[`+trailRecord("DeleteTrail")+`]}`))
	eventually(t, "plain file", func() bool { return len(r.names()) == 3 })
	time.Sleep(200 * time.Millisecond)
	if got := r.names(); !slices.Equal(got, []string{"StopLogging", "DescribeTrails", "DeleteTrail"}) {
		t.Errorf("got %v", got)
	}
	if records, files := r.left(); records+files != 0 {
		t.Errorf("left out %d records, %d files", records, files)
	}
	if r.events[0].SourceIP != "203.0.113.9" || !bytes.Contains(r.events[0].RawData, []byte("StopLogging")) || bytes.Contains(r.events[0].RawData, []byte("DescribeTrails")) {
		t.Errorf("event %+v", r.events[0])
	}
	if got := everything(t, r.events[:1]); got["cloud_logging_stopped"] == "" {
		t.Errorf("alerts %v", got)
	}
	// All files moved away is no fault, and a later one is read.
	if err := os.RemoveAll(filepath.Join(folder, "AWSLogs", "111122223333", "CloudTrail", "eu-west-1", "2027")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	write(t, at("03", "next.json.gz"), zipped(t, trailRecord("StopLogging")+"\n"+trailRecord("StopLogging")+"\n"))
	eventually(t, "file after all were gone", func() bool { return len(r.names()) == 5 })
}

func TestWhatDoesNotFitIsCounted(t *testing.T) {
	folder := t.TempDir()
	short := `{"eventName":"A"}`
	for name, data := range map[string][]byte{
		"a-many.json.gz":  zipped(t, `{"Records":[`+strings.Repeat(short+",", maxListRecords+6)+short+`]}`),
		"b-long.json.gz":  zipped(t, `{"Records":[{"eventName":"`+strings.Repeat("x", maxListRecordBytes)+`"},`+trailRecord("B")+`]}`),
		"c-cut.json.gz":   zipped(t, `{"Records":[`+trailRecord("C")+`,`+trailRecord("C2")+`]}`)[:150],
		"d-noise.json.gz": []byte("\x1f\x8bnothing"),
		"e-other.json.gz": zipped(t, "no,json"),
		"f-good.json.gz":  zipped(t, `{"Records":[`+trailRecord("F")+`]}`),
		"g-bomb.json.gz":  zipped(t, strings.Repeat(" ", maxUnpackedFile+10)),
	} {
		write(t, filepath.Join(folder, name), data)
	}
	r := &reading{}
	r.start(t, filepath.Join(folder, "*.json.gz"), true)
	eventually(t, "all files", func() bool {
		records, files := r.left()
		return records >= 8 && files >= 4 && slices.Contains(r.names(), "B") && slices.Contains(r.names(), "F")
	})
	time.Sleep(200 * time.Millisecond) // nothing may be counted twice
	if records, files := r.left(); records != 8 || files != 4 {
		t.Errorf("%d records and %d files left out, want 8 and 4", records, files)
	}
	row := SourceRow{}
	r.source.project(&row, time.Now())
	if row.RecordsLeft != 8 || row.FilesLeft != 4 {
		t.Errorf("row %+v", row)
	}
	names := r.names()
	if len(names) < maxListRecords+2 || !slices.Contains(names, "B") {
		t.Errorf("%d events", len(names))
	}
}

func TestManyFilesAreBounded(t *testing.T) {
	folder := t.TempDir()
	for i := range 30 {
		write(t, filepath.Join(folder, fmt.Sprintf("2027-01-%02d", i), "a.json"), []byte("{}"))
	}
	found, crowded, err := finishedFiles(filepath.Join(folder, "2027-*", "*.json"))
	if len(found) != 30 || crowded || err != nil {
		t.Fatalf("%d files, crowded %v, %v", len(found), crowded, err)
	}
	if _, _, err := finishedFiles(filepath.Join(folder, "none", "*.json")); !os.IsNotExist(err) {
		t.Errorf("missing folder: %v", err)
	}
	if _, _, err := finishedFiles(filepath.Join(folder, "[")); err == nil {
		t.Error("a broken pattern was accepted")
	}
	if found, _, _ := finishedFiles(filepath.Join(folder, "2027-01-03", "a.json")); len(found) != 1 {
		t.Errorf("one plain name: %v", found)
	}
}

// A log that is followed line by line can hold lists too.
func TestListsInLines(t *testing.T) {
	batch := `{"Records":[` + trailRecord("StopLogging") + `,` + trailRecord("DeleteTrail") + `]}`
	events := readLines(t, batch, `{"records":[]}`, `[`+trailRecord("StopLogging")+`]`)
	if len(events) != 3 || events[1].Details["change_type"] != "DeleteTrail" || events[0].Source != "collector:fixture" {
		t.Fatalf("%d events", len(events))
	}
	// A program of your own may use the same word for something else.
	for _, line := range []string{`{"msg":"cart","items":[{"id":1},{"id":2}]}`, `{"records":[{"row":1}],"took":3}`, `{"value":[1,2]}`, `{"findings":[]}`} {
		if got := readLines(t, line); len(got) != 1 || got[0].Type != "syslog_event" {
			t.Errorf("%s: %d events", line, len(got))
		}
	}
	c := NewJSONLogCollector("x", "")
	none := func(*core.SecurityEvent) bool { t.Error("sent"); return true }
	for _, line := range []string{`text`, `7`, `null`, `"a"`, `[1,2]`, ``} {
		if c.readLine(t.Context(), []byte(line), none) {
			t.Errorf("%q counts as read", line)
		}
	}
	// One bad entry does not hide the others, and the line counts as not fully read.
	sent := 0
	if c.readLine(t.Context(), []byte(`[7,`+trailRecord("A")+`]`), func(*core.SecurityEvent) bool { sent++; return true }) || sent != 1 {
		t.Errorf("%d sent", sent)
	}
}

func TestLineWithTooManyRecords(t *testing.T) {
	var counters fileCounters
	ctx := context.WithValue(t.Context(), fileCountersKey{}, &counters)
	line := `{"Records":[` + strings.Repeat(`{"eventName":"A"},`, maxListRecords+2) + `{"eventName":"A"}]}`
	sent := 0
	ok := NewJSONLogCollector("x", "").readLine(ctx, []byte(line), func(*core.SecurityEvent) bool { sent++; return true })
	if ok || sent != maxListRecords || counters.summary.RecordsLeft != 3 {
		t.Errorf("ok %v, sent %d, left %d", ok, sent, counters.summary.RecordsLeft)
	}
}

func TestWholeFilesSetting(t *testing.T) {
	check := func(kind string) error {
		return core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: kind, LogPath: "x.json", WholeFiles: true}}}.Validate()
	}
	if err := check("json"); err != nil {
		t.Error(err)
	}
	if err := check("nginx"); err == nil || !strings.Contains(err.Error(), "whole_files") {
		t.Errorf("got %v", err)
	}
	if !NewJSONLogCollector("/a/*.json.gz", "").whole || NewJSONLogCollector("/a/log.json", "").whole {
		t.Error("only packed files are whole files by their name")
	}
}
