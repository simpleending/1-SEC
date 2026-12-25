package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) add(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }
func (l *lineLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

// logrotate renames, creates the new file and only then tells the program to
// reopen its log. Nothing written in between may be lost.
func TestRotationKeepsLinesWrittenToTheOldFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	open := func() *os.File {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := openShared(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	old := open()
	var got lineLog
	stop, err := tailFile(context.Background(), path, got.add, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	sent := 0
	write := func(f *os.File, n int) {
		for range n {
			fmt.Fprintf(f, "line-%03d\n", sent)
			sent++
			time.Sleep(10 * time.Millisecond)
		}
	}
	write(old, 10)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	next := open()
	write(old, 80)
	write(next, 20)
	waitFor(t, "every line", func() bool { return len(got.get()) >= sent })
	for i, line := range got.get() {
		if line != fmt.Sprintf("line-%03d", i) {
			t.Fatalf("line %d is %q", i, line)
		}
	}
}

func TestEngineStartsWithoutAMissingLog(t *testing.T) {
	old := collectorRetry
	collectorRetry = 20 * time.Millisecond
	defer func() { collectorRetry = old }()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, DataDir: t.TempDir(), Port: -1}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	path := filepath.Join(t.TempDir(), "later.json")
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "json", LogPath: path}, {Type: "json", LogPath: path + ".never"}}}
	m := NewManager(zerolog.Nop())
	if err := m.StartAll(context.Background(), cfg, bus); err != nil {
		t.Fatal(err)
	}
	reason := func() string { return m.SourceCoverage(cfg, time.Now()).Rows[0].Reason }
	if reason() != "start_failed" || m.Count() != 2 {
		t.Fatal(reason(), m.Count())
	}
	// The file is new, so what it holds already is new too.
	if err := os.WriteFile(path, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first line", func() bool { return bus.GetMetrics()["events_published"] == 1 && reason() == "readable" })
	m.StopAll()
	if m.Count() != 0 {
		t.Fatal(m.Count())
	}
}

func TestVeryLongJSONLineArrives(t *testing.T) {
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, DataDir: t.TempDir(), Port: -1}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	path := filepath.Join(t.TempDir(), "audit.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewJSONLogCollector(path, "")
	if err := c.Start(context.Background(), bus, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i, kb := range []int{200, 300, 450, 900} {
		fmt.Fprintf(f, "{\"kind\":\"Event\",\"verb\":\"create\",\"objectRef\":{\"resource\":\"secrets\"},\"requestObject\":{\"pad\":%q}}\n", strings.Repeat("é", kb<<9))
		waitFor(t, fmt.Sprint(kb, " KiB"), func() bool { return bus.GetMetrics()["events_published"] == int64(i+1) })
	}
}

func TestLongGitHubRunIsFollowedToItsEnd(t *testing.T) {
	var runs []map[string]any // newest first
	add := func(id int, status, conclusion string) {
		runs = append([]map[string]any{{"id": id, "run_attempt": 1, "name": "deploy", "status": status, "conclusion": conclusion, "event": "push"}}, runs...)
	}
	c := NewGitHubCollector("owner/repo", "")
	c.token = "x"
	single := 0
	c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
		var body any
		code := http.StatusOK
		if name, id, found := strings.Cut(req.URL.Path, "/actions/runs/"); found && name != "" {
			single++
			code = http.StatusNotFound
			for _, run := range runs {
				if fmt.Sprint(run["id"]) == id && id != "2" {
					body, code = run, http.StatusOK
				}
			}
		} else {
			var page, per int
			fmt.Sscan(req.URL.Query().Get("page"), &page)
			fmt.Sscan(req.URL.Query().Get("per_page"), &per)
			body = map[string]any{"total_count": len(runs), "workflow_runs": runs[min((page-1)*per, len(runs)):min(page*per, len(runs))]}
		}
		b, _ := json.Marshal(body)
		return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}, Request: req}, nil
	})
	var seen []string
	publish := func(e *core.SecurityEvent) error {
		if e.Details["run_id"] == "1" {
			seen = append(seen, fmt.Sprint(e.Details["status"], "/", e.Details["action"]))
		}
		return nil
	}
	add(1, "in_progress", "")
	add(2, "queued", "") // deleted later
	c.poll(context.Background(), publish, zerolog.Nop())
	for id := 3; id < 103; id++ {
		add(id, "completed", "success")
		if id == 90 {
			runs[len(runs)-1]["status"], runs[len(runs)-1]["conclusion"] = "completed", "failure"
		}
		if id%4 == 0 {
			c.poll(context.Background(), publish, zerolog.Nop())
		}
	}
	if strings.Join(seen, " ") != "in_progress/ completed/failure" {
		t.Fatal(seen)
	}
	asked := single
	c.poll(context.Background(), publish, zerolog.Nop())
	if single != asked {
		t.Fatal("finished and deleted runs are still asked for")
	}
}

func TestOktaKeepsItsStartThroughAnOutage(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var since string
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		since = r.URL.Query().Get("since")
		_, _ = w.Write([]byte("[]"))
	})
	c.stateFile = filepath.Join(t.TempDir(), "okta.json")
	before := time.Now()
	pollOkta(c)
	if _, err := os.Stat(c.stateFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	fail.Store(false)
	pollOkta(c)
	at, err := time.Parse(oktaTimeLayout, since)
	if err != nil || at.Sub(before.Add(-oktaFirstLookback)).Abs() > time.Second {
		t.Fatal("the start moved with the clock:", since, err)
	}
}

func TestOktaWaitsForASlowClock(t *testing.T) {
	asked := 0
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) { asked++; _, _ = w.Write([]byte("[]")) })
	c.stateFile = filepath.Join(t.TempDir(), "okta.json")
	c.seen.Add("read before the clock fell behind", struct{}{})
	c.cursor, c.caughtUp, c.dirty = time.Now().Add(6*time.Minute), true, true
	if err := c.saveCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if err := c.loadCheckpoint(); err != nil {
		t.Fatal(err)
	}
	pollOkta(c)
	if s := c.pollState(time.Now()); s != "clock_behind" || asked != 0 {
		t.Fatal(s, asked)
	}
	c.cursor = time.Now()
	pollOkta(c)
	if s := c.pollState(time.Now()); s != "current" {
		t.Fatal(s)
	}
}

func TestOktaRemembersUnreadableEntries(t *testing.T) {
	n := 0
	c, srv := oktaFixture(t, nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n <= oktaMaxPages {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?after=%d>; rel="next"`, c.baseURL, oktaLogsPath, n))
		}
		if n == 1 {
			fmt.Fprint(w, `[{"published":"x"}]`)
			return
		}
		fmt.Fprintf(w, "[%s]", oktaEntry(fmt.Sprint("e", n), "user.session.start", "SUCCESS", time.Now().Add(time.Duration(n)*time.Second-time.Hour), ""))
	})
	publish := func(*core.SecurityEvent) error { return nil }
	var states []string
	for range 3 {
		c.poll(context.Background(), publish, zerolog.Nop())
		states = append(states, c.pollState(time.Now()))
	}
	if strings.Join(states, " ") != "catching_up partial_response current" {
		t.Fatal(states)
	}
}
