package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestReadings(t *testing.T) {
	dir := t.TempDir()
	good, missing := filepath.Join(dir, "access.log"), filepath.Join(dir, "missing.log")
	if err := os.WriteFile(good, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{
		{Type: "nginx", LogPath: good, ExpectEvery: "2h"}, {Type: "json", LogPath: missing}}}
	m := NewManager(zerolog.Nop())
	if err := m.StartAll(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	deadline := time.Now().Add(10 * time.Second)
	for m.Readings(cfg)[0].Problem != "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	r := m.Readings(cfg)
	if len(r) != 2 || r[0].Problem != "" || r[0].ExpectEvery != "2h" || r[1].Problem == "" || r[0].Key == r[1].Key || !strings.Contains(r[1].Name, missing) {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r[1].Label, missing) {
		t.Error("the status would show a path")
	}
}

func TestRemoteReadings(t *testing.T) {
	now := time.Now()
	okta := NewOktaCollector("https://example.okta.com", "")
	okta.interval = time.Minute
	for state, bad := range map[string]bool{"current": false, "": false, "fetch_failed": true, "rate_limited": true} {
		okta.lastPoll.Store(nil)
		if state != "" {
			okta.lastPoll.Store(&remotePollReceipt{now, state})
		}
		if got := remoteProblem(okta, now) != ""; got != bad {
			t.Errorf("%q: %v", state, remoteProblem(okta, now))
		}
	}
}
