package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// Audit 2026-12-22, findings 3 and 8.

type fakeFirewall struct {
	mu    sync.Mutex
	calls []string
	reply map[string]string // command prefix -> output
	fail  map[string]bool   // command prefix -> error
}

func (f *fakeFirewall) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	for prefix, fail := range f.fail {
		if fail && strings.HasPrefix(line, prefix) {
			return nil, errors.New("command failed")
		}
	}
	for prefix, out := range f.reply {
		if strings.HasPrefix(line, prefix) {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func (f *fakeFirewall) has(line string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls {
		if call == line {
			return true
		}
	}
	return false
}

func block(t *testing.T, e *BlockIPExecutor, ip string) error {
	t.Helper()
	_, _, err := e.Execute(context.Background(), testAlertWithIP("auth_fortress", ip, SeverityCritical),
		ResponseRule{Action: ActionBlockIP, Params: map[string]string{"duration": "1h"}}, zerolog.Nop())
	return err
}

func TestBlockUsesIP6TablesForIPv6(t *testing.T) {
	for ip, tool := range map[string]string{"198.51.100.7": "iptables", "2001:db8::7": "ip6tables"} {
		fw := &fakeFirewall{}
		e := &BlockIPExecutor{goos: "linux", run: fw.run}
		if err := block(t, e, ip); err != nil {
			t.Fatal(err)
		}
		if !fw.has(tool + " -I INPUT -s " + ip + " -j DROP -w") {
			t.Fatalf("%s: calls = %v", ip, fw.calls)
		}
	}
}

func TestMacBlockFailsWhenNoRuleUsesTheTable(t *testing.T) {
	enabled := map[string]string{"pfctl -s info": "Status: Enabled", "pfctl -sr": "pass all"}
	fw := &fakeFirewall{reply: enabled}
	e := &BlockIPExecutor{goos: "darwin", run: fw.run}
	if err := block(t, e, "198.51.100.7"); err == nil || fw.has("pfctl -t 1sec_blocked -T add 198.51.100.7") {
		t.Fatalf("a block with no effect was reported as done: %v %v", err, fw.calls)
	}
	enabled["pfctl -sr"] = "block drop in quick from <1sec_blocked> to any"
	if err := block(t, e, "198.51.100.7"); err != nil || !fw.has("pfctl -t 1sec_blocked -T add 198.51.100.7") {
		t.Fatalf("block failed with the rule present: %v %v", err, fw.calls)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

func TestBlockExpirySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocks.json")
	var mu sync.Mutex
	removed := map[string]int{}
	remove := func(ip string) error { mu.Lock(); defer mu.Unlock(); removed[ip]++; return nil }
	count := func(ip string) int { mu.Lock(); defer mu.Unlock(); return removed[ip] }

	first := newBlockLedger(path, zerolog.Nop(), remove)
	if err := first.add("198.51.100.1", time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := first.add("198.51.100.2", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	first.close() // the engine stops before the short block ends
	time.Sleep(3500 * time.Millisecond)
	if count("198.51.100.1") != 0 {
		t.Fatal("a stopped engine ran a firewall command")
	}

	second := newBlockLedger(path, zerolog.Nop(), remove)
	if err := second.restore(); err != nil {
		t.Fatal(err)
	}
	defer second.close()
	waitFor(t, "the expired block to be removed", func() bool { return count("198.51.100.1") == 1 })
	if count("198.51.100.2") != 0 || !second.has("198.51.100.2") {
		t.Fatal("an unexpired block must stay in place")
	}
	waitFor(t, "the saved state to shrink", func() bool {
		data, _ := os.ReadFile(path)
		return !strings.Contains(string(data), "198.51.100.1") && strings.Contains(string(data), "198.51.100.2")
	})
}

func TestResponseEngineRemovesExpiredBlocksOnStart(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Bus.DataDir = t.TempDir()
	stale := `[{"ip":"198.51.100.9","expires":"2000-01-01T00:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(cfg.Bus.DataDir, "response-blocks.json"), []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	re := testResponseEngine(t, cfg)
	var mu sync.Mutex
	got := ""
	re.blocks.ledger.remove = func(ip string) error { mu.Lock(); defer mu.Unlock(); got = ip; return nil }
	re.Start(context.Background())
	defer re.Stop()
	waitFor(t, "start-up cleanup", func() bool { mu.Lock(); defer mu.Unlock(); return got == "198.51.100.9" })
}
