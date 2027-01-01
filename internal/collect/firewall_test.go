package collect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/sigma"
	"github.com/rs/zerolog"
)

const ufwPacket = "[UFW BLOCK] IN=eth0 OUT= MAC=02:42 SRC=203.0.113.77 DST=198.51.100.20 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=54321 DF PROTO=TCP SPT=51544 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0"

// eventsOf runs collectors the way the engine does and hands over what arrives.
func eventsOf(t *testing.T, cfg core.CollectorsConfig) (*Manager, func() []*core.SecurityEvent) {
	t.Helper()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var events []*core.SecurityEvent
	if err := bus.SubscribeToAllEvents(func(e *core.SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }); err != nil {
		t.Fatal(err)
	}
	m := NewManager(zerolog.Nop())
	if err := m.StartAll(context.Background(), cfg, bus); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(); _ = bus.Close() })
	return m, func() []*core.SecurityEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]*core.SecurityEvent(nil), events...)
	}
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestFirewallFileIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kern.log")
	appendTo(t, path, "")
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "firewall", LogPath: path}}}
	m, events := eventsOf(t, cfg)
	head := "Jan  1 03:00:00 web1 kernel: "
	appendTo(t, path, head+"usb 1-1: new device\n"+head+ufwPacket+"\n"+head+strings.Replace(ufwPacket, "DPT=23", "DPT=x", 1)+"\n"+
		"Jan  1 03:00:00 web1 sshd[1]: Invalid user "+ufwPacket+" from 192.0.2.1 port 1\n")
	waitFor(t, "four lines", func() bool { return m.FileEvidence().Lines == 4 && len(events()) == 1 })
	e := events()[0]
	if e.SourceIP != "203.0.113.77" || e.Details["dest_port"] != "23" || !e.ObservationOnly || e.Source != "collector:firewall" {
		t.Errorf("%+v", e)
	}
	if got := m.FileEvidence().Unconfirmed; got != 1 {
		t.Errorf("unconfirmed lines: %d, want only the damaged one", got)
	}
	found := false
	for _, source := range core.RuleEvent(e).Sources {
		found = found || source == sigma.LogSource{Category: "firewall"}
	}
	if !found {
		t.Error("Sigma rules of the category firewall do not see it")
	}
	if kinds := m.RunningTypes(); len(kinds) != 1 || kinds[0] != "pfsense" {
		t.Error("label for the hosted dashboard:", kinds)
	}
}

func TestFirewallJournal(t *testing.T) {
	f := newFakeJournal(t)
	c := NewFirewallCollector("", "")
	c.journal.useCheckpointDir(filepath.Join(t.TempDir(), "state"))
	c.journal.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestFakeJournalctl$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "FAKE_JOURNAL="+f.file)
		return cmd
	}
	c.journal.publish = func(e *core.SecurityEvent) bool {
		f.mu.Lock()
		f.events = append(f.events, e)
		f.mu.Unlock()
		return true
	}
	kernel := map[string]any{"_COMM": nil, "_EXE": nil, "_UID": nil, "_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "kernel", "SYSLOG_FACILITY": "0", "SYSLOG_PID": nil}
	forged := map[string]any{"_COMM": "logger", "_EXE": "/usr/bin/logger", "_UID": "1000", "_TRANSPORT": "syslog", "SYSLOG_IDENTIFIER": "kernel"}
	f.write(journalEntryOf(1, "usb 1-1: new device", kernel), journalEntryOf(2, ufwPacket, forged), journalEntryOf(3, ufwPacket, kernel))
	if err := c.Start(context.Background(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	waitFor(t, "the packet", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.events) > 0 })
	time.Sleep(100 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) != 1 || f.events[0].SourceIP != "203.0.113.77" || !f.events[0].ObservationOnly {
		t.Errorf("%+v", f.events)
	}
	if args := strings.Join(f.args(), " "); !strings.Contains(args, "_TRANSPORT=kernel") || strings.Contains(args, "SYSLOG_FACILITY") {
		t.Error(args)
	}
}

func TestFirewallWithoutAPathNeedsAJournal(t *testing.T) {
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "firewall"}}}
	if err := cfg.Validate(); (err == nil) != (runtime.GOOS == "linux") {
		t.Error(err)
	}
}

func TestFortiGateFileIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortigate.log")
	appendTo(t, path, "")
	_, events := eventsOf(t, core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "firewall", LogPath: path}}})
	const head = `Dec  1 10:00:00 fw01 date=2026-12-01 time=10:00:00 devname="FGT" devid="FGT1" `
	appendTo(t, path, head+`type="traffic" srcip=203.0.113.77 srcport=51544 dstip=198.51.100.20 dstport=23 proto=6 action="deny"`+"\n"+
		head+`type="event" subtype="system" action="perf-stats"`+"\n"+
		head+`type="event" subtype="vpn" action="ssl-login-fail" remip=203.0.113.77 user="bob"`+"\n")
	deadline := time.Now().Add(10 * time.Second)
	for len(events()) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := events()
	if len(got) != 2 || got[0].Type != "network_connection" || got[1].Type != "auth_failure" || got[1].SourceIP != "203.0.113.77" || core.EventMayAffectLocalResponse(got[1]) {
		t.Fatalf("%d events: %+v", len(got), got)
	}
}
