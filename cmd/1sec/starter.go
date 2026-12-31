package main

// What "1sec up" does for somebody who has no settings: protect right away, say
// in plain words what is and is not covered, and stay easy to undo.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/configs"
	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
)

// hasOwnSettings reports whether the person made settings. The untouched file
// of this release does not count.
func hasOwnSettings(path string, named bool) bool {
	if named {
		return true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return !os.IsNotExist(err)
	}
	return len(strings.TrimSpace(string(data))) > 0 && !configs.Unchanged(data)
}

// neverBlocked are the addresses of private networks and of VPNs such as
// Tailscale. Blocking one could cut off the owner, a proxy or a name server.
var neverBlocked = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1"}

// windowsSignIns stands for the Security log instead of a file, and
// journalSignIns for the systemd journal.
const (
	windowsSignIns = "windows"
	journalSignIns = "journal"
)

// absent reports that none of the files exists, readable or not.
func absent(paths ...string) bool {
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

type starterPlan struct {
	signIns, web string // what is read, or ""
	programs     bool
	watchOnly    bool
	noBlocking   string // why blocking cannot work, or ""
}

// useStarter turns the built-in defaults into protection for a beginner.
func useStarter(cfg *core.Config, watchOnly bool) starterPlan {
	p := starterPlan{watchOnly: watchOnly, noBlocking: core.BlockingProblem()}
	if runtime.GOOS == "linux" {
		p.signIns = firstReadable("/var/log/auth.log", "/var/log/secure")
		if p.signIns == "" && absent("/var/log/auth.log", "/var/log/secure") && collect.JournalProblem() == nil {
			p.signIns = journalSignIns
		}
		p.web = firstReadable("/var/log/nginx/access.log")
	}
	if runtime.GOOS == "windows" && collect.WindowsSignInsProblem() == nil {
		p.signIns = windowsSignIns
	}
	return p.apply(cfg, runtime.GOOS, ownerAddresses())
}

func (p starterPlan) apply(cfg *core.Config, goos string, owner []string) starterPlan {
	signIns := core.CollectorConfig{Type: "auth", LogPath: p.signIns, Tag: "sign-ins"}
	if p.signIns == windowsSignIns {
		signIns.Type, signIns.LogPath = "windows_signins", "Security"
	}
	if p.signIns == journalSignIns {
		signIns.Type, signIns.LogPath = "journald", ""
	}
	for _, source := range []core.CollectorConfig{signIns, {Type: "nginx", LogPath: p.web, Tag: "web"}} {
		if source.LogPath != "" || source.Type == "journald" {
			cfg.Collectors.Enabled = true
			cfg.Collectors.Sources = append(cfg.Collectors.Sources, source)
		}
	}
	p.programs = slices.Contains([]string{"linux", "darwin", "windows"}, goos)
	watcher := cfg.Modules["runtime_watcher"]
	watcher.Settings = map[string]interface{}{"process_monitor": p.programs, "realtime_enabled": goos == "linux"}
	cfg.Modules["runtime_watcher"] = watcher
	cfg.Enforcement = &core.EnforcementConfig{
		Enabled: true, DryRun: p.watchOnly, Preset: core.PresetSafe,
		GlobalAllowList: append(slices.Clone(neverBlocked), owner...),
		Policies:        starterPolicies(),
	}
	return p
}

// starterPolicies is the safe preset without messages to an address nobody has
// set. The only thing it does by itself is block an address that guesses
// passwords. Behind a proxy, the web log shows the address of the proxy, and
// blocking that would take a site offline.
func starterPolicies() map[string]core.ResponsePolicyYAML {
	policies := core.GetPresetPolicies(core.PresetSafe)
	for name, policy := range policies {
		policy.Actions = slices.DeleteFunc(slices.Clone(policy.Actions), func(rule core.ResponseRuleYAML) bool {
			return rule.Action != string(core.ActionLog) && (rule.Action != string(core.ActionBlockIP) || name != "auth_fortress")
		})
		policies[name] = policy
	}
	return policies
}

func firstReadable(paths ...string) string {
	for _, path := range paths {
		if !availableLog(path) {
			continue
		}
		if f, err := os.Open(path); err == nil {
			_ = f.Close()
			return path
		}
	}
	return ""
}

// ownerAddresses finds where the person who starts the engine is signed in
// from, so that their own typing mistakes never lock them out. sudo drops the
// variable, so the programs above this one are asked too.
func ownerAddresses() (found []string) {
	add := func(connection string) {
		if ip, _, ok := strings.Cut(connection, " "); ok && ip != "" && !slices.Contains(found, ip) {
			found = append(found, ip)
		}
	}
	add(os.Getenv("SSH_CONNECTION"))
	if runtime.GOOS != "linux" {
		return found
	}
	for pid, depth := os.Getppid(), 0; pid > 1 && depth < 16; depth++ {
		dir := filepath.Join("/proc", strconv.Itoa(pid))
		environment, _ := os.ReadFile(filepath.Join(dir, "environ"))
		for _, entry := range strings.Split(string(environment), "\x00") {
			if value, ok := strings.CutPrefix(entry, "SSH_CONNECTION="); ok {
				add(value)
			}
		}
		pid = parentOf(dir)
	}
	return found
}

func parentOf(dir string) int {
	stat, _ := os.ReadFile(filepath.Join(dir, "stat"))
	// The program name is in brackets and may itself hold brackets or spaces.
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}

// blocks reports whether an attacker is really kept out.
func (p starterPlan) blocks() bool { return p.signIns != "" && p.noBlocking == "" && !p.watchOnly }

// startScreen says what is covered and what is not.
func (p starterPlan) startScreen(version, goos string) string {
	var b strings.Builder
	yes, no, plain := green("  ✓ "), yellow("  - "), "    "
	line := func(mark, text string) { b.WriteString(mark + text + "\n") }
	switch {
	case p.blocks():
		b.WriteString("\n" + bold("1-SEC is protecting this computer.") + "\n\n")
	case p.watchOnly:
		b.WriteString("\n" + bold("1-SEC is watching this computer.") + " It warns you and changes nothing.\n\n")
	default:
		b.WriteString("\n" + bold("1-SEC is watching this computer.") + " It warns you. It does not block anything yet.\n\n")
	}
	b.WriteString(bold("Watching") + "\n")
	if p.programs {
		line(yes, "Programs that start")
	} else {
		line(no, "Programs that start: not possible on this system")
	}
	administrator := map[string]string{"windows": "Open the terminal with \"Run as administrator\"", "linux": "Start it with: sudo 1sec up"}[goos]
	switch {
	case p.signIns == windowsSignIns:
		line(yes, "Sign-ins, from the Security log of Windows")
	case p.signIns == journalSignIns:
		line(yes, "Sign-ins, from the systemd journal")
	case p.signIns != "":
		line(yes, "Sign-ins, from "+p.signIns)
	case administrator == "":
		line(no, "Sign-ins: 1-SEC cannot read them on this system yet")
	case p.noBlocking != "":
		line(no, "Sign-ins: this needs administrator rights. "+administrator)
	case goos == "linux":
		line(no, "Sign-ins: no log file found and the journal cannot be read. Installing the package rsyslog usually adds a log file")
	default:
		line(no, "Sign-ins: the Security log of Windows could not be read")
	}
	if p.web != "" {
		line(yes, "Web requests, from "+p.web)
	}
	b.WriteString("\n" + bold("If something happens") + "\n")
	switch {
	case p.blocks():
		line(yes, "Many wrong passwords from an internet address: 1-SEC blocks it for 1 hour")
	case p.watchOnly:
		line(no, "1-SEC only shows what it would block")
	case p.signIns != "":
		line(no, "1-SEC cannot block addresses: "+p.noBlocking)
	}
	line(yes, "Anything else serious: 1-SEC warns you here, and you decide")
	b.WriteString("\n" + bold("Good to know") + "\n")
	line(plain, "See all warnings:   1sec alerts")
	if p.blocks() {
		line(plain, "Undo a block:       1sec enforce undo ADDRESS")
		line(plain, "Only warn:          1sec up --watch-only")
	}
	line(plain, "Using an AI assistant? Tell it: Run \"1sec agent\" and look after 1-SEC for me.")
	b.WriteString("\n" + dim("Version "+version+". 1-SEC works while this window is open. Ctrl+C stops it.") + "\n\n")
	return b.String()
}

// warningsPerMinute keeps a flood readable. All alerts stay in "1sec alerts".
const warningsPerMinute = 6

// warner prints alerts and what was done about them as short plain text.
type warner struct {
	mu     sync.Mutex
	out    io.Writer
	minute time.Time
	shown  int
	hidden int
	said   map[string]time.Time
	known  map[string]bool
}

// repeated keeps one attack from filling the screen: the same line about the
// same source is shown once in 10 minutes.
func (w *warner) repeated(parts ...string) bool {
	key, now := strings.Join(parts, "\x00"), time.Now()
	if now.Sub(w.said[key]) < 10*time.Minute {
		return true
	}
	if w.said == nil || len(w.said) > 1000 {
		w.said = make(map[string]time.Time)
	}
	w.said[key] = now
	return false
}

func (w *warner) alert(a *core.Alert) {
	if a.Severity < core.SeverityHigh {
		return // kept in the list
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	source, _ := a.Metadata["source_ip"].(string)
	if w.repeated(a.Module, a.Title, source) {
		return
	}
	now := time.Now()
	if now.Sub(w.minute) >= time.Minute {
		w.flush()
		w.minute, w.shown = now, 0
	}
	if w.shown >= warningsPerMinute {
		w.hidden++
		return
	}
	w.shown++
	mark := yellow("! WARNING")
	if a.Severity >= core.SeverityCritical {
		mark = red("! URGENT ")
	}
	fmt.Fprintf(w.out, "%s %s  %s\n", now.Format("15:04"), mark, bold(shortLine(a.Title, 120)))
	fmt.Fprintf(w.out, "      %s\n", shortLine(a.Description, 300))
	if len(a.Mitigations) > 0 {
		fmt.Fprintf(w.out, "      What to do: %s\n", shortLine(a.Mitigations[0], 200))
	}
	fmt.Fprintf(w.out, "      %s\n\n", dim("All steps: "+thisProgram().me+" alerts get "+a.ID))
}

func (w *warner) flush() {
	if w.hidden > 0 {
		fmt.Fprintf(w.out, "      %d more warnings. See them all: %s alerts\n\n", w.hidden, thisProgram().me)
		w.hidden = 0
	}
}

// actions reports new results of blocks.
func (w *warner) actions(records []*core.ResponseRecord) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(w.minute) >= time.Minute {
		w.flush()
	}
	next := make(map[string]bool, len(records))
	for _, r := range slices.Backward(records) {
		next[r.ID] = true
		if w.known[r.ID] {
			continue
		}
		if r.Action != core.ActionBlockIP || r.Status != core.ActionStatusSuccess && w.repeated(string(r.Action), string(r.Status), r.Target) {
			continue
		}
		address := shortLine(r.Target, 60)
		switch r.Status {
		case core.ActionStatusSuccess:
			fmt.Fprintf(w.out, "%s %s   %s for 1 hour. Undo: %s enforce undo %s\n\n", time.Now().Format("15:04"), green("✓ BLOCKED"), address, thisProgram().me, address)
		case core.ActionStatusDryRun:
			fmt.Fprintf(w.out, "%s %s   Would %s\n\n", time.Now().Format("15:04"), dim("- WATCH ONLY"), "block "+address)
		case core.ActionStatusFailed:
			fmt.Fprintf(w.out, "%s %s   Could not block %s: %s\n\n", time.Now().Format("15:04"), red("✗ FAILED"), address, shortLine(r.Error, 200))
		}
	}
	w.known = next
}

// shortLine shows text that an attacker may have written as one short line.
func shortLine(s string, limit int) string {
	s = strings.Join(strings.Fields(oneLine(colorCode.ReplaceAllString(s, ""))), " ")
	if text := []rune(s); len(text) > limit {
		return string(text[:limit]) + "..."
	}
	return s
}

// follow prints new alerts and results until the engine stops.
func (w *warner) follow(ctx context.Context, engine *core.Engine) {
	engine.Pipeline.AddHandler(w.alert)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if engine.ResponseEngine != nil {
				w.actions(engine.ResponseEngine.GetRecords(200, ""))
			}
		}
	}
}

// allowLocalChanges lets this person acknowledge alerts, undo a block or stop
// the engine from another window without setting up keys.
func allowLocalChanges(engine *core.Engine) (forget func()) {
	if engine.Config.AuthEnabled() || !engine.Config.ServerHostIsLoopback() {
		return func() {}
	}
	key, forget, err := core.CreateLocalKey()
	if err != nil {
		engine.Logger.Warn().Err(err).Msg("no local key; commands that change something need an API key")
		return func() {}
	}
	engine.Config.UseLocalKey(key)
	return forget
}
