package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const protectHelp = `1sec protect [--profile agent|web|server] [--auth-log PATH] [--web-log PATH]
              [--config NEW-FILE] [--json]
              [--preset safe|balanced|strict|vps-agent]
              [--quarantine review|auto-high|auto-critical]

Preview a local plan. Without --config nothing is written. Only the named files
and standard Linux log locations are checked. No log contents are read.
Choose --auth-log auto or --web-log auto to include one unambiguous match.
Profiles choose advice. The safe preset is the default for every profile.
Other presets support file quarantine thresholds. Review is the default.
A new file starts with dry-run host responses. No engine is started.

For automatic decisions in a trusted gateway add all six settings:
  --operator NAME --source IP --target NAME --action NAME
  --expires RFC3339 --per-minute COUNT
Optional for dedicated workload identities only:
  --hold-name LABEL --hold-seconds 1..300 [--rate-denials 2..100]
An enrolled workload can be paused at the gateway. Auto-pause is off unless
rate denials are selected. One hold affects all grants for that operator.
The gateway must authenticate, check revocation and enforce /api/v1/access/check
before forwarding. This rule takes effect on startup even in host dry run.
Never give an agent the gateway write key. No host firewall changes.
`

type protectionPlan struct {
	Preset     string              `json:"preset"`
	Quarantine string              `json:"quarantine"`
	Profile    string              `json:"profile"`
	Candidates map[string][]string `json:"candidate_logs"`
	Selected   []string            `json:"selected_sources"`
	Scoped     bool                `json:"gateway_grant"`
	Written    bool                `json:"draft_written"`
	HostMode   string              `json:"host_response"`
	Steps      []string            `json:"next_steps"`
}

func availableLog(path string) bool {
	if !filepath.IsAbs(path) || !localDraftPath(path) || strings.ContainsAny(path, "\x00\r\n") {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == filepath.Clean(path)
}

func cmdProtect(args []string, w io.Writer) error {
	f := flag.NewFlagSet("protect", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	profile := f.String("profile", "server", "")
	preset := f.String("preset", core.PresetSafe, "")
	mode := f.String("quarantine", "", "")
	auth := f.String("auth-log", "", "")
	web := f.String("web-log", "", "")
	out := f.String("config", "", "")
	structured := f.Bool("json", false, "")
	operator := f.String("operator", "", "")
	source := f.String("source", "", "")
	target := f.String("target", "", "")
	action := f.String("action", "", "")
	expires := f.String("expires", "", "")
	limit := f.Int("per-minute", 0, "")
	label := f.String("hold-name", "", "")
	seconds := f.Int("hold-seconds", 0, "")
	denials := f.Int("rate-denials", 0, "")
	hold := false
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("invalid arguments, see 1sec protect --help")
	}
	switch *profile {
	case "agent", "web", "server":
	default:
		return errors.New("choose agent, web or server")
	}
	switch *preset {
	case core.PresetSafe, core.PresetBalanced, core.PresetStrict, core.PresetVPSAgent:
	default:
		return errors.New("choose safe, balanced, strict or vps-agent")
	}
	q := *mode
	if q == "" {
		q = "review"
		if *preset == core.PresetSafe {
			q = "off"
		}
	}
	p := protectionPlan{Preset: *preset, Quarantine: q, Profile: *profile, HostMode: "dry_run", Selected: []string{}, Candidates: map[string][]string{"auth": {}, "nginx": {}}}
	if runtime.GOOS == "linux" {
		for kind, paths := range map[string][]string{"auth": {"/var/log/auth.log", "/var/log/secure"}, "nginx": {"/var/log/nginx/access.log"}} {
			for _, path := range paths {
				if availableLog(path) {
					p.Candidates[kind] = append(p.Candidates[kind], path)
				}
			}
		}
	}
	// Use the same isolated starter as setup, with no ambient profile or secrets.
	data, err := rulesOnlyDraft(*preset, *mode)
	if err != nil {
		return err
	}
	cfg, err := decodeRulesOnlyConfig(data)
	if err != nil {
		return err
	}
	for _, src := range []struct{ kind, path string }{{"auth", *auth}, {"nginx", *web}} {
		if src.path == "" {
			continue
		}
		if src.path == "auto" {
			if len(p.Candidates[src.kind]) != 1 {
				return fmt.Errorf("choose an explicit %s log path", src.kind)
			}
			src.path = p.Candidates[src.kind][0]
		}
		if !availableLog(src.path) {
			return fmt.Errorf("%s needs an absolute local regular log file without links", src.kind)
		}
		if len(cfg.Collectors.Sources) > 0 {
			a, ea := os.Stat(cfg.Collectors.Sources[0].LogPath)
			b, eb := os.Stat(src.path)
			if ea != nil || eb != nil || os.SameFile(a, b) {
				return errors.New("choose distinct stable log files")
			}
		}
		cfg.Collectors.Enabled = true
		cfg.Collectors.Sources = append(cfg.Collectors.Sources, core.CollectorConfig{Type: src.kind, LogPath: filepath.Clean(src.path), Tag: "protect-" + src.kind})
		p.Selected = append(p.Selected, src.kind)
	}
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "hold-name", "hold-seconds", "rate-denials":
			p.Scoped = true
			hold = true
		case "operator", "source", "target", "action", "expires", "per-minute":
			p.Scoped = true
		}
	})
	if p.Scoped {
		until, err := time.Parse(time.RFC3339, *expires)
		if err != nil || !until.After(time.Now()) || *limit < 1 {
			return errors.New("provide a future RFC3339 expiry and a positive per-minute limit")
		}
		cfg.ManagementAccess = core.ManagementAccessConfig{RequireGrants: true, AllowedSources: []string{*source}, AllowedOperators: []string{*operator}, Grants: []core.OperationGrant{{Operator: *operator, Target: *target, Action: *action, Expires: until.UTC(), PerMinute: *limit}}}
		if hold {
			cfg.ManagementAccess.Holds = []core.GatewayHoldRule{{Name: *label, Operator: *operator, Seconds: *seconds, RateDenials: *denials}}
			p.Steps = append(p.Steps, fmt.Sprintf("Gateway hold for one dedicated identity, %d seconds. Automatic threshold %d rate denials in a rolling minute (0 disables). This affects new requests only and resets on restart.", *seconds, *denials))
		}
		if _, err := core.NewManagementAccessPolicy(cfg.ManagementAccess); err != nil {
			if hold {
				return errors.New("check grant and hold settings in 1sec protect --help")
			}
			return errors.New("provide one valid source, operator, target, action, expiry and per-minute limit")
		}
		p.Steps = append(p.Steps, "Connect a trusted gateway with its own protected engine credential. Deny on errors. Check a permitted request and a denied one before routing traffic.")
	}
	if len(p.Selected) == 0 {
		p.Steps = append(p.Steps, "No log reader selected. Choose an auth or NGINX log, or connect a trusted event producer.")
	}
	switch *profile {
	case "agent":
		p.Steps = append(p.Steps, "Bind each tool to an exact operation. Check the agent identity, grant and revocation at dispatch. Connect trusted process events before relying on containment.")
	case "web":
		p.Steps = append(p.Steps, "Confirm proxy ownership and request logging. An access log records a request after it reached the server.")
	case "server":
		p.Steps = append(p.Steps, "Verify an independent administrator recovery path and a recent backup restore test.")
	}
	p.Steps = append(p.Steps, "This draft contains no API keys. Set ONESEC_API_KEY via a protected service environment before startup. Without keys, reads can be open on loopback and writes are blocked.", "Validate the file with 1sec config --validate --config FILE. Review service permissions and overrides before 1sec up --config FILE.", "After startup, check 1sec dashboard --once --full against a new ordinary event. File readers start at the end. Preserve earlier logs separately.")
	if *out != "" {
		if len(p.Selected) == 0 && !p.Scoped {
			return errors.New("select a log or gateway grant before writing a protection draft")
		}
		data, err = marshalRulesOnlyConfig(cfg)
		if err != nil {
			return err
		}
		saved, err := decodeRulesOnlyConfig(data)
		if err != nil {
			return err
		}
		if _, errs := saved.Validate(); len(errs) > 0 || saved.Enforcement == nil || !saved.Enforcement.GetDryRun() || !saved.ServerHostIsLoopback() || saved.Modules["ai_analysis_engine"].Enabled || len(saved.Collectors.Sources) != len(p.Selected) || saved.ManagementAccess.RequireGrants != p.Scoped {
			return errors.New("could not validate protection draft")
		}
		if err = writeNewRulesOnlyConfig(*out, data); err != nil {
			return err
		}
		p.Written = true
	}
	if *structured {
		return json.NewEncoder(w).Encode(p)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "1-SEC / %s    Host actions in dry run    Service unchanged\n", p.Profile)
	fmt.Fprintf(&b, "  Preset: %s   File quarantine: %s (if host actions are enabled later)\n", p.Preset, p.Quarantine)
	for _, k := range []string{"auth", "nginx"} {
		fmt.Fprintf(&b, "  %s candidates: %v\n", k, p.Candidates[k])
	}
	fmt.Fprintf(&b, "  Selected readers: %v   Gateway grant: %t   Draft created: %t\n", p.Selected, p.Scoped, p.Written)
	if !p.Written {
		fmt.Fprintln(&b, "  Preview only. See 1sec protect --help to choose sources and a new file.")
	}
	for i, step := range p.Steps {
		fmt.Fprintf(&b, "%d. %s\n", i+1, step)
	}
	_, err = io.WriteString(w, b.String())
	return err
}
