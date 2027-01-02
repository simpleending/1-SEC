package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/compliance"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const complianceUsage = "usage: 1sec compliance --framework pci|hipaa|soc2|nist|iso27001 [--days 30] [--result FILE] [--json]"

func cmdCompliance(args []string) {
	fs := flag.NewFlagSet("compliance", flag.ExitOnError)
	framework := fs.String("framework", "", "pci, hipaa, soc2, nist or iso27001")
	days := fs.Int("days", 30, "Count alerts of the last days (1 to 365)")
	var results []string
	fs.Func("result", "A JSON result of 1sec check --files, --cluster or --github (can be repeated)", func(file string) error {
		results = append(results, file)
		return nil
	})
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	selected, ok := compliance.ByKey(strings.ToLower(*framework))
	if !ok {
		errorf("%s", complianceUsage)
	}
	if *days < 1 || *days > 365 {
		errorf("--days must be between 1 and 365")
	}
	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}
	if *jsonOut {
		*format = "json"
	}
	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))

	evidence, notes := engineEvidence(base, resolveAPIKey(*apiKeyFlag, *configPath), timeout)
	// The engine keeps at most max_store alerts. A full list may have lost older ones.
	if cfg, err := core.LoadConfig(*configPath); err == nil && evidence.Alerts != nil {
		kept := cfg.Alerts.MaxStore
		if kept <= 0 {
			kept = 10000
		}
		if len(evidence.Alerts) >= kept {
			notes = append(notes, "The alert list of the engine is full, so the alert counts can be too low.")
		}
	}
	saved, err := savedSettings(results)
	if err != nil {
		errorf("%v", err)
	}
	evidence.Settings = append(evidence.Settings, saved...)
	if len(evidence.Settings) == 0 {
		notes = append(notes, "No settings of AWS, clusters, files or GitHub were checked. That is unknown, not a pass. Use the sources aws_posture and cluster_posture of the engine, or --result with a saved result.")
	}
	if *days > 30 {
		notes = append(notes, "The engine keeps alerts for 30 days. Older alerts are not counted.")
	}
	if hostcheck.Supported(hostcheck.System().OS) {
		evidence.Host = hostcheck.Run(context.Background(), hostcheck.System())
		notes = append(notes, "Host checks describe the computer that runs this command, now.")
	} else {
		notes = append(notes, "There are no host checks for this system.")
	}

	until := time.Now().UTC()
	report := compliance.Build(selected, evidence, until.AddDate(0, 0, -*days), until)
	report.Notes = append(report.Notes, notes...)

	if parseFormat(*format) == FormatJSON {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			errorf("%v", err)
		}
		fmt.Println(string(data))
		return
	}
	renderCompliance(os.Stdout, report)
}

// engineEvidence asks the running engine. What it cannot say stays unknown.
func engineEvidence(base, apiKey string, timeout time.Duration) (compliance.Evidence, []string) {
	e := compliance.Evidence{}
	notes := []string{"Module data counts from the start of the running engine."}
	modules, err := engineModules(base, apiKey, timeout)
	if err != nil {
		return e, []string{fmt.Sprintf("Module states and alerts are unknown: %v", err)}
	}
	e.Modules = modules
	if e.Settings, err = engineSettings(base, apiKey, timeout); err != nil {
		notes = append(notes, fmt.Sprintf("The results about AWS and clusters are unknown: %v", err))
	}
	if e.Alerts, err = engineAlerts(base, apiKey, timeout); err != nil {
		notes = append(notes, fmt.Sprintf("Alert counts are unknown: %v", err))
	}
	return e, notes
}

func engineModules(base, apiKey string, timeout time.Duration) (map[string]compliance.Module, error) {
	body, err := apiGet(base+"/api/v1/modules", apiKey, timeout)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Modules []struct {
			Name     string              `json:"name"`
			Enabled  bool                `json:"enabled"`
			Activity core.ModuleActivity `json:"activity"`
		} `json:"modules"`
	}
	if json.Unmarshal(body, &reply) != nil || reply.Modules == nil {
		return nil, errors.New("the engine did not return its module list")
	}
	modules := map[string]compliance.Module{}
	for _, m := range reply.Modules {
		modules[m.Name] = compliance.Module{Enabled: m.Enabled, Activity: m.Activity.State, Events: m.Activity.Handled, LastEvent: m.Activity.LastEvent}
	}
	return modules, nil
}

// engineSettings reads what the sources aws_posture and cluster_posture found last.
func engineSettings(base, apiKey string, timeout time.Duration) ([]compliance.Settings, error) {
	body, err := apiGet(base+"/api/v1/status", apiKey, timeout)
	if err != nil {
		return nil, err
	}
	var reply struct {
		AWS      []collect.AWSPostureReport     `json:"aws_posture"`
		Clusters []collect.ClusterPostureReport `json:"cluster_posture"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return nil, errors.New("the engine gave an answer that is no status")
	}
	var all []compliance.Settings
	add := func(source, state string, at time.Time) *compliance.Settings {
		s := compliance.Settings{Source: source, At: at, Checks: map[string]string{}}
		if state != "current" && state != "partial" { // partial has its own unknown checks
			s.Stale = "the last look did not work or is overdue"
		}
		all = append(all, s)
		return &all[len(all)-1]
	}
	result := func(text string, accepted int) string {
		if text == compliance.SettingPass && accepted > 0 {
			return compliance.SettingAccepted
		}
		return text
	}
	for _, a := range reply.AWS {
		s := add("AWS account "+cmp.Or(a.Account, "unknown"), a.State, a.LastScan)
		for _, c := range a.Checks {
			s.Checks[c.Finding] = result(c.Result, c.Accepted)
		}
	}
	for _, k := range reply.Clusters {
		s := add("cluster "+k.Cluster, k.State, k.LastLook)
		for _, c := range k.Checks {
			s.Checks[c.Check] = result(c.Result, c.Accepted)
		}
	}
	return all, nil
}

// savedSettings reads results that were saved with --json.
func savedSettings(files []string) ([]compliance.Settings, error) {
	var all []compliance.Settings
	for _, name := range files {
		f, err := os.Open(name) // #nosec G304 -- the person names this file
		if err != nil {
			return nil, fmt.Errorf("opening the saved result: %w", err)
		}
		report, err := filecheck.ReadReport(f)
		_ = f.Close()
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s: %w", name, err)
		case report.NewOnly:
			return nil, fmt.Errorf("%s was made with --new-only, so it does not have everything", name)
		}
		all = append(all, compliance.FromReport(report, filepath.Base(name)))
	}
	return all, nil
}

func engineAlerts(base, apiKey string, timeout time.Duration) ([]compliance.Alert, error) {
	body, err := apiGet(fmt.Sprintf("%s/api/v1/alerts?limit=%d", base, everyAlert), apiKey, timeout)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Alerts []struct {
			Module    string    `json:"module"`
			Timestamp time.Time `json:"timestamp"`
			Metadata  struct {
				Checks any `json:"host_checks"`
			} `json:"metadata"`
		} `json:"alerts"`
	}
	if json.Unmarshal(body, &reply) != nil || reply.Alerts == nil {
		return nil, errors.New("the engine did not return its alert list")
	}
	alerts := make([]compliance.Alert, 0, len(reply.Alerts))
	for _, a := range reply.Alerts {
		alert := compliance.Alert{Module: a.Module, At: a.Timestamp}
		if list, ok := a.Metadata.Checks.([]any); ok && a.Module == hostcheck.AlertModule {
			for _, id := range list {
				if s, ok := id.(string); ok {
					alert.Checks = append(alert.Checks, s)
				}
			}
		}
		alerts = append(alerts, alert)
	}
	return alerts, nil
}

func renderCompliance(w io.Writer, r compliance.Report) {
	fmt.Fprintf(w, "%s\n", bold(r.Name))
	fmt.Fprintf(w, "%s\n", r.Notice)
	fmt.Fprintf(w, "Alerts from %s to %s (UTC).\n", r.Since.Format("2006-01-02"), r.Until.Format("2006-01-02"))
	for _, q := range r.Requirements {
		fmt.Fprintf(w, "\n%s  %s\n", bold(q.ID), q.About)
		if len(q.Modules) > 0 {
			parts := make([]string, len(q.Modules))
			for i, m := range q.Modules {
				state := strings.ReplaceAll(m.State, "_", " ")
				if m.State == "receiving_data" {
					state = fmt.Sprintf("%s, %d events", state, m.Events)
				}
				parts[i] = m.Name + " (" + state + ")"
			}
			fmt.Fprintf(w, "  Modules:     %s\n", strings.Join(parts, "; "))
		}
		if len(q.Checks) > 0 {
			s := hostcheck.Summarize(q.Checks)
			fmt.Fprintf(w, "  Host checks: %d pass, %d fail, %d unknown\n", s.Pass, s.Fail, s.Unknown)
			for _, c := range q.Checks {
				if c.Status != hostcheck.Pass {
					fmt.Fprintf(w, "    %-7s %s: %s\n", strings.ToUpper(c.Status), c.ID, oneLine(c.Detail))
				}
			}
		}
		for _, s := range q.Settings {
			when := "date unknown"
			if s.At != nil {
				when = s.At.UTC().Format("2006-01-02 15:04") + " UTC"
			}
			fmt.Fprintf(w, "  Settings:    %s, %s: %d pass, %d fail, %d unknown, %d accepted\n", oneLine(s.Source), when, s.Pass, s.Fail, s.Unknown, s.Accepted)
			if s.Stale != "" {
				fmt.Fprintf(w, "    No pass counts: %s\n", s.Stale)
			}
			if len(s.Failed) > 0 {
				fmt.Fprintf(w, "    FAIL    %s\n", strings.Join(s.Failed, ", "))
			}
		}
		if len(q.Topics) > 0 && len(q.Settings) == 0 {
			fmt.Fprintf(w, "  Settings:    no check was made (unknown)\n")
		}
		if len(q.Modules)+len(q.Checks)+len(q.Topics) == 0 {
			fmt.Fprintf(w, "  No host check on this system gives evidence for this.\n")
		}
		switch {
		case q.Alerts != nil:
			fmt.Fprintf(w, "  Alerts:      %d\n", *q.Alerts)
		case len(q.Modules) > 0:
			fmt.Fprintf(w, "  Alerts:      unknown\n")
		}
		if q.Limit != "" {
			fmt.Fprintf(w, "  Limit:       %s\n", q.Limit)
		}
	}
	fmt.Fprintf(w, "\n%s\n", bold("Not covered by 1-SEC"))
	for _, g := range r.NotCovered {
		fmt.Fprintf(w, "  %-14s %s\n", g.ID, g.About)
	}
	fmt.Fprintf(w, "  Every other requirement that is not listed above is not covered either.\n\n")
	for _, note := range r.Notes {
		fmt.Fprintf(w, "Note: %s\n", oneLine(note))
	}
}
