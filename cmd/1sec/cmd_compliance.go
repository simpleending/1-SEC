package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/compliance"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const complianceUsage = "usage: 1sec compliance --framework pci|hipaa|soc2|nist|iso27001 [--days 30] [--json]"

func cmdCompliance(args []string) {
	fs := flag.NewFlagSet("compliance", flag.ExitOnError)
	framework := fs.String("framework", "", "pci, hipaa, soc2, nist or iso27001")
	days := fs.Int("days", 30, "Count alerts of the last days (1 to 365)")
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
		if len(q.Modules)+len(q.Checks) == 0 {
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
