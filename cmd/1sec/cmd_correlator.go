package main

// ---------------------------------------------------------------------------
// cmd_correlator.go — inspect the threat correlator state
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/activityhistory"
	"github.com/1sec-project/1sec/internal/core"
)

func cmdCorrelator(args []string) {
	if len(args) > 0 && args[0] == "timeline" {
		if err := runTimeline(args[1:], os.Stdin, os.Stdout); err != nil {
			errorf("%v", err)
		}
		return
	}
	if len(args) > 0 && args[0] == "history" {
		if err := activityhistory.Run(args[1:], os.Stdin, os.Stdout, time.Now); err != nil {
			errorf("%v", err)
		}
		return
	}
	fs := flag.NewFlagSet("correlator", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	hostVal := envHost(*host)
	portVal := envPort(*port)

	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, hostVal, portVal)
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := apiGet(base+"/api/v1/correlator", apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	if outFmt == FormatJSON {
		fmt.Println(string(body))
		return
	}

	renderCorrelationReport(os.Stdout, body, false)
}

// Use one view of optional fields for both terminal entry points. An older
// engine may omit per-source details, including the entire sources array.
func renderCorrelationReport(out io.Writer, body []byte, compact bool) {
	var snapshot struct {
		Distributed json.RawMessage            `json:"distributed_advisories"`
		Queue       json.RawMessage            `json:"source_queue_depth"`
		Expired     json.RawMessage            `json:"source_expired_on_arrival"`
		Drops       json.RawMessage            `json:"source_queue_drops"`
		Status      string                     `json:"status"`
		Active      *int64                     `json:"active_sources"`
		Window      *int64                     `json:"window_minutes"`
		Count       *int64                     `json:"chain_count"`
		Chains      []core.CorrelatorChainInfo `json:"chains"`
		Sources     []struct {
			IP       string         `json:"ip"`
			Alerts   *int64         `json:"alert_count"`
			Modules  map[string]int `json:"modules"`
			LastSeen string         `json:"last_seen"`
		} `json:"sources"`
	}
	fmt.Fprintln(out, "\n  THREAT CORRELATOR")
	if err := json.Unmarshal(body, &snapshot); err != nil {
		fmt.Fprintln(out, "  Correlation evidence unavailable.")
		return
	}
	if snapshot.Status == "not_started" {
		fmt.Fprintln(out, "  Correlator not started. Correlation evidence unavailable.")
		return
	}
	if snapshot.Status != "" && snapshot.Status != "running" {
		fmt.Fprintln(out, "  Correlation evidence unavailable.")
		return
	}
	fmt.Fprintf(out, "  %-20s %s chains, %s min window\n", "Config:", displayCount(snapshot.Count), displayCount(snapshot.Window))
	fmt.Fprintf(out, "  %-20s %s\n", "Active Sources:", displayCount(snapshot.Active))
	if len(snapshot.Distributed)+len(snapshot.Queue) > 0 {
		fmt.Fprintf(out, "  Multi-address advisories since startup  %s  (observation only)\n", correlationCount(snapshot.Distributed))
		if !compact {
			fmt.Fprintln(out, "  Review saved alert references offline with 1sec correlator timeline.")
		}
	}
	queueLossShown := renderRelationships(out, body)
	if queueLossShown {
		if len(snapshot.Queue) > 0 {
			fmt.Fprintf(out, "  IP queue  %s pending\n", correlationCount(snapshot.Queue))
		}
	} else if len(snapshot.Queue)+len(snapshot.Expired)+len(snapshot.Drops) > 0 {
		fmt.Fprintf(out, "  IP queue  %s pending | %s dropped | %s expired on arrival since startup\n", correlationCount(snapshot.Queue), correlationCount(snapshot.Drops), correlationCount(snapshot.Expired))
	}
	if !compact && len(snapshot.Chains) > 0 {
		fmt.Fprintln(out, "\n  Attack Chains:")
		for _, chain := range snapshot.Chains {
			if chain.Name == "" {
				fmt.Fprintln(out, "    Chain details unavailable.")
				continue
			}
			fmt.Fprintf(out, "    [%s] %s\n", monitorFit(chain.Severity, 24), monitorFit(chain.Name, 96))
			if chain.Description != "" {
				fmt.Fprintf(out, "      %s\n", monitorFit(chain.Description, 240))
			}
		}
	}
	if snapshot.Active == nil || *snapshot.Active < 0 || int64(len(snapshot.Sources)) != *snapshot.Active {
		fmt.Fprintln(out, "  Source window details unavailable.")
		return
	}
	if *snapshot.Active == 0 {
		fmt.Fprintln(out, "  No active IP correlation windows.")
		return
	}
	shown := len(snapshot.Sources)
	if compact {
		shown = min(5, shown)
	}
	table := NewTable(out, "IP", "ALERTS", "MODULES", "LAST SEEN")
	for _, src := range snapshot.Sources[:shown] {
		modules := "unknown"
		if src.Modules != nil {
			names := slices.Sorted(maps.Keys(src.Modules))
			modules = fmt.Sprintf("%d (%s)", len(names), monitorFit(truncateList(names, 3), 55))
		}
		ip, seen := monitorFit(src.IP, 48), monitorFit(src.LastSeen, 45)
		if ip == "" {
			ip = "unknown"
		}
		if seen == "" {
			seen = "unknown"
		}
		table.AddRow(ip, displayCount(src.Alerts), modules, seen)
	}
	table.Render()
	if shown < len(snapshot.Sources) {
		fmt.Fprintf(out, "  +%d more sources\n", len(snapshot.Sources)-shown)
	}
}

// Keep optional counters independent. Missing, invalid and null counts
// cannot be interpreted as a measured zero.
func correlationCount(raw json.RawMessage) string {
	n := relationshipCount(raw)
	if n == nil {
		return "unknown"
	}
	return fmt.Sprint(*n)
}

func truncateList(items []string, max int) string {
	if len(items) <= max {
		return joinStrings(items, ", ")
	}
	return joinStrings(items[:max], ", ") + fmt.Sprintf(" +%d", len(items)-max)
}

func joinStrings(items []string, sep string) string {
	result := ""
	for i, item := range items {
		if i > 0 {
			result += sep
		}
		result += item
	}
	return result
}
