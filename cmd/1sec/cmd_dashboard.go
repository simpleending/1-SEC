package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func cmdDashboard(args []string) {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	refresh := fs.Duration("refresh", 3*time.Second, "Interval between poll starts")
	web := fs.Bool("web", false, "Explain the retired browser option; no connection is made")
	profileFlag := fs.String("profile", "", "Named profile to use")
	once := fs.Bool("once", false, "Print a single plain snapshot and exit")
	full := fs.Bool("full", false, "Include the extended operator report")
	plain := fs.Bool("plain", false, "Append plain text without terminal controls")
	views := fs.Bool("views", false, "List local operator views")
	view := fs.String("view", "", "Open a named local operator view")
	filter := fs.String("filter", "", "Find a field or value in the named view")
	raw := fs.Bool("raw", false, "Print the full authorized view as JSON with --once")
	notify := fs.Bool("notify", false, "Notify in the foreground for new high/critical alerts")
	actionOpt := dashboardActionOptions{}
	fs.StringVar(&actionOpt.action, "action", "", "Apply one existing local engine operation")
	fs.StringVar(&actionOpt.target, "target", "", "Enrolled name or finding ID")
	fs.StringVar(&actionOpt.revision, "revision", "", "Current record revision")
	fs.StringVar(&actionOpt.value, "value", "", "New threshold or finding status")
	fs.StringVar(&actionOpt.reason, "reason", "", "Reason for an expiring finding review")
	fs.IntVar(&actionOpt.days, "days", 0, "Review duration in days")
	fs.BoolVar(&actionOpt.confirmed, "confirm", false, "Confirm this single local change")
	showExposure := fs.Bool("exposure", false, "Show local inventory and vendor advisory findings")
	opts := exposurePageOptions{}
	fs.StringVar(&opts.asset, "asset", "", "Filter exposure to one enrolled asset")
	fs.StringVar(&opts.status, "status", "", "Filter exposure finding status")
	fs.StringVar(&opts.query, "query", "", "Find a component or advisory")
	fs.StringVar(&opts.sort, "sort", "priority", "Sort exposure findings")
	fs.IntVar(&opts.limit, "limit", 5, "Exposure findings per page, 1 to 100")
	fs.IntVar(&opts.offset, "offset", 0, "Exposure result offset")
	windows := inputWindows{}
	fs.Func("expect-input", "Receipt age limit for a built-in module (repeatable)", windows.add)
	fs.Parse(args)
	if !*showExposure {
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "asset", "status", "query", "sort", "limit", "offset":
				errorf("--%s requires --exposure", f.Name)
			}
		})
	}
	if fs.NArg() != 0 {
		errorf("unexpected dashboard argument, see 1sec help dashboard")
	}
	if *refresh <= 0 {
		errorf("dashboard refresh must be positive")
	}
	var modes int
	for _, on := range []bool{*views, *web, *view != "", *showExposure, actionOpt.action != ""} {
		if on {
			modes++
		}
	}
	if modes > 0 && len(windows) > 0 {
		errorf("--expect-input belongs to the dashboard overview")
		return
	}
	if modes > 1 {
		errorf("choose only one dashboard mode; see 1sec help dashboard")
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "filter", "raw", "notify":
			if *view == "" {
				errorf("--%s requires --view", f.Name)
			}
		case "target", "revision", "value", "reason", "days", "confirm":
			if actionOpt.action == "" {
				errorf("--%s requires an explicit --action", f.Name)
			}
		case "once", "plain", "full", "refresh":
			if *web || *views || actionOpt.action != "" {
				errorf("--%s belongs to monitoring mode", f.Name)
			}
		}
	})
	if *web {
		fmt.Println("The engine no longer serves a browser dashboard. Run 1sec dashboard for local monitoring or 1sec dashboard --views for local controls. Paid fleet dashboard: https://1-sec.dev/dashboard. Do not enter a local engine credential there.")
		return
	}
	if *views {
		listOperatorViews(os.Stdout)
		return
	}
	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	live := !*once && !*plain && isTTY(os.Stdout) && os.Getenv("TERM") != "dumb"
	options := monitorOptions{windows: windows, once: *once, full: *full, terminal: live, color: live && colorEnabled(), interval: *refresh}
	read := monitorReader(base, resolveAPIKey(*apiKeyFlag, *configPath))
	if actionOpt.action != "" {
		if err := runDashboardAction(ctx, os.Stdout, base, resolveAPIKey(*apiKeyFlag, *configPath), actionOpt); err != nil {
			errorf("%v", err)
		}
		return
	}
	if *view != "" {
		if err := watchOperatorView(ctx, os.Stdout, monitorViewReader(base, resolveAPIKey(*apiKeyFlag, *configPath)), options, *view, *filter, *raw, *notify); err != nil {
			errorf("%v", err)
		}
		return
	}
	if *showExposure {
		if err := watchExposure(ctx, os.Stdout, read, options, opts); err != nil {
			errorf("%v", err)
		}
		return
	}
	if err := watchMonitor(ctx, os.Stdout, read, options); err != nil {
		errorf("%v", err)
	}
}

type monitorOptions struct {
	windows                     inputWindows
	once, full, terminal, color bool
	interval                    time.Duration
}

// One poll at a time. Schedule relative to the start, skipping elapsed
// ticks instead of immediately replaying an overdue refresh.
func watchMonitor(ctx context.Context, out io.Writer, read monitorRead, opt monitorOptions) error {
	var state monitorState
	if opt.terminal {
		if _, err := io.WriteString(out, "\x1b[?25l"); err != nil {
			return err
		}
		defer io.WriteString(out, "\x1b[0m\x1b[?25h\n")
	}
	for ctx.Err() == nil {
		started := time.Now()
		frame := pollMonitor(ctx, read, opt.full, &state)
		if ctx.Err() != nil {
			return nil
		}
		cols, rows := 0, 0
		if opt.terminal {
			cols, rows = consoleDimensions()
		}
		text := frame.render(cols, rows, opt)
		if _, err := io.WriteString(out, text); err != nil {
			return err
		}
		if opt.once {
			if frame.failure != "" {
				return fmt.Errorf("dashboard status unavailable")
			}
			return nil
		}
		delay := opt.interval - time.Since(started)
		if delay <= 0 {
			delay = opt.interval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

// formatBytes returns a human-readable byte size string.
func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func boolStatus(v interface{}) string {
	if b, ok := v.(bool); ok {
		if b {
			return green("connected")
		}
		return red("disconnected")
	}
	return dim(fmt.Sprintf("%v", v))
}

// The extended report shares status, metrics and approval reads with the overview.
func renderDashboardDetails(out io.Writer, status monitorStatus, fetch func(string) ([]byte, error)) {
	if len(status.Modules) > 0 {
		fmt.Fprintf(out, "  MODULES  %s enabled\n", status.moduleCount())
		for i, m := range status.Modules {
			marker := "?"
			if m.Enabled != nil {
				marker = "-"
				if *m.Enabled {
					marker = "+"
				}
			}
			fmt.Fprintf(out, "  %s %-22s", marker, monitorFit(m.Name, 22))
			if i%3 == 2 || i == len(status.Modules)-1 {
				fmt.Fprintln(out)
			}
		}
	}
	holdDetails(out, status.Holds)
	fileReaderStatus(status.FileReaders, out)
	renderSourceLedger(out, status.FileSources)
	renderInputSummary(out, status)
	selectedEvidence(status, time.Now(), out)
	// Threat Correlator section
	corrBody, corrErr := fetch("/api/v1/correlator")
	if corrErr != nil {
		corrBody = nil
	}
	renderCorrelationReport(out, corrBody, true)

	// Enforcement section
	enforceBody, enforceErr := fetch("/api/v1/enforce/status")
	if enforceErr == nil {
		var enforceResp map[string]interface{}
		if json.Unmarshal(enforceBody, &enforceResp) == nil {
			enabled, enabledOK := enforceResp["enabled"].(bool)
			dryRun, dryOK := enforceResp["dry_run"].(bool)

			fmt.Fprintln(out)
			fmt.Fprintf(out, "  %s\n", bold("ENFORCEMENT"))

			if !enabledOK || (enabled && !dryOK) {
				fmt.Fprintln(out, "  Status unknown")
			} else if enabled {
				if dryRun {
					fmt.Fprintf(out, "  %-20s %s\n", "Status:", yellow("DRY RUN"))
				} else {
					fmt.Fprintf(out, "  %-20s %s\n", "Status:", green("LIVE"))
				}
			} else {
				fmt.Fprintf(out, "  %-20s %s\n", "Status:", dim("disabled"))
			}

			if preset, ok := enforceResp["preset"].(string); ok && preset != "" {
				fmt.Fprintf(out, "  %-20s %s\n", "Preset:", preset)
			}

			stats, _ := enforceResp["stats"].(map[string]interface{})
			if p, ok := stats["total_policies"].(float64); ok {
				fmt.Fprintf(out, "  %-20s %d\n", "Policies:", int(p))
			}
			renderExecutorRecordCounts(out, stats)
		}
	}

	// Pending approvals section
	approvalsBody, approvalsErr := fetch("/api/v1/enforce/approvals/stats")
	if approvalsErr == nil {
		var approvalsResp map[string]interface{}
		if json.Unmarshal(approvalsBody, &approvalsResp) == nil {
			if enabled, _ := approvalsResp["enabled"].(bool); enabled {
				pendingCount := -1
				if p, ok := approvalsResp["pending_count"].(float64); ok {
					pendingCount = int(p)
				}
				if pendingCount > 0 {
					fmt.Fprintf(out, "  %-20s %s\n", "Approvals:", red(fmt.Sprintf("%d PENDING", pendingCount)))

					// Show pending approval details
					pendingBody, pendingErr := fetch("/api/v1/enforce/approvals/pending")
					if pendingErr == nil {
						var pendingResp map[string]interface{}
						if json.Unmarshal(pendingBody, &pendingResp) == nil {
							if items, ok := pendingResp["pending"].([]interface{}); ok {
								shown := 3
								if len(items) < shown {
									shown = len(items)
								}
								for i := 0; i < shown; i++ {
									item, ok := items[i].(map[string]interface{})
									if !ok {
										continue
									}
									action := fmt.Sprintf("%v", item["action"])
									target := fmt.Sprintf("%v", item["target"])
									module := fmt.Sprintf("%v", item["module"])
									if len(target) > 20 {
										target = target[:17] + "..."
									}
									fmt.Fprintf(out, "  %s %s %s %s\n", yellow(">"), action, target, dim(module))
								}
							}
						}
					}
				} else if pendingCount == 0 {
					fmt.Fprintf(out, "  %-20s %s\n", "Approvals:", dim("none pending"))
				}
			}
		}
	}

	// Use only the already-authorized local dispatcher snapshot. No receiver probe.
	webhookBody, webhookErr := fetch("/api/v1/enforce/webhooks/stats")
	renderDispatcherEvidence(out, webhookBody, webhookErr)

	// Enforcement history (recent actions)
	historyBody, historyErr := fetch("/api/v1/enforce/history?limit=5")
	var historyResp map[string]interface{}
	if historyErr != nil || json.Unmarshal(historyBody, &historyResp) != nil {
		historyResp = nil
	}
	if records, note := executorHistoryRows(historyResp); note != "" {
		fmt.Fprintf(out, "\n  %s\n", note)
	} else {
		fmt.Fprintln(out, "\n  Recent executor records:")
		fmt.Fprintf(out, "  %s\n", executorHistoryLimit)
		shown := 5
		if len(records) < shown {
			shown = len(records)
		}
		for i := 0; i < shown; i++ {
			rec, ok := records[i].(map[string]interface{})
			if !ok || rec == nil {
				fmt.Fprintln(out, "  Unreadable executor record; status unknown.")
				continue
			}
			action := fmt.Sprintf("%v", rec["action"])
			target := fmt.Sprintf("%v", rec["target"])
			recStatus := executorStatusLabel(rec["status"])
			if len(target) > 18 {
				target = target[:15] + "..."
			}
			sColor := dim
			switch recStatus {
			case "SUCCESS":
				sColor = green
			case "FAILED":
				sColor = red
			case "DRY_RUN":
				sColor = yellow
			}
			fmt.Fprintf(out, "  %s %-16s %-18s %s%s\n", sColor(">"), action, target, sColor(recStatus), rollbackHistoryNote(rec))
		}
	}

	// Metrics section
	metricsBody, metricsErr := fetch("/api/v1/metrics")

	if metricsErr == nil {
		bus, routing, top, overflow := dashboardTraffic(metricsBody)
		fmt.Fprintf(out, "\n  %s\n", bold("METRICS"))
		fmt.Fprintf(out, "  %-20s %s\n", "Bus:", bus)
		fmt.Fprintf(out, "  %-20s %s\n", "Routing:", routing)
		if top != "" {
			fmt.Fprintf(out, "  %-20s %s\n", "Top tracked event types (up to 5):", dim(top))
		}
		fmt.Fprintf(out, "  Events outside tracked type buckets: %s\n", overflow)
	}

	// Archive section
	archiveBody, archiveErr := fetch("/api/v1/archive/status")
	renderArchiveReportedState(out, archiveBody, archiveErr)

	// Threats section (IP reputation)
	threatsBody, threatsErr := fetch("/api/v1/threats")
	if threatsErr == nil {
		var threatsResp map[string]interface{}
		if json.Unmarshal(threatsBody, &threatsResp) == nil {
			totalThreats := 0
			if t, ok := threatsResp["total"].(float64); ok {
				totalThreats = int(t)
			}
			blockedCount := 0
			if b, ok := threatsResp["blocked_count"].(float64); ok {
				blockedCount = int(b)
			}
			if totalThreats > 0 {
				fmt.Fprintln(out)
				fmt.Fprintf(out, "  %s  %s\n", bold("THREATS"), dim(fmt.Sprintf("%d tracked, %d blocked", totalThreats, blockedCount)))

				if threats, ok := threatsResp["threats"].([]interface{}); ok {
					shown := 5
					if len(threats) < shown {
						shown = len(threats)
					}
					for i := 0; i < shown; i++ {
						threat, ok := threats[i].(map[string]interface{})
						if !ok {
							continue
						}
						ip := fmt.Sprintf("%v", threat["ip"])
						reason := fmt.Sprintf("%v", threat["reason"])
						blocked, _ := threat["blocked"].(bool)
						if len(reason) > 30 {
							reason = reason[:27] + "..."
						}
						marker := yellow(">")
						if blocked {
							marker = red("✗")
						}
						fmt.Fprintf(out, "  %s %-18s %s\n", marker, ip, dim(reason))
					}
					if totalThreats > 5 {
						fmt.Fprintf(out, "  %s +%d more\n", dim(">"), totalThreats-5)
					}
				}
			}
		}
	}

	// Escalation section
	escalationBody, escalationErr := fetch("/api/v1/escalation/status")
	if escalationErr == nil {
		var escalationResp map[string]interface{}
		if json.Unmarshal(escalationBody, &escalationResp) == nil {
			if enabled, ok := escalationResp["enabled"].(bool); ok && enabled {
				trackedCount := 0
				if t, ok := escalationResp["tracked_alerts"].(float64); ok {
					trackedCount = int(t)
				}
				if trackedCount > 0 {
					fmt.Fprintln(out)
					fmt.Fprintf(out, "  %s  %s\n", bold("ESCALATION"), yellow(fmt.Sprintf("%d alerts pending escalation", trackedCount)))

					if alerts, ok := escalationResp["alerts"].([]interface{}); ok {
						shown := 3
						if len(alerts) < shown {
							shown = len(alerts)
						}
						for i := 0; i < shown; i++ {
							a, ok := alerts[i].(map[string]interface{})
							if !ok {
								continue
							}
							alertID := fmt.Sprintf("%v", a["alert_id"])
							if len(alertID) > 12 {
								alertID = alertID[:12]
							}
							sev := fmt.Sprintf("%v", a["severity"])
							mod := fmt.Sprintf("%v", a["module"])
							esc := 0
							if e, ok := a["escalations"].(float64); ok {
								esc = int(e)
							}
							fmt.Fprintf(out, "  %s %s %s %s %s\n", yellow(">"), alertID, sev, dim(mod), dim(fmt.Sprintf("esc:%d", esc)))
						}
					}
				}
			}
		}
	}

}
