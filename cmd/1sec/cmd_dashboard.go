package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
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
	web := fs.Bool("web", false, "Print the optional local web dashboard URL")
	profileFlag := fs.String("profile", "", "Named profile to use")
	once := fs.Bool("once", false, "Print a single plain snapshot and exit")
	full := fs.Bool("full", false, "Include the extended operator report")
	plain := fs.Bool("plain", false, "Append plain text without terminal controls")
	fs.Parse(args)
	if fs.NArg() != 0 {
		errorf("unexpected dashboard argument, see 1sec help dashboard")
	}
	if *refresh <= 0 {
		errorf("dashboard refresh must be positive")
	}
	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	if *web {
		if *once || *full || *plain {
			errorf("--web prints a URL only. Use it without --once, --plain or --full")
		}
		fmt.Printf("Local dashboard: %s/ui/\nUse a local API key in the page. The engine must be running.\n", base)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	live := !*once && !*plain && isTTY(os.Stdout) && os.Getenv("TERM") != "dumb"
	options := monitorOptions{once: *once, full: *full, terminal: live, color: live && colorEnabled(), interval: *refresh}
	if err := watchMonitor(ctx, os.Stdout, monitorReader(base, resolveAPIKey(*apiKeyFlag, *configPath)), options); err != nil {
		errorf("%v", err)
	}
}

type monitorOptions struct {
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
	renderInputSummary(out, status)
	selectedEvidence(status, time.Now(), out)
	// Threat Correlator section
	corrBody, corrErr := fetch("/api/v1/correlator")
	if corrErr == nil {
		var corrResp map[string]interface{}
		if json.Unmarshal(corrBody, &corrResp) == nil {
			statusVal, _ := corrResp["status"].(string)
			if statusVal != "not_started" {
				var counts struct {
					Active *int64 `json:"active_sources"`
					Window *int64 `json:"window_minutes"`
					Chains *int64 `json:"chain_count"`
				}
				if json.Unmarshal(corrBody, &counts) != nil {
					counts.Active = nil
				}
				fmt.Fprintln(out)
				fmt.Fprintln(out, "  THREAT CORRELATOR")
				renderRelationships(out, corrBody)
				fmt.Fprintf(out, "  %-20s %s chains, %s min window\n", "Config:", displayCount(counts.Chains), displayCount(counts.Window))
				fmt.Fprintf(out, "  %-20s %s\n", "Active Sources:", displayCount(counts.Active))
				if counts.Active != nil && *counts.Active > 0 {
					if sources, ok := corrResp["sources"].([]interface{}); ok {
						shown := 5
						if len(sources) < shown {
							shown = len(sources)
						}
						for i := 0; i < shown; i++ {
							src, ok := sources[i].(map[string]interface{})
							if !ok {
								continue
							}
							ip := fmt.Sprintf("%v", src["ip"])
							alertCount := 0
							if a, ok := src["alert_count"].(float64); ok {
								alertCount = int(a)
							}
							modNames := []string{}
							if mods, ok := src["modules"].(map[string]interface{}); ok {
								for m := range mods {
									modNames = append(modNames, m)
								}
							}
							sort.Strings(modNames)
							modStr := strings.Join(modNames, ",")
							if len(modStr) > 30 {
								modStr = modStr[:27] + "..."
							}
							srcColor := yellow
							if len(modNames) >= 3 {
								srcColor = red
							}
							fmt.Fprintf(out, "  %s %-18s %d alerts  %s\n", srcColor(">"), ip, alertCount, dim(modStr))
						}
						if len(sources) > shown {
							fmt.Fprintf(out, "  %s +%d more sources\n", dim(">"), len(sources)-shown)
						}
					}
				}
			}
		}
	}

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

			if stats, ok := enforceResp["stats"].(map[string]interface{}); ok {
				if p, ok := stats["total_policies"].(float64); ok {
					fmt.Fprintf(out, "  %-20s %d\n", "Policies:", int(p))
				}
				if r, ok := stats["total_records"].(float64); ok && r > 0 {
					fmt.Fprintf(out, "  %-20s %d\n", "Actions:", int(r))
				}
				if byStatus, ok := stats["by_status"].(map[string]interface{}); ok && len(byStatus) > 0 {
					parts := make([]string, 0)
					for k, v := range byStatus {
						count, ok := v.(float64)
						if !ok {
							continue
						}
						switch k {
						case "SUCCESS":
							parts = append(parts, green(fmt.Sprintf("OK:%d", int(count))))
						case "FAILED":
							parts = append(parts, red(fmt.Sprintf("FAIL:%d", int(count))))
						case "DRY_RUN":
							parts = append(parts, yellow(fmt.Sprintf("DRY:%d", int(count))))
						case "COOLDOWN":
							parts = append(parts, dim(fmt.Sprintf("CD:%d", int(count))))
						case "SKIPPED":
							parts = append(parts, dim(fmt.Sprintf("SKIP:%d", int(count))))
						}
					}
					if len(parts) > 0 {
						sort.Strings(parts)
						fmt.Fprintf(out, "  %-20s %s\n", "Breakdown:", strings.Join(parts, "  "))
					}
				}
			}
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

	// Webhook dispatcher health
	webhookBody, webhookErr := fetch("/api/v1/enforce/webhooks/stats")
	if webhookErr == nil {
		var webhookResp map[string]interface{}
		if json.Unmarshal(webhookBody, &webhookResp) == nil {
			parts := make([]string, 0)
			if dl, ok := webhookResp["dead_letters"].(float64); ok && dl > 0 {
				parts = append(parts, red(fmt.Sprintf("dead:%d", int(dl))))
			}
			if oc, ok := webhookResp["open_circuits"].(float64); ok && oc > 0 {
				parts = append(parts, red(fmt.Sprintf("circuits:%d", int(oc))))
			}
			if qd, ok := webhookResp["queue_depth"].(float64); ok && qd > 0 {
				parts = append(parts, yellow(fmt.Sprintf("queued:%d", int(qd))))
			}
			if len(parts) > 0 {
				fmt.Fprintf(out, "  %-20s %s\n", "Webhooks:", strings.Join(parts, "  "))
			}
		}
	}

	// Enforcement history (recent actions)
	historyBody, historyErr := fetch("/api/v1/enforce/history?limit=5")
	if historyErr == nil {
		var historyResp map[string]interface{}
		if json.Unmarshal(historyBody, &historyResp) == nil {
			if records, ok := historyResp["records"].([]interface{}); ok && len(records) > 0 {
				fmt.Fprintf(out, "\n  %s\n", dim("Recent actions:"))
				shown := 5
				if len(records) < shown {
					shown = len(records)
				}
				for i := 0; i < shown; i++ {
					rec, ok := records[i].(map[string]interface{})
					if !ok {
						continue
					}
					action := fmt.Sprintf("%v", rec["action"])
					target := fmt.Sprintf("%v", rec["target"])
					recStatus := fmt.Sprintf("%v", rec["status"])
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
		}
	}

	// Metrics section
	metricsBody, metricsErr := fetch("/api/v1/metrics")

	if metricsErr == nil {
		bus, routing, top := dashboardTraffic(metricsBody)
		fmt.Fprintf(out, "\n  %s\n", bold("METRICS"))
		fmt.Fprintf(out, "  %-20s %s\n", "Bus:", bus)
		fmt.Fprintf(out, "  %-20s %s\n", "Routing:", routing)
		if top != "" {
			fmt.Fprintf(out, "  %-20s %s\n", "Top Events:", dim(top))
		}
	}

	// Archive section
	archiveBody, archiveErr := fetch("/api/v1/archive/status")
	if archiveErr == nil {
		var archive dashboardArchive
		if json.Unmarshal(archiveBody, &archive) == nil && archive.Enabled {
			fmt.Fprintf(out, "\n  %s\n", bold("ARCHIVE"))
			totals, health := archive.summary()
			fmt.Fprintf(out, "  %-20s %s\n", "Stored:", totals)
			fmt.Fprintf(out, "  %-20s %s\n", "Written:", health)
			if archive.File != "" {
				fmt.Fprintf(out, "  %-20s %s\n", "Current:", dim(archive.File))
			}
		}
	}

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
