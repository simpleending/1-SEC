package main

// ---------------------------------------------------------------------------
// cmd_alerts.go — fetch/manage alerts from a running instance
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func cmdAlerts(args []string) {
	if len(args) > 0 {
		switch args[0] {
		case "ack", "acknowledge":
			cmdAlertsUpdateStatus(args[1:], "ACKNOWLEDGED")
			return
		case "resolve":
			cmdAlertsUpdateStatus(args[1:], "RESOLVED")
			return
		case "false-positive":
			cmdAlertsUpdateStatus(args[1:], "FALSE_POSITIVE")
			return
		case "get":
			cmdAlertsGet(args[1:])
			return
		case "explain":
			cmdAlertsExplain(args[1:])
			return
		case "delete":
			cmdAlertsDelete(args[1:])
			return
		case "clear":
			cmdAlertsClear(args[1:])
			return
		case "people":
			cmdAlertsRisk("people", args[1:])
			return
		case "computers":
			cmdAlertsRisk("computers", args[1:])
			return
		case "reviews":
			cmdAlertsReviews(args[1:])
			return
		case "ignore":
			cmdAlertsIgnore(args[1:])
			return
		case "exceptions":
			cmdAlertsExceptions(args[1:])
			return
		}
	}

	fs := flag.NewFlagSet("alerts", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	severity := fs.String("severity", "", "Minimum severity: INFO, LOW, MEDIUM, HIGH, CRITICAL")
	module := fs.String("module", "", "Filter by source module")
	statusFilter := fs.String("status", "", "Filter by status: OPEN, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE")
	limit := fs.Int("limit", 20, "Maximum alerts to fetch")
	format := fs.String("format", "table", "Output format: table, json, csv, sarif")
	jsonOut := fs.Bool("json", false, "Output raw JSON (shorthand for --format json)")
	group := fs.Bool("group", false, "Show repeats as one alert with a count (the table always does)")
	search := addSearchOptions(fs)
	ignored := fs.Bool("ignored", false, "Also show alerts that an exception keeps quiet (only the table hides them)")
	output := fs.String("output", "", "Write output to file")
	noClobber := fs.Bool("no-clobber", false, "Use a new file without replacing an existing report (requires --output)")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)
	if *noClobber && (*output == "" || *output == "-") {
		errorf("--no-clobber requires a named --output file")
	}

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
	*group = *group || outFmt == FormatTable
	// The engine cuts the list before this command filters it. Get everything,
	// or an open alert behind 20 closed ones would look like no alert at all.
	fetch := *limit
	if *group || *module != "" || *statusFilter != "" {
		fetch = everyAlert
	}
	url := fmt.Sprintf("%s/api/v1/alerts?limit=%d", base, fetch)
	checkSeverity(*severity)
	if *severity != "" {
		url += "&min_severity=" + strings.ToUpper(*severity)
	}

	filters, err := search.query()
	if err != nil {
		errorf("%v", err)
	}
	var body []byte
	if len(filters) > 0 {
		if *severity != "" {
			filters.Set("min_severity", strings.ToUpper(*severity))
		}
		rows, searched, err := searchPages(func(query string) ([]byte, error) {
			return apiGet(base+"/api/v1/alerts?"+query, apiKey, timeout)
		}, "alerts", filters, fetch, func(core.Searched) {})
		if err != nil {
			errorf("%v", err)
		}
		body, _ = json.Marshal(map[string]any{"alerts": rows, "total": len(rows), "searched": searched})
		defer func() {
			if outFmt == FormatTable {
				fmt.Fprintln(os.Stderr, searchNote(searched, "alerts"))
			}
		}()
	} else if body, err = apiGet(url, apiKey, timeout); err != nil {
		errorf("%v", err)
	}

	// Validate the reader response before opening a named report. An
	// unavailable or incompatible reader must not erase the last good file.
	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		errorf("alerts reader did not return a complete JSON object")
	}

	alerts, ok := resp["alerts"].([]interface{})
	if !ok {
		errorf("alerts reader response must contain an alerts array")
	}
	for i, row := range alerts {
		if _, ok := row.(map[string]interface{}); !ok {
			errorf("alerts reader returned an invalid record at index %d", i)
		}
	}
	if *module != "" || *statusFilter != "" {
		filtered := make([]interface{}, 0)
		for _, a := range alerts {
			alert := a.(map[string]interface{})
			if *module != "" && fmt.Sprintf("%v", alert["module"]) != *module {
				continue
			}
			if *statusFilter != "" && !strings.EqualFold(fmt.Sprintf("%v", alert["status"]), *statusFilter) {
				continue
			}
			filtered = append(filtered, a)
		}
		alerts = filtered
	}
	if outFmt == FormatTable && !*ignored {
		alerts, resp["kept_quiet"] = withoutExcepted(alerts)
	}
	if *group {
		resp["ungrouped_total"] = len(alerts)
		alerts = groupAlerts(alerts)
	}
	if len(alerts) > max(*limit, 0) && fetch != *limit {
		resp["not_shown"] = len(alerts) - max(*limit, 0)
		resp["not_shown_by_severity"] = severities(alerts[max(*limit, 0):])
		alerts = alerts[:max(*limit, 0)]
	}
	if fetch != *limit {
		resp["alerts"] = alerts
		resp["total"] = len(alerts)
	}

	if err := deliverAlertReport(*output, *noClobber, func(w io.Writer) {
		renderAlertReport(w, outFmt, resp, alerts)
	}); err != nil {
		errorf("writing alert report: %v", err)
	}
}

func renderAlertReport(w io.Writer, outFmt OutputFormat, resp map[string]interface{}, alerts []interface{}) {
	switch outFmt {
	case FormatJSON:
		data, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	case FormatSARIF:
		writeSARIF(w, alerts, version)
		return
	case FormatCSV:
		headers := []string{"id", "severity", "status", "module", "type", "title", "timestamp"}
		rows := make([][]string, 0, len(alerts))
		for _, a := range alerts {
			alert := a.(map[string]interface{})
			rows = append(rows, []string{
				fmt.Sprintf("%v", alert["id"]),
				fmt.Sprintf("%v", alert["severity"]),
				fmt.Sprintf("%v", alert["status"]),
				fmt.Sprintf("%v", alert["module"]),
				fmt.Sprintf("%v", alert["type"]),
				fmt.Sprintf("%v", alert["title"]),
				fmt.Sprintf("%v", alert["timestamp"]),
			})
		}
		writeCSV(w, headers, rows)
		return
	}

	// Table (default)
	if n, ok := resp["kept_quiet"].(int); ok && n > 0 {
		defer fmt.Fprintf(w, "%d alerts are not shown, because an exception keeps them quiet. To see them: --ignored\n", n)
	}
	if len(alerts) == 0 {
		fmt.Fprintf(w, "%s No alerts found.\n", dim("▸"))
		return
	}

	total := len(alerts)
	if n, ok := resp["ungrouped_total"].(int); ok {
		total = n
	}
	fmt.Fprintf(w, "%s Alerts (%d)\n\n", bold("🔔"), total)

	tbl := NewTable(w, "SEVERITY", "STATUS", "MODULE", "TYPE", "TITLE", "ID")
	repeated := false
	for _, a := range alerts {
		alert := a.(map[string]interface{})
		title := fmt.Sprintf("%v", alert["title"])
		if n, ok := alert["repeats"].(int); ok && n > 1 {
			title, repeated = fmt.Sprintf("%s (%d times)", title, n), true
		}
		tbl.AddRow(
			fmt.Sprintf("%v", alert["severity"]),
			fmt.Sprintf("%v", alert["status"]),
			fmt.Sprintf("%v", alert["module"]),
			fmt.Sprintf("%v", alert["type"]),
			title,
			fmt.Sprintf("%v", alert["id"]),
		)
	}
	tbl.Render()
	fmt.Fprintln(w)
	if repeated {
		fmt.Fprintf(w, "A row with a count stands for repeats of one alert. To handle all of them: 1sec alerts resolve ID --same\n")
	}
	if n, ok := resp["not_shown"].(int); ok {
		count, _ := resp["not_shown_by_severity"].(map[string]int)
		fmt.Fprintf(w, "%d more rows are not shown%s. To see them: --limit %d\n", n, seriousOnes(count), n+len(alerts))
	}
}

// Some output formatters deliberately ignore io.Writer errors. Keep the
// first failure (including a short write) so a formatter cannot report success.
type alertReportWriter struct {
	dst io.Writer
	err error
}

func (w *alertReportWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.dst.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

func deliverAlertReport(path string, noClobber bool, render func(io.Writer)) error {
	if path == "" || path == "-" {
		w := &alertReportWriter{dst: os.Stdout}
		render(w)
		return w.err
	}
	if !noClobber {
		// Preserve existing --output behavior and permissions. If the device
		// fails after truncation the report can be partial; tell the operator.
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		w := &alertReportWriter{dst: f}
		render(w)
		if w.err == nil {
			info, err := f.Stat()
			if err != nil {
				w.err = err
			} else if info.Mode().IsRegular() {
				w.err = f.Sync()
			}
		}
		if err := errors.Join(w.err, f.Close()); err != nil {
			return fmt.Errorf("output may be incomplete: %w", err)
		}
		return nil
	}

	// Create the complete report in the destination directory first. An
	// exclusive same-filesystem link never replaces a prior report or link.
	// Refuse if the filesystem cannot perform that operation.
	staged, err := os.CreateTemp(filepath.Dir(path), ".1sec-alert-report-*")
	if err != nil {
		return err
	}
	w := &alertReportWriter{dst: staged}
	render(w)
	if w.err == nil {
		w.err = staged.Sync()
	}
	if err = errors.Join(w.err, staged.Close()); err == nil {
		err = os.Link(staged.Name(), path)
	}
	if cleanup := os.Remove(staged.Name()); cleanup != nil {
		return errors.Join(err, fmt.Errorf("could not remove alert report staging file: %w", cleanup))
	}
	return err
}

func cmdAlertsUpdateStatus(args []string, status string) {
	fs := flag.NewFlagSet("alerts-status", flag.ExitOnError)
	note := fs.String("note", "", "Why, saved with the review (needs alerts.review_dir)")
	same := fs.Bool("same", false, "Also change the repeats of this alert: same finding, address and status")
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	remaining := fs.Args()
	if len(remaining) == 0 {
		errorf("alert ID required — usage: 1sec alerts %s <alert-id>", strings.ToLower(status))
	}
	alertID := remaining[0]

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, envHost(*host), envPort(*port))
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	change := map[string]string{"status": status}
	if *note != "" {
		change["note"] = *note
	}
	payload, _ := json.Marshal(change)
	var others []string
	if *same { // before the change, because the status is part of what is the same
		var list struct {
			Alerts []any `json:"alerts"`
		}
		all, err := apiGet(fmt.Sprintf("%s/api/v1/alerts?limit=%d", base, everyAlert), apiKey, timeout)
		if err == nil {
			err = json.Unmarshal(all, &list)
		}
		if err == nil {
			others, err = sameAlerts(list.Alerts, alertID)
		}
		if err != nil {
			errorf("%v", err)
		}
	}
	body, err := apiPatch(fmt.Sprintf("%s/api/v1/alerts/%s", base, alertID), payload, apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}
	if done, err := updateAlerts(os.Stderr, others, func(id string) error {
		_, err := apiPatch(fmt.Sprintf("%s/api/v1/alerts/%s", base, id), payload, apiKey, timeout)
		return err
	}); err != nil {
		errorf("%d of %d alerts are marked as %s, then: %v", done+1, len(others)+1, status, err)
	} else if done > 0 {
		fmt.Fprintf(os.Stderr, "%s %d repeats marked as %s too\n", green("✓"), done, status)
	}

	if *jsonOut {
		fmt.Println(string(body))
		return
	}

	fmt.Fprintf(os.Stdout, "%s Alert %s marked as %s\n", green("✓"), alertID, status)
	if status == "FALSE_POSITIVE" {
		offerException(os.Stdout, base, apiKey, alertID, timeout)
	}
}

func cmdAlertsReviews(args []string) {
	fs := flag.NewFlagSet("alerts-reviews", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	limit := fs.Int("limit", 20, "Maximum reviews to show")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	body, err := apiGet(fmt.Sprintf("%s/api/v1/alerts/reviews?limit=%d", base, *limit), resolveAPIKey(*apiKeyFlag, *configPath), *timeout)
	if err != nil {
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if err := renderAlertReviews(os.Stdout, body); err != nil {
		errorf("%v", err)
	}
}

func renderAlertReviews(w io.Writer, body []byte) error {
	var reply struct {
		Enabled   *bool              `json:"enabled"`
		Available *bool              `json:"available"` // absent on older engines
		Reviews   []core.AlertReview `json:"reviews"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || reply.Enabled == nil {
		return errors.New("the engine did not return a review list")
	}
	if !*reply.Enabled {
		fmt.Fprintln(w, "Alert reviews are not saved. Set alerts.review_dir to keep them.")
		return nil
	}
	if reply.Available != nil && !*reply.Available {
		fmt.Fprintln(w, "The review file cannot be used, so new reviews are refused and older ones may be missing here. The engine log names the reason.")
	} else if len(reply.Reviews) == 0 {
		fmt.Fprintln(w, "No alert has been reviewed yet.")
	}
	for _, r := range reply.Reviews {
		who := fmt.Sprintf("%q", r.Reviewer)
		if r.ReviewerKind == "shared_key" {
			who = "a shared key (person unknown)"
		}
		fmt.Fprintf(w, "%s  %q  %q  %q  by %s\n", r.At.Local().Format("2006-01-02 15:04:05"), r.Verdict, r.AlertID, r.Type, who)
		if r.Note != "" {
			fmt.Fprintf(w, "    note: %q\n", r.Note)
		}
	}
	return nil
}

func cmdAlertsGet(args []string) {
	fs := flag.NewFlagSet("alerts-get", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	if *jsonOut {
		*format = "json"
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		errorf("alert ID required — usage: 1sec alerts get <alert-id>")
	}
	alertID := remaining[0]

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, envHost(*host), envPort(*port))
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := apiGet(fmt.Sprintf("%s/api/v1/alerts/%s", base, alertID), apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		fmt.Println(string(body))
		return
	}

	var alert map[string]interface{}
	if err := json.Unmarshal(body, &alert); err != nil {
		errorf("parsing response: %v", err)
	}

	sev := fmt.Sprintf("%v", alert["severity"])
	sevColor := dim
	switch sev {
	case "CRITICAL", "HIGH":
		sevColor = red
	case "MEDIUM":
		sevColor = yellow
	case "LOW":
		sevColor = cyan
	}

	fmt.Printf("%s Alert Detail\n\n", bold("🔔"))
	fmt.Printf("  %-16s %s\n", "ID:", alert["id"])
	fmt.Printf("  %-16s %s\n", "Title:", alert["title"])
	fmt.Printf("  %-16s %s\n", "Severity:", sevColor(sev))
	fmt.Printf("  %-16s %v\n", "Status:", alert["status"])
	fmt.Printf("  %-16s %v\n", "Module:", alert["module"])
	fmt.Printf("  %-16s %v\n", "Type:", alert["type"])
	fmt.Printf("  %-16s %v\n", "Timestamp:", alert["timestamp"])
	if id := alertField(alert, "excepted_by"); id != "" {
		fmt.Printf("  %-16s %s\n", "Kept quiet by:", id)
	}
	if desc, ok := alert["description"]; ok && desc != "" && desc != nil {
		fmt.Printf("  %-16s %v\n", "Description:", desc)
	}
	if mits, ok := alert["mitigations"].([]interface{}); ok && len(mits) > 0 {
		fmt.Printf("  %-16s\n", "Mitigations:")
		for _, m := range mits {
			fmt.Printf("    - %v\n", m)
		}
	}
	fmt.Println()
}

func cmdAlertsClear(args []string) {
	fs := flag.NewFlagSet("alerts-clear", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, envHost(*host), envPort(*port))
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := apiPost(base+"/api/v1/alerts/clear", []byte("{}"), apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		fmt.Fprintf(os.Stdout, "%s Alerts cleared.\n", green("✓"))
		return
	}

	fmt.Fprintf(os.Stdout, "%s Cleared %v alert(s).\n", green("✓"), resp["cleared"])
}

func cmdAlertsDelete(args []string) {
	fs := flag.NewFlagSet("alerts-delete", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	remaining := fs.Args()
	if len(remaining) == 0 {
		errorf("alert ID required — usage: 1sec alerts delete <alert-id>")
	}
	alertID := remaining[0]

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, envHost(*host), envPort(*port))
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := apiDelete(fmt.Sprintf("%s/api/v1/alerts/%s", base, alertID), apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	if *jsonOut {
		fmt.Println(string(body))
		return
	}

	fmt.Fprintf(os.Stdout, "%s Alert %s deleted.\n", green("✓"), alertID)
}
