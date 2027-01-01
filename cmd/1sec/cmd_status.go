package main

// ---------------------------------------------------------------------------
// cmd_status.go — fetch status from a running instance
// ---------------------------------------------------------------------------

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/reportfile"
)

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	format := fs.String("format", "table", "Output format: table, json, csv")
	jsonOut := fs.Bool("json", false, "Output raw JSON (shorthand for --format json)")
	output := fs.String("output", "", "Write output to file (new file only with --inputs-stdin)")
	timeoutStr := fs.String("timeout", "5s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	inputs := fs.Bool("inputs", false, "Summarize selected inputs for each built-in module")
	stdin := fs.Bool("inputs-stdin", false, "Read a status snapshot, labeled array or fleet manifest from stdin, offline")
	byModule := fs.Bool("by-module", false, "Offline counts by module without labels or timestamps (requires --inputs-stdin)")
	windows := inputWindows{}
	fs.Func("expect-input", "Receipt age limit, e.g. api_fortress=5m (repeatable)", windows.add)
	parseFlags(fs, args)
	if *byModule && !*stdin {
		errorf("--by-module requires --inputs-stdin")
		return
	}
	reporting := *inputs || *stdin || len(windows) > 0
	if *jsonOut {
		*format = "json"
	}
	if reporting {
		normalized, err := inputFormat(*format)
		if err != nil {
			errorf("%v", err)
			return
		}
		*format = normalized
	} else if normalized, _ := inputFormat(*format); normalized == "html" {
		errorf("HTML requires --inputs or --inputs-stdin")
		return
	}
	if *stdin {
		if err := offlineInputFlags(fs); err != nil {
			errorf("%v", err)
			return
		}
		emitInputReport(os.Stdin, windows, *format, *output, *stdin, *byModule)
		return
	}

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	hostVal := envHost(*host)
	portVal := envPort(*port)

	outFmt := parseFormat(*format)

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, hostVal, portVal)
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := readOperatorStatus(base+"/api/v1/status", apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	if reporting {
		emitInputReport(bytes.NewReader(body), windows, *format, *output, *stdin, *byModule)
		return
	}
	status, modules, err := parseStatusResponse(body)
	if err != nil {
		errorf("invalid status response: %v", err)
	}

	w, cleanup := outputWriter(*output)
	defer cleanup()

	if outFmt == FormatJSON {
		fmt.Fprintln(w, string(body))
		return
	}

	if outFmt == FormatCSV {
		headers := []string{"field", "value"}
		rows := [][]string{
			{"version", fmt.Sprintf("%v", status["version"])},
			{"status", fmt.Sprintf("%v", status["status"])},
			{"bus_connected", fmt.Sprintf("%v", status["bus_connected"])},
			{"modules_total", fmt.Sprintf("%v", status["modules_total"])},
			{"alerts_total", fmt.Sprintf("%v", status["alerts_total"])},
			{"timestamp", fmt.Sprintf("%v", status["timestamp"])},
		}
		if re, ok := status["rust_engine"].(string); ok {
			rows = append(rows, []string{"rust_engine", re})
		}
		writeCSV(w, headers, rows)
		return
	}

	// Table (default)
	fmt.Fprintf(w, "%s 1SEC Status\n\n", bold("●"))
	fmt.Fprintf(w, "  %-18s %s\n", "Version:", green(fmt.Sprintf("%v", status["version"])))
	state := status["status"].(string)
	if state == "running" {
		state = green(state)
	} else {
		state = yellow(state)
	}
	fmt.Fprintf(w, "  %-18s %s\n", "Status:", state)
	fmt.Fprintf(w, "  %-18s %v\n", "Bus Connected:", status["bus_connected"])
	fmt.Fprintf(w, "  %-18s %v\n", "Modules Registered:", status["modules_total"])
	fmt.Fprintf(w, "  %-18s %v\n", "Total Alerts:", status["alerts_total"])
	if people, ok := status["people_high_risk"].(float64); ok && people > 0 {
		fmt.Fprintf(w, "  %-18s %v with a high score; see 1sec alerts people\n", "People to Review:", people)
	}
	if computers, ok := status["computers_high_risk"].(float64); ok && computers > 0 {
		fmt.Fprintf(w, "  %-18s %v with a high score; see 1sec alerts computers\n", "To Check:", computers)
	}
	if line := incidentStatusLine(status); line != "" {
		fmt.Fprintf(w, "  %-18s %s\n", "Incidents:", line)
	}
	if line := exceptionStatusLine(status); line != "" {
		fmt.Fprintf(w, "  %-18s %s\n", "Alert exceptions:", line)
	}
	if line := sourceWatchLine(status); line != "" {
		fmt.Fprintf(w, "  %-18s %s\n", "Log sources:", line)
	}
	if line := aliveLine(status); line != "" {
		fmt.Fprintf(w, "  %-18s %s\n", "Alive call:", line)
	}
	if status["last_stop_unclean"] == true {
		fmt.Fprintf(w, "  %-18s %s\n", "Last stop:", yellow("not clean, see: 1sec alerts --module engine"))
	}
	re, _ := status["rust_engine"].(string)
	reDisplay := rustComponentStatusLabel(re)
	switch re {
	case "running":
		reDisplay = green(reDisplay)
	case "disabled":
		reDisplay = dim(reDisplay)
	default:
		reDisplay = yellow(reDisplay)
	}
	fmt.Fprintf(w, "  %-18s %s\n", "Optional Rust:", reDisplay)
	cloud, _ := status["cloud"].(string)
	fmt.Fprintf(w, "  %-18s %s\n", "Cloud reporting:", statusCloudConfigurationLabel(cloud))

	// Enforcement status
	if enforce, ok := status["enforcement"].(map[string]interface{}); ok {
		enabled, _ := enforce["enabled"].(bool)
		dryRun, _ := enforce["dry_run"].(bool)
		preset, _ := enforce["preset"].(string)
		if enabled {
			mode := green("live")
			if dryRun {
				mode = yellow("dry-run")
			}
			presetStr := ""
			if preset != "" {
				presetStr = fmt.Sprintf(" (%s)", preset)
			}
			fmt.Fprintf(w, "  %-18s %s%s\n", "Enforcement:", mode, dim(presetStr))
		} else {
			fmt.Fprintf(w, "  %-18s %s\n", "Enforcement:", dim("disabled"))
		}
		if raw, err := json.Marshal(enforce["blocking"]); err == nil && enforce["blocking"] != nil {
			var blocking core.BlockingState
			if json.Unmarshal(raw, &blocking) == nil {
				label, _ := blockingText(&blocking, &enabled, &dryRun, 0)
				fmt.Fprintf(w, "  %-18s %s\n", "Blocking:", label)
			}
		}
	}

	writeWebDoor(w, status)
	fmt.Fprintf(w, "  %-18s %v\n", "Timestamp:", status["timestamp"])

	writeStatusDelivery(w, status)
	writeWindowsLogs(w, status)
	if len(modules) > 0 {
		fmt.Fprintf(w, "\n  %s\n", bold("Modules:"))
		for _, mod := range modules {
			marker := dim("?")
			if enabled, ok := mod["enabled"].(bool); ok {
				if enabled {
					marker = green("✓")
				} else {
					marker = red("✗")
				}
			}
			fmt.Fprintf(w, "    %s %-24s %s\n", marker, mod["name"], dim(fmt.Sprintf("%v", mod["description"])))
		}
		fmt.Fprintln(w)
		writeStatusHandlers(w, modules)
	}
	fmt.Fprintln(w)
}

// The wire field is based on local configuration, not a receipt from Fleet.
func statusCloudConfigurationLabel(state string) string {
	switch state {
	case "reporting":
		return "configured locally; delivery not verified"
	case "disabled":
		return "not enabled or incomplete locally"
	default:
		return "unknown"
	}
}

func offlineInputFlags(fs *flag.FlagSet) error {
	var conflict error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "host", "port", "config", "api-key", "profile", "timeout":
			conflict = fmt.Errorf("--inputs-stdin cannot be combined with --%s", f.Name)
		}
	})
	return conflict
}

func emitInputReport(src io.Reader, windows inputWindows, format, path string, offline, byModule bool) {
	report, err := readInputReport(src, windows)
	if err != nil {
		errorf("%v", err)
		return
	}
	if offline {
		err = reportfile.WriteNew(path, os.Stdout, func(w io.Writer) error {
			if byModule {
				return writeModuleCounts(w, report, format)
			}
			return writeInputReport(w, report, format)
		})
	} else {
		// Preserve the existing output behavior for connected status.
		w, cleanup := outputWriter(path)
		err = writeInputReport(w, report, format)
		cleanup()
	}
	if err != nil {
		errorf("writing input report: %v", err)
	}
}

// A normal reply lists sixteen built-in modules. Allow room for future
// metadata, while bounding the decoded HTTP entity before parsing or output.
const operatorStatusLimit = 256 << 10

func readOperatorStatus(endpoint, apiKey string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("creating status request: %w", err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := core.NewAuthenticatedHTTPClient(timeout).Do(req)
	if err != nil {
		return nil, cannotConnect(endpoint, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("authentication failed (HTTP %d) - provide --api-key or set ONESEC_API_KEY", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("status API returned HTTP %d", resp.StatusCode)
	}
	body, err := core.ReadBoundedResponse(resp.Body, operatorStatusLimit)
	if err != nil {
		return nil, fmt.Errorf("reading status response: %w", err)
	}
	return body, nil
}

// Validate the fields interpreted by this CLI before choosing any output
// destination. Raw JSON keeps additional fields and the original encoding.
func parseStatusResponse(body []byte) (map[string]interface{}, []map[string]interface{}, error) {
	var status map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if !json.Valid(body) || dec.Decode(&status) != nil || status == nil {
		return nil, nil, fmt.Errorf("expected a JSON object")
	}
	for _, field := range []string{"version", "status"} {
		if value, ok := status[field].(string); !ok || value == "" {
			return nil, nil, fmt.Errorf("missing or invalid %s", field)
		}
	}
	if _, ok := status["bus_connected"].(bool); !ok {
		return nil, nil, fmt.Errorf("missing or invalid bus_connected")
	}
	for _, field := range []string{"modules_total", "alerts_total", "uptime_secs"} {
		value, present := status[field]
		if field == "uptime_secs" && !present {
			continue
		}
		if _, ok := statusNonnegativeInt(value); !ok {
			return nil, nil, fmt.Errorf("missing or invalid %s", field)
		}
	}
	stamp, _ := status["timestamp"].(string)
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
		return nil, nil, fmt.Errorf("missing or invalid timestamp")
	}
	for _, field := range []string{"rust_engine", "cloud"} {
		if value, present := status[field]; present {
			if name, ok := value.(string); !ok || name == "" {
				return nil, nil, fmt.Errorf("invalid %s", field)
			}
		}
	}
	if value, present := status["enforcement"]; present {
		enforcement, ok := value.(map[string]interface{})
		if !ok {
			return nil, nil, fmt.Errorf("invalid enforcement summary")
		}
		for _, field := range []string{"enabled", "dry_run"} {
			if _, ok := enforcement[field].(bool); !ok {
				return nil, nil, fmt.Errorf("missing or invalid enforcement.%s", field)
			}
		}
		if preset, present := enforcement["preset"]; present {
			if _, ok := preset.(string); !ok {
				return nil, nil, fmt.Errorf("invalid enforcement.preset")
			}
		}
	}

	var modules []map[string]interface{}
	if value, present := status["modules"]; present {
		list, ok := value.([]interface{})
		total, _ := statusNonnegativeInt(status["modules_total"])
		if !ok || int64(len(list)) != total {
			return nil, nil, fmt.Errorf("invalid modules list")
		}
		for _, entry := range list {
			mod, ok := entry.(map[string]interface{})
			if !ok {
				return nil, nil, fmt.Errorf("invalid module entry")
			}
			name, nameOK := mod["name"].(string)
			_, enabledOK := mod["enabled"].(bool)
			_, descriptionOK := mod["description"].(string)
			if !nameOK || name == "" || !enabledOK || !descriptionOK {
				return nil, nil, fmt.Errorf("invalid module details")
			}
			modules = append(modules, mod)
		}
	}
	return status, modules, nil
}

func statusNonnegativeInt(value interface{}) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	count, err := number.Int64()
	return count, err == nil && count >= 0
}
