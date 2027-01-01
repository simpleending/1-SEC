package main

// ---------------------------------------------------------------------------
// cmd_scan.go — submit a payload for on-demand analysis
// ---------------------------------------------------------------------------

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
)

func cmdScan(args []string) {
	if len(args) > 0 && args[0] == "wheelhouse" {
		if err := scanWheelhouse(args[1:], os.Stdout); err != nil {
			errorf("wheelhouse refused: %v", err)
		}
		return
	}
	if len(args) > 0 && args[0] == "model" {
		os.Exit(cmdScanModel(args[1:]))
	}
	if len(args) > 0 && args[0] == "dataset" {
		os.Exit(cmdScanDataset(args[1:]))
	}
	if scanLocal(args) {
		return
	}
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	module := fs.String("module", "external", "Module to attribute the event to")
	eventType := fs.String("type", "scan", "Event type")
	severity := fs.String("severity", "MEDIUM", "Event severity")
	inputFile := fs.String("input", "-", "Read payload from file (- for stdin)")
	wait := fs.Bool("wait", false, "Wait for analysis results after submission")
	waitTimeoutStr := fs.String("wait-timeout", "30s", "How long to wait for results")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output raw JSON response")
	timeoutStr := fs.String("timeout", "10s", "Request timeout")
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

	waitTimeout, err := time.ParseDuration(*waitTimeoutStr)
	if err != nil {
		errorf("invalid wait-timeout %q: %v", *waitTimeoutStr, err)
	}

	var reader io.Reader
	if *inputFile == "-" || *inputFile == "" {
		fi, err := os.Stdin.Stat()
		if err != nil {
			errorf("checking stdin: %v", err)
		}
		if (fi.Mode() & os.ModeCharDevice) != 0 {
			errorf("no input provided — pipe data via stdin or use --input <file>")
		}
		reader = os.Stdin
	} else {
		f, err := os.Open(*inputFile)
		if err != nil {
			errorf("opening input file %q: %v", *inputFile, err)
		}
		defer f.Close()
		reader = f
	}

	payload, err := io.ReadAll(reader)
	if err != nil {
		errorf("reading input: %v", err)
	}
	if len(payload) == 0 {
		errorf("empty payload — nothing to scan")
	}

	checkSeverity(*severity)

	event := scanEvent(payload, *module, *eventType, core.ParseSeverity(*severity))
	eventJSON, err := scanBody(event)
	if err != nil {
		errorf("%v", err)
	}

	base := apiBase(*configPath, hostVal, portVal)
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)
	body, err := apiPost(base+"/api/v1/events", eventJSON, apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		fmt.Println(string(body))
		return
	}

	eventID := fmt.Sprintf("%v", resp["event_id"])

	if !*wait {
		if outFmt == FormatJSON {
			fmt.Println(string(body))
			return
		}
		fmt.Fprintf(os.Stdout, "%s Event submitted — id=%s status=%s\n",
			green("✓"), eventID, resp["status"])
		return
	}

	// --wait mode: poll for alerts related to this event
	fmt.Fprintf(os.Stderr, "%s Event submitted (id=%s), waiting for analysis...\n", dim("▸"), eventID)

	deadline := time.Now().Add(waitTimeout)
	pollInterval := 500 * time.Millisecond
	var readErr error // why the alerts could not be read, if they never could
	answered := false

	for last := false; !last; {
		time.Sleep(pollInterval)
		last = !time.Now().Before(deadline)
		look := 1000
		if last {
			look = everyAlert // a flood can bury the result
		}

		alertBody, err := apiGet(fmt.Sprintf("%s/api/v1/alerts?limit=%d", base, look), apiKey, timeout)
		if err != nil {
			readErr = err
			continue
		}
		answered = true

		var alertResp map[string]interface{}
		if json.Unmarshal(alertBody, &alertResp) != nil {
			continue
		}

		alerts, _ := alertResp["alerts"].([]interface{})
		newAlerts := alertsFor(eventID, alerts)
		if len(newAlerts) > 0 {
			if outFmt == FormatJSON {
				data, _ := json.MarshalIndent(map[string]interface{}{
					"event_id": eventID,
					"alerts":   newAlerts,
					"total":    len(newAlerts),
				}, "", "  ")
				fmt.Println(string(data))
				return
			}

			fmt.Fprintf(os.Stdout, "\n%s Analysis complete — %d alert(s) generated:\n\n", green("✓"), len(newAlerts))
			for _, a := range newAlerts {
				alert := a.(map[string]interface{})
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
				fmt.Fprintf(os.Stdout, "  %s [%s] %s\n", sevColor("●"), sevColor(sev), alert["title"])
				if desc, ok := alert["description"]; ok && desc != "" {
					fmt.Fprintf(os.Stdout, "    %s\n", desc)
				}
			}
			fmt.Println()
			return
		}

		if pollInterval < 2*time.Second {
			pollInterval += 250 * time.Millisecond
		}
	}

	if !answered && readErr != nil {
		errorf("the event was sent, but its result is unknown: %v", readErr)
	}
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(map[string]interface{}{"event_id": eventID, "alerts": []interface{}{}, "total": 0}, "", "  ")
		fmt.Println(string(data))
		return
	}
	fmt.Fprintf(os.Stdout, "%s No alert within %s. That does not prove the payload is safe.\n",
		dim("▸"), waitTimeout)
}

// A local CI admission operation; it does not create an event or load the
// daemon, its credentials or any package code. Stdout is the successful path.
func scanWheelhouse(args []string, out io.Writer) error {
	f := flag.NewFlagSet("scan wheelhouse", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	lock := f.String("lock", "", "operator-approved wheel SHA-256 lock")
	input := f.String("input", "", "directory of uninstalled wheels")
	parent := f.String("staging-parent", "", "private trusted temporary-directory parent")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	dir, err := supplychain.StageLockedWheelhouse(*lock, *input, *parent)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, dir)
	return err
}

func scanEvent(payload []byte, module, kind string, severity core.Severity) *core.SecurityEvent {
	event := core.NewSecurityEvent(module, kind, severity, fmt.Sprintf("CLI scan submission (%d bytes)", len(payload)))
	event.Source, event.RawData, event.Details = "cli-scan", payload, scanDetails(payload)
	return event
}

// maxScanBody is what the engine accepts in one request.
const maxScanBody = 1 << 20

// scanBody writes the event. The text is in it twice for the text rules and
// once more as a file, which a long text can do without.
func scanBody(event *core.SecurityEvent) ([]byte, error) {
	for {
		var body bytes.Buffer
		encoder := json.NewEncoder(&body)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(event); err != nil {
			return nil, fmt.Errorf("preparing the event: %w", err)
		}
		if body.Len() <= maxScanBody {
			return body.Bytes(), nil
		}
		if event.RawData == nil || !utf8.Valid(event.RawData) {
			return nil, fmt.Errorf("the input is too large: it needs %d KB in a request, and the engine accepts %d KB. Scan it in parts of about 400 KB", body.Len()>>10, maxScanBody>>10)
		}
		event.RawData = nil
	}
}

// scanDetails gives the text to the web attack and AI prompt rules. Fields of a
// JSON object are read under their own names too.
func scanDetails(payload []byte) map[string]interface{} {
	text := strings.ToValidUTF8(string(payload), "\uFFFD")
	details := map[string]interface{}{"payload_size": len(payload), "payload": text, "prompt": text}
	var fields map[string]interface{}
	if json.Unmarshal(payload, &fields) == nil {
		for name, value := range fields {
			details[name] = value
		}
	}
	return details
}

// alertsFor picks the alerts that one submitted event caused.
func alertsFor(eventID string, alerts []interface{}) []interface{} {
	var found []interface{}
	for _, a := range alerts {
		alert, _ := a.(map[string]interface{})
		ids, _ := alert["event_ids"].([]interface{})
		metadata, _ := alert["metadata"].(map[string]interface{})
		if slices.Contains(ids, interface{}(eventID)) || metadata["parent_event_id"] == eventID {
			found = append(found, a)
		}
	}
	return found
}
