package main

// ---------------------------------------------------------------------------
// cmd_logs.go — fetch recent logs, with --follow for real-time tailing
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func cmdLogs(args []string) {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	lines := fs.Int("lines", 50, "Number of log lines to fetch")
	follow := fs.Bool("follow", false, "Continuously poll for new log entries (like tail -f)")
	fs.BoolVar(follow, "f", false, "Continuously poll for new log entries (like tail -f)")
	pollStr := fs.String("poll-interval", "2s", "Poll interval for --follow mode")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	output := fs.String("output", "", "Write output to file")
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

	pollInterval, err := time.ParseDuration(*pollStr)
	if err != nil {
		errorf("invalid poll-interval %q: %v", *pollStr, err)
	}
	if pollInterval < 100*time.Millisecond {
		errorf("poll-interval must be at least 100ms")
	}

	base := apiBase(*configPath, hostVal, portVal)
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)

	if *follow {
		cmdLogsFollow(base, apiKey, *lines, pollInterval, timeout)
		return
	}

	url := fmt.Sprintf("%s/api/v1/logs?limit=%d", base, *lines)
	body, err := apiGet(url, apiKey, timeout)
	if err != nil {
		errorf("%v", err)
	}

	w, cleanup := outputWriter(*output)
	defer cleanup()

	if outFmt == FormatJSON {
		fmt.Fprintln(w, string(body))
		return
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		errorf("parsing response: %v", err)
	}

	logs, _ := resp["logs"].([]interface{})
	if len(logs) == 0 {
		fmt.Fprintf(w, "%s No log entries found.\n", dim("▸"))
		return
	}

	fmt.Fprintf(w, "%s Logs (%d entries)\n\n", bold("📋"), len(logs))
	for _, l := range logs {
		entry := l.(map[string]interface{})
		raw := fmt.Sprintf("%v", entry["raw"])
		raw = strings.TrimSpace(raw)
		if raw != "" {
			fmt.Fprintln(w, raw)
		} else {
			fmt.Fprintf(w, "%s %s\n", dim(fmt.Sprintf("%v", entry["timestamp"])), entry["message"])
		}
	}
	fmt.Fprintln(w)
}

// cmdLogsFollow continuously polls the logs API and prints new entries.
func cmdLogsFollow(base, apiKey string, initialLines int, pollInterval, timeout time.Duration) {
	fmt.Fprintf(os.Stderr, "%s Tailing logs (Ctrl+C to stop)...\n\n", dim("▸"))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Track the last seen log entry to avoid duplicates
	lastSeen := ""
	firstFetch, failing, everything := true, false, false

	for {
		select {
		case <-sigCh:
			fmt.Fprintf(os.Stderr, "\n%s Log tailing stopped.\n", dim("▸"))
			return
		default:
		}

		limit := initialLines
		if !firstFetch {
			limit = 100 // smaller fetches after initial
		}
		if everything {
			limit = 5000 // all that the engine keeps
		}

		url := fmt.Sprintf("%s/api/v1/logs?limit=%d", base, limit)
		body, err := apiGet(url, apiKey, timeout)
		if err != nil {
			if firstFetch || errors.Is(err, errNotAuthorized) {
				errorf("%v", err)
			}
			if !failing {
				warnf("%v; still trying", err)
			}
			failing = true
			time.Sleep(pollInterval)
			continue
		}
		failing = false

		var resp map[string]interface{}
		if json.Unmarshal(body, &resp) != nil {
			time.Sleep(pollInterval)
			continue
		}

		logs, _ := resp["logs"].([]interface{})

		newEntries, gap := logsAfter(lastSeen, logs)
		if gap && !everything {
			everything = true // more was written than this look shows
			continue
		}
		if gap {
			warnf("the engine started again or wrote more than it keeps, so some lines may be missing here")
		}
		everything = false

		for _, l := range newEntries {
			entry := l.(map[string]interface{})
			raw := strings.TrimSpace(fmt.Sprintf("%v", entry["raw"]))
			if raw != "" {
				fmt.Println(raw)
			} else {
				fmt.Printf("%s %s\n", dim(fmt.Sprintf("%v", entry["timestamp"])), entry["message"])
			}
			lastSeen = logKey(l)
		}

		firstFetch = false
		time.Sleep(pollInterval)
	}
}

func logKey(line interface{}) string {
	entry, _ := line.(map[string]interface{})
	return fmt.Sprintf("%v|%v", entry["timestamp"], entry["message"])
}

// logsAfter returns the lines after the last one seen, or all of them and true
// if that one is not there.
func logsAfter(lastSeen string, logs []interface{}) (after []interface{}, gap bool) {
	if lastSeen == "" {
		return logs, false
	}
	for i := len(logs) - 1; i >= 0; i-- {
		if logKey(logs[i]) == lastSeen {
			return logs[i+1:], false
		}
	}
	return logs, len(logs) > 0
}
