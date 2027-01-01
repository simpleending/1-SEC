package main

// ---------------------------------------------------------------------------
// cmd_export.go - bulk export alerts, or events from a compatible reader.
// ---------------------------------------------------------------------------

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func cmdExport(args []string) {
	if cryptoExport(args) {
		return
	}
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	exportType := fs.String("type", "alerts", "What to export: alerts, events")
	format := fs.String("format", "json", "Output format: json, csv, or sarif (alerts only)")
	output := fs.String("output", "", "Write output to file (default: stdout)")
	severity := fs.String("severity", "", "Minimum severity filter")
	module := fs.String("module", "", "Filter by module")
	limit := fs.Int("limit", 1000, "Maximum records to export")
	timeoutStr := fs.String("timeout", "30s", "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	exportKind, outFmt := strings.ToLower(*exportType), parseFormat(*format)
	if exportKind != "alerts" && exportKind != "events" {
		errorf("unknown export type %q — supported: alerts, events", *exportType)
	}
	if exportKind == "events" && outFmt == FormatSARIF {
		errorf("event exports do not support SARIF; use JSON or CSV with an authorized compatible event reader")
	}

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	hostVal := envHost(*host)
	portVal := envPort(*port)

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		errorf("invalid timeout %q: %v", *timeoutStr, err)
	}

	base := apiBase(*configPath, hostVal, portVal)
	apiKey := resolveAPIKey(*apiKeyFlag, *configPath)

	// Open a named report only after checking the response. A temporarily
	// unavailable or incompatible reader must not erase the last good export.
	checkSeverity(*severity)
	if *limit < 1 {
		errorf("--limit must be at least 1")
	}
	ask := *limit
	if exportKind == "alerts" && *module != "" {
		ask = everyAlert // the engine cannot filter by module, so the limit comes after the filter
	}
	rows, raw, err := readExportRows(base, apiKey, timeout, exportKind, outFmt, *severity, *module, ask)
	if err != nil {
		errorf("%v", err)
	}
	if exportKind == "alerts" {
		rows = selectExportAlerts(rows, *module, *limit)
	}

	if err := deliverBulkExport(*output, os.Stdout, func(w io.Writer) {
		if raw {
			data, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Fprintln(w, string(data))
		} else if exportKind == "alerts" {
			writeExportAlerts(w, rows, outFmt)
		} else {
			writeExportEvents(w, rows, outFmt)
		}
	}, createBulkExportTemp); err != nil {
		errorf("could not deliver export: %v", err)
	}

	if len(rows) == *limit {
		warnf("the export reached its limit of %d records, so older ones may be missing. Use a larger --limit.", *limit)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(os.Stderr, "%s Exported to %s (%s format)\n", green("✓"), *output, formatName(outFmt))
	}
}

// A named report is staged privately in the destination directory. Until the
// entire report is written, synced and closed, do not touch an old report.
type bulkExportTemp interface {
	io.WriteCloser
	Sync() error
	Name() string
}

func createBulkExportTemp(dir string) (bulkExportTemp, error) {
	f, err := os.CreateTemp(dir, ".1sec-export-*")
	if err != nil {
		return nil, err
	}
	if err := core.RestrictPrivatePath(f.Name(), false); err != nil {
		return nil, errors.Join(err, f.Close(), os.Remove(f.Name()))
	}
	return f, nil
}

func deliverBulkExport(path string, stdout io.Writer, render func(io.Writer), stage func(string) (bulkExportTemp, error)) (err error) {
	if path == "" || path == "-" {
		w := &alertReportWriter{dst: stdout}
		render(w)
		return w.err
	}

	old, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if old != nil && (!old.Mode().IsRegular() || old.Mode().Perm()&0200 == 0) {
		return fmt.Errorf("export destination must be a writable regular file")
	}

	f, err := stage(filepath.Dir(path))
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if cleanupErr := os.Remove(name); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("could not remove export staging file: %w", cleanupErr))
		}
	}()

	w := &alertReportWriter{dst: f}
	render(w)
	if w.err == nil {
		w.err = f.Sync()
	}
	if err := errors.Join(w.err, f.Close()); err != nil {
		return err
	}

	if old == nil {
		// Refuse to replace a file created by someone else during staging.
		return os.Link(name, path)
	}

	latest, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !latest.Mode().IsRegular() || !os.SameFile(old, latest) ||
		latest.Mode() != old.Mode() || latest.Size() != old.Size() || !latest.ModTime().Equal(old.ModTime()) {
		return fmt.Errorf("export destination changed during output; retry")
	}

	// An existing destination is replaced only by the complete private file.
	// The destination gets that private file's permissions, not an unsafe
	// fallback copy or truncate if the filesystem refuses replacement.
	return os.Rename(name, path)
}

// readExportRows only accepts an explicit collection of records. In particular,
// an error document is not an empty collection, even if the server returns 200.
// The legacy bare event array is a JSON-only reader contract.
func readExportRows(base, apiKey string, timeout time.Duration, kind string, format OutputFormat, severity, module string, limit int) ([]interface{}, bool, error) {
	query := url.Values{"limit": {fmt.Sprint(limit)}}
	if kind == "alerts" && severity != "" {
		query.Set("min_severity", strings.ToUpper(severity))
	}
	if kind == "events" { // an engine reads them from its store, so it has to filter
		for name, value := range map[string]string{"min_severity": strings.ToUpper(severity), "module": module} {
			if value != "" {
				query.Set(name, value)
			}
		}
	}
	req, err := http.NewRequest(http.MethodGet, base+"/api/v1/"+kind+"?"+query.Encode(), nil)
	if err != nil {
		return nil, false, fmt.Errorf("invalid %s reader address", kind)
	}
	authorize(req, apiKey)
	resp, err := core.NewAuthenticatedHTTPClient(timeout).Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, false, fmt.Errorf("%s reader request timed out", kind)
		}
		return nil, false, fmt.Errorf("could not contact the %s reader; check the configured host and port", kind)
	}
	defer resp.Body.Close()
	// Error bodies may be HTML, provider diagnostics or quotes of sensitive
	// inputs. Report the status, never the body.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, false, fmt.Errorf("authentication failed (HTTP %d) — provide --api-key or set ONESEC_API_KEY", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusMethodNotAllowed && kind == "events" {
		return nil, false, fmt.Errorf("this service does not provide event history (HTTP 405); select a compatible event reader")
	}
	if resp.StatusCode == http.StatusBadRequest && kind == "events" {
		return nil, false, fmt.Errorf("the events reader refused the request (HTTP 400); an engine gives at most 1000 events here, and 1sec events search gives more")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("%s reader returned HTTP %d", kind, resp.StatusCode)
	}
	var doc interface{}
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&doc); err != nil {
		return nil, false, fmt.Errorf("%s reader did not return a complete JSON document", kind)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, fmt.Errorf("%s reader returned data after its JSON document", kind)
	}

	var rows []interface{}
	raw := false
	switch v := doc.(type) {
	case map[string]interface{}:
		rows, _ = v[kind].([]interface{})
	case []interface{}:
		if kind == "events" && format == FormatJSON {
			rows, raw = v, true
		}
	}
	if rows == nil {
		return nil, false, fmt.Errorf("reader response must contain a %q array", kind)
	}
	safe, ok := core.RedactSecrets(rows).([]interface{})
	if !ok {
		return nil, false, fmt.Errorf("could not safely redact %s records", kind)
	}
	for i, row := range safe {
		if _, ok := row.(map[string]interface{}); !ok {
			return nil, false, fmt.Errorf("%s reader returned an invalid record at index %d", kind, i)
		}
	}
	return safe, raw, nil
}

// selectExportAlerts keeps the newest alerts of the module.
func selectExportAlerts(alerts []interface{}, module string, limit int) []interface{} {
	matching := make([]interface{}, 0, min(limit, len(alerts)))
	for _, a := range alerts {
		if len(matching) < limit && (module == "" || alertField(a.(map[string]interface{}), "module") == module) {
			matching = append(matching, a)
		}
	}
	return matching
}

func writeExportAlerts(w io.Writer, alerts []interface{}, outFmt OutputFormat) {
	switch outFmt {
	case FormatSARIF:
		writeSARIF(w, alerts, version)
	case FormatCSV:
		headers := []string{"id", "severity", "status", "module", "type", "title", "description", "timestamp"}
		rows := make([][]string, 0, len(alerts))
		for _, a := range alerts {
			alert := a.(map[string]interface{})
			desc := ""
			if d, ok := alert["description"]; ok && d != nil {
				desc = fmt.Sprintf("%v", d)
			}
			rows = append(rows, []string{
				fmt.Sprintf("%v", alert["id"]),
				fmt.Sprintf("%v", alert["severity"]),
				fmt.Sprintf("%v", alert["status"]),
				fmt.Sprintf("%v", alert["module"]),
				fmt.Sprintf("%v", alert["type"]),
				fmt.Sprintf("%v", alert["title"]),
				desc,
				fmt.Sprintf("%v", alert["timestamp"]),
			})
		}
		writeCSV(w, headers, rows)
	default:
		data, _ := json.MarshalIndent(map[string]interface{}{
			"alerts":   alerts,
			"total":    len(alerts),
			"exported": time.Now().UTC().Format(time.RFC3339),
			"format":   "1sec-export-v1",
		}, "", "  ")
		fmt.Fprintln(w, string(data))
	}
}

func writeExportEvents(w io.Writer, events []interface{}, outFmt OutputFormat) {
	switch outFmt {
	case FormatCSV:
		headers := []string{"id", "type", "source", "module", "severity", "summary", "timestamp"}
		rows := make([][]string, 0, len(events))
		for _, e := range events {
			event := e.(map[string]interface{})
			rows = append(rows, []string{
				fmt.Sprintf("%v", event["id"]),
				fmt.Sprintf("%v", event["type"]),
				fmt.Sprintf("%v", event["source"]),
				fmt.Sprintf("%v", event["module"]),
				fmt.Sprintf("%v", event["severity"]),
				fmt.Sprintf("%v", event["summary"]),
				fmt.Sprintf("%v", event["timestamp"]),
			})
		}
		writeCSV(w, headers, rows)
	default:
		data, _ := json.MarshalIndent(map[string]interface{}{
			"events":   events,
			"total":    len(events),
			"exported": time.Now().UTC().Format(time.RFC3339),
			"format":   "1sec-export-v1",
		}, "", "  ")
		fmt.Fprintln(w, string(data))
	}
}
