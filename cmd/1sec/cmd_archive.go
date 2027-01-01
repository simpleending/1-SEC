package main

// ---------------------------------------------------------------------------
// cmd_archive.go — cold archive management (status, restore)
//
// Usage:
//   1sec archive status                          Show archiver metrics
//   1sec archive restore --from 2026-02-20       Restore events from archive
//   1sec archive ls                              List archive files
// ---------------------------------------------------------------------------

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func cmdArchive(args []string) {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: 1sec archive <subcommand> [options]\n\n")
		fmt.Fprintf(os.Stderr, "Subcommands:\n")
		fmt.Fprintf(os.Stderr, "  status    Show archiver metrics from running instance\n")
		fmt.Fprintf(os.Stderr, "  ls        List archive files on disk\n")
		fmt.Fprintf(os.Stderr, "  restore   Replay archived events back into the engine\n")
		fmt.Fprintln(os.Stderr, "  verify-window    Check dry-run status and expected markers offline")
		fmt.Fprintln(os.Stderr, "  recover-gap      Preserve a confirmed file interval offline")
		os.Exit(1)
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "status":
		cmdArchiveStatus(subArgs)
	case "ls":
		cmdArchiveList(subArgs)
	case "verify-window":
		cmdArchiveVerifyWindow(subArgs)
	case "recover-gap":
		cmdArchiveRecoverGap(subArgs)
	case "restore":
		cmdArchiveRestore(subArgs)
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown archive subcommand %q\n", subcmd)
		os.Exit(1)
	}
}

func cmdArchiveStatus(args []string) {
	fs := flag.NewFlagSet("archive status", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKey := fs.String("api-key", "", "API key")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/archive/status", key)
	if err != nil {
		errorf("fetching archive status: %v", err)
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := readAnswer(resp, &result); err != nil {
		errorf("reading archive status: %v", err)
	}

	if enabled, ok := result["enabled"].(bool); ok && !enabled {
		fmt.Printf("%s Archive is disabled. Enable it in config: archive.enabled: true\n", yellow("⚠"))
		return
	}

	fmt.Printf("%s Cold Archiver Status\n\n", bold("📦"))
	fmt.Printf("  %-22s %v\n", "Directory:", result["dir"])
	fmt.Printf("  %-22s %v\n", "Compress:", result["compress"])
	fmt.Printf("  %-22s %v\n", "Current file:", result["current_file"])
	fmt.Printf("  %-22s %v bytes\n", "Current logical size:", result["current_bytes"])
	fmt.Printf("  %-22s %v\n", "Events archived:", result["events_archived"])
	fmt.Printf("  %-22s %v\n", "Alerts archived:", result["alerts_archived"])
	if failures, ok := result["write_failures"].(float64); ok && failures >= 0 {
		fmt.Printf("  %-22s %.0f (this process)\n", "Write failures:", failures)
	} else {
		fmt.Printf("  %-22s unknown\n", "Write failures:")
	}
	if running, ok := result["running"].(bool); ok {
		fmt.Printf("  %-22s %t\n", "Running:", running)
	}
	if sampled, ok := result["events_sampled"]; ok {
		fmt.Printf("  %-22s %v\n", "Events sampled out:", sampled)
	}
	if files, ok := result["files_stored"].(float64); ok {
		size, _ := result["bytes_stored"].(float64)
		fmt.Printf("  %-22s %.0f files, %s (measured each hour)\n", "On disk:", files, humanBytes(int64(size)))
		keepDays, _ := result["keep_days"].(float64)
		keepMB, _ := result["keep_mb"].(float64)
		switch {
		case keepDays == 0 && keepMB == 0:
			fmt.Printf("  %-22s everything; set archive.keep_days or archive.keep_mb to delete old files\n", "Keeps:")
		default:
			fmt.Printf("  %-22s %.0f days, %.0f MB (0 = no limit), %v files deleted\n", "Keeps:", keepDays, keepMB, result["files_deleted"])
		}
	}
	fmt.Printf("  %-22s %v\n", "Rotation attempts:", result["files_rotated"])
	fmt.Printf("  %-22s %v bytes\n", "Logical data written:", result["bytes_written"])
}

// archiveDir is the folder the user named, else the configured one.
func archiveDir(fs *flag.FlagSet, dir, configPath string) string {
	named := false
	fs.Visit(func(f *flag.Flag) { named = named || f.Name == "dir" })
	if named {
		return dir
	}
	if cfg, err := core.LoadConfig(configPath); err == nil && cfg.Archive.Dir != "" {
		return cfg.Archive.Dir
	}
	return dir
}

func cmdArchiveList(args []string) {
	fs := flag.NewFlagSet("archive ls", flag.ExitOnError)
	dir := fs.String("dir", "./data/archive", "Archive directory")
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	parseFlags(fs, args)
	*configPath = envConfig(*configPath)
	*dir = archiveDir(fs, *dir, *configPath)

	entries, err := os.ReadDir(*dir)
	if err != nil {
		errorf("reading archive dir %s: %v", *dir, err)
	}

	type fileInfo struct {
		name string
		size int64
	}
	var files []fileInfo
	var totalSize int64

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasPrefix(e.Name(), "1sec-archive-") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, fileInfo{name: e.Name(), size: info.Size()})
		totalSize += info.Size()
	}

	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	fmt.Printf("%s Archive files in %s\n\n", bold("📦"), *dir)
	for _, f := range files {
		fmt.Printf("  %-50s  %s\n", f.name, humanBytes(f.size))
	}
	fmt.Printf("\n  %d files, %s total\n", len(files), humanBytes(totalSize))
}

func cmdArchiveRestore(args []string) {
	fs := flag.NewFlagSet("archive restore", flag.ExitOnError)
	dir := fs.String("dir", "./data/archive", "Archive directory")
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	from := fs.String("from", "", "Start date (YYYY-MM-DD or YYYYMMDD)")
	to := fs.String("to", "", "End date (YYYY-MM-DD or YYYYMMDD, default: now)")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKey := fs.String("api-key", "", "API key")
	dryRun := fs.Bool("dry-run", false, "Count events without actually restoring")
	typesOnly := fs.String("types", "", "Comma-separated event types to restore (default: all)")
	parseFlags(fs, args)

	if *from == "" {
		errorf("--from is required (e.g., --from 2026-02-20)")
	}

	*configPath = envConfig(*configPath)
	*dir = archiveDir(fs, *dir, *configPath)

	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	// Parse date range
	fromDate := parseArchiveDate(*from)
	toDate := time.Now().UTC()
	if *to != "" {
		toDate = parseArchiveDate(*to).Add(24 * time.Hour) // include the end date
	}

	// Build type filter
	typeFilter := make(map[string]bool)
	if *typesOnly != "" {
		for _, t := range strings.Split(*typesOnly, ",") {
			typeFilter[strings.TrimSpace(t)] = true
		}
	}

	// Find matching archive files
	entries, err := os.ReadDir(*dir)
	if err != nil {
		errorf("reading archive dir: %v", err)
	}

	matchingFiles := archiveFilesFor(*dir, entries, fromDate, toDate)

	if len(matchingFiles) == 0 {
		fmt.Printf("%s No archive files found for date range %s to %s\n",
			yellow("⚠"), fromDate.Format("2006-01-02"), toDate.Format("2006-01-02"))
		return
	}

	fmt.Printf("%s Restoring from %d archive files (%s to %s)\n",
		dim("▸"), len(matchingFiles), fromDate.Format("2006-01-02"), toDate.Format("2006-01-02"))

	if *dryRun {
		fmt.Printf("%s Dry-run mode — counting events only\n", dim("▸"))
	}

	run := restoreRun{url: base + "/api/v1/events", key: key, dryRun: *dryRun, types: typeFilter, from: fromDate, to: toDate,
		client: core.NewAuthenticatedHTTPClient(30 * time.Second), refused: map[string]int{}}
	incomplete := false
	for _, path := range matchingFiles {
		before := run.restoreCount
		if err := run.file(path); err != nil {
			warnf("restoring %s: %v", filepath.Base(path), err)
			incomplete = true
		}
		fmt.Printf("  %s: %d events, %d alerts, %d skipped\n", filepath.Base(path),
			run.events-before.events, run.alerts-before.alerts, run.skipped-before.skipped)
		if run.stop != nil {
			break
		}
	}

	verb := "sent to the engine"
	if *dryRun {
		verb = "found"
	}
	fmt.Printf("\n  %d events %s. %d records did not match the dates or types. %d alerts are not sent: the engine raises them again.\n",
		run.events, verb, run.skipped, run.alerts)
	lost := 0
	for reason, n := range run.refused {
		fmt.Fprintf(os.Stderr, "  %d events refused: %s\n", n, reason)
		lost += n
	}
	if run.unreadable > 0 {
		fmt.Fprintf(os.Stderr, "  %d records could not be read\n", run.unreadable)
	}
	if run.stop != nil || incomplete || lost > 0 || run.unreadable > 0 {
		if run.stop != nil {
			fmt.Fprintf(os.Stderr, "  stopped: %v\n", run.stop)
		}
		errorf("the restore is incomplete")
	}
	fmt.Printf("%s Restore complete\n", green("✓"))
}

// archiveFilesFor also returns the file that was already open when the range
// began: it ends where the next one starts.
func archiveFilesFor(dir string, entries []os.DirEntry, from, to time.Time) []string {
	type file struct {
		path  string
		start time.Time
	}
	var files []file
	for _, e := range entries {
		if start, err := archiveFileTime(e.Name()); err == nil && !e.IsDir() {
			files = append(files, file{filepath.Join(dir, e.Name()), start})
		}
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].start.Equal(files[j].start) {
			return files[i].start.Before(files[j].start)
		}
		return files[i].path < files[j].path
	})
	var out []string
	for i, f := range files {
		if f.start.Before(to) && (i+1 == len(files) || !files[i+1].start.Before(from)) {
			out = append(out, f.path)
		}
	}
	return out
}

// Read both historical second-resolution names and unique committed-archive names.
func archiveFileTime(name string) (time.Time, error) {
	if !strings.HasPrefix(name, "1sec-archive-") || (!strings.HasSuffix(name, ".ndjson") && !strings.HasSuffix(name, ".ndjson.gz")) {
		return time.Time{}, fmt.Errorf("invalid archive filename")
	}
	stamp := strings.TrimPrefix(name, "1sec-archive-")
	stamp = strings.TrimSuffix(strings.TrimSuffix(stamp, ".gz"), ".ndjson")
	end := strings.IndexByte(stamp, 'Z')
	if end < 0 {
		return time.Time{}, fmt.Errorf("archive filename has no UTC timestamp")
	}
	if suffix := stamp[end+1:]; suffix != "" {
		if len(suffix) < 2 || suffix[0] != '-' {
			return time.Time{}, fmt.Errorf("invalid archive uniqueness suffix")
		}
		for _, ch := range suffix[1:] {
			if ch < '0' || ch > '9' {
				return time.Time{}, fmt.Errorf("invalid archive uniqueness suffix")
			}
		}
	}
	return time.Parse("20060102T150405.999999999Z", stamp[:end+1])
}

type restoreCount struct{ events, alerts, skipped, unreadable int }

type restoreRun struct {
	restoreCount
	url, key string
	dryRun   bool
	types    map[string]bool
	from, to time.Time
	client   *http.Client
	next     time.Time
	refused  map[string]int
	failing  bool  // the event before this one ended in a server error
	stop     error // no later event can succeed either
}

func (r *restoreRun) file(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var reader io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("opening gzip: %w", err)
		}
		defer gz.Close()
		reader = gz
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(nil, 8<<20) // an event of 1 MiB with its envelope
	for scanner.Scan() && r.stop == nil {
		r.line(scanner.Bytes())
	}
	return scanner.Err()
}

func (r *restoreRun) line(line []byte) {
	var rec struct {
		Type string          `json:"type"`
		At   time.Time       `json:"ts"`
		Data json.RawMessage `json:"data"`
	}
	var event struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(line, &rec) != nil || rec.Type == "event" && json.Unmarshal(rec.Data, &event) != nil {
		r.unreadable++
		return
	}
	switch {
	case !rec.At.IsZero() && (rec.At.Before(r.from) || !rec.At.Before(r.to)):
		r.skipped++
	case rec.Type == "alert":
		r.alerts++
	case rec.Type != "event" || len(r.types) > 0 && !r.types[event.Type]:
		r.skipped++
	case r.dryRun:
		r.events++
	default:
		if err := r.post(rec.Data); err != nil {
			r.refused[err.Error()]++
			return
		}
		r.events++
	}
}

// The API takes 100 requests a second from one address. Stay below it, so the
// dashboard and the sensors on this computer still get through.
const restoreInterval = time.Second / 80

var restorePause = time.Second // before asking a busy engine again

func (r *restoreRun) post(data []byte) error {
	for try := 0; ; try++ {
		time.Sleep(time.Until(r.next))
		r.next = time.Now().Add(restoreInterval)
		req, err := http.NewRequest(http.MethodPost, r.url, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if r.key != "" {
			req.Header.Set("Authorization", "Bearer "+r.key)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			if try < 5 {
				time.Sleep(restorePause)
				continue
			}
			r.stop = errors.New("the engine does not answer")
			return r.stop
		}
		var refusal struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&refusal)
		resp.Body.Close()
		switch {
		case resp.StatusCode < 300:
			r.failing = false
			return nil
		case resp.StatusCode == http.StatusTooManyRequests && try < 60 || resp.StatusCode >= 500 && try < 5:
			time.Sleep(restorePause)
			continue
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 && r.failing:
			r.stop = fmt.Errorf("the engine keeps answering HTTP %d", resp.StatusCode)
			return r.stop
		case resp.StatusCode >= 500:
			r.failing = true
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden && refusal.Code != "sensor_required":
			r.stop = fmt.Errorf("HTTP %d: provide --api-key or set ONESEC_API_KEY", resp.StatusCode)
			return r.stop
		case refusal.Code == "sensor_required":
			return errors.New("it came from an enrolled sensor, and only that sensor may send it")
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}

func parseArchiveDate(s string) time.Time {
	s = strings.ReplaceAll(s, "-", "")
	t, err := time.Parse("20060102", s)
	if err != nil {
		errorf("invalid date %q — use YYYY-MM-DD or YYYYMMDD format", s)
	}
	return t
}

func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
