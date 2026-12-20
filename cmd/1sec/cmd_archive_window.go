package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
)

func cmdArchiveRecoverGap(args []string) {
	fs := flag.NewFlagSet("archive recover-gap", flag.ExitOnError)
	before := fs.String("before", "", "Private stop checkpoint")
	after := fs.String("after", "", "Private start checkpoint")
	source := fs.String("source", "", "Retained local source log")
	output := fs.String("output", "", "Unused private .offline destination")
	fs.Parse(args)
	if fs.NArg() != 0 || *before == "" || *after == "" || *source == "" || *output == "" {
		errorf("provide --before, --after, --source and --output")
	}
	n, lines, err := collect.RecoverFileGap(*source, *before, *after, *output)
	if err != nil {
		errorf("%v", err)
	}
	fmt.Printf("Offline only: %d bytes. Complete lines: %d. No events submitted.\n", n, lines)
}

type windowPlan struct {
	From    time.Time `json:"from"`
	Until   time.Time `json:"until"`
	Source  string    `json:"source"`
	Preset  string    `json:"preset"`
	Modules []string  `json:"modules"`
	Paths   []string  `json:"paths"`
}

func cmdArchiveVerifyWindow(args []string) {
	fs := flag.NewFlagSet("archive verify-window", flag.ExitOnError)
	plan := fs.String("plan", "", "JSON marker plan")
	status := fs.String("status", "", "Saved status --json snapshot")
	dir := fs.String("dir", "", "Closed local archive directory")
	fs.Parse(args)
	if fs.NArg() != 0 || *plan == "" || *status == "" || *dir == "" {
		errorf("provide --plan, --status and --dir")
	}
	n, err := checkWindow(*plan, *status, *dir)
	if err != nil {
		errorf("HOLD: %v", err)
	}
	fmt.Printf("ACCOUNTED: %d expected markers and matching dry-run status. Marker scope only. No rollout performed.\n", n)
}

func readSmallWindowFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > operatorStatusLimit {
		return nil, errors.New("invalid or unavailable local input")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unavailable local input")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, operatorStatusLimit+1))
	if err != nil || len(data) > operatorStatusLimit {
		return nil, errors.New("cannot read bounded input")
	}
	return data, nil
}

func checkWindow(planPath, statusPath, dir string) (int, error) {
	bad := errors.New("expected a bounded time window, named source, preset, modules and unique marker paths")
	data, err := readSmallWindowFile(planPath)
	if err != nil {
		return 0, err
	}
	var plan windowPlan
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !json.Valid(data) || dec.Decode(&plan) != nil || plan.From.IsZero() || !plan.Until.After(plan.From) || !strings.HasPrefix(plan.Source, "collector:") || len(plan.Source) <= len("collector:") || plan.Preset == "" || len(plan.Modules) == 0 || len(plan.Paths) == 0 || len(plan.Paths) > 1024 {
		return 0, bad
	}
	seen := map[string]int{}
	for _, path := range plan.Paths {
		if _, ok := seen[path]; ok || len(path) < 2 || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?# \t\r\n") {
			return 0, bad
		}
		seen[path] = 0
	}
	enabled := map[string]bool{}
	for _, name := range plan.Modules {
		if name == "" || enabled[name] {
			return 0, bad
		}
		enabled[name] = true
	}
	data, err = readSmallWindowFile(statusPath)
	if err != nil {
		return 0, err
	}
	status, mods, err := parseStatusResponse(data)
	mismatch := errors.New("missing or mismatched running dry-run status, time, preset or module selection")
	if err != nil || status["status"] != "running" || status["bus_connected"] != true {
		return 0, mismatch
	}
	stamp, err := time.Parse(time.RFC3339Nano, status["timestamp"].(string))
	inside := func(t time.Time) bool { return !t.Before(plan.From) && t.Before(plan.Until) }
	en, _ := status["enforcement"].(map[string]interface{})
	if err != nil || !inside(stamp) || en["enabled"] != true || en["dry_run"] != true || en["preset"] != plan.Preset {
		return 0, mismatch
	}
	all := map[string]bool{}
	for _, m := range mods {
		name := m["name"].(string)
		if all[name] || m["enabled"] != enabled[name] {
			return 0, mismatch
		}
		all[name] = true
		delete(enabled, name)
	}
	if len(enabled) > 0 {
		return 0, mismatch
	}
	entries, err := os.ReadDir(dir)
	missing := errors.New("unavailable, incomplete or unreadable closed archive")
	if err != nil {
		return 0, missing
	}
	ids := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "1sec-archive-") {
			continue
		}
		if _, err := archiveFileTime(entry.Name()); err != nil || !entry.Type().IsRegular() {
			return 0, missing
		}
		err := walkWindowArchive(filepath.Join(dir, entry.Name()), func(line []byte) error {
			var rec struct {
				Type string
				TS   time.Time `json:"ts"`
				Data json.RawMessage
			}
			if json.Unmarshal(line, &rec) != nil || rec.TS.IsZero() || len(rec.Data) == 0 {
				return missing
			}
			if rec.Type == "alert" || rec.Type == "response" {
				return nil
			}
			if rec.Type != "event" {
				return missing
			}
			var ev struct {
				ID, Type, Source string
				Timestamp        time.Time
				Details          json.RawMessage
			}
			if json.Unmarshal(rec.Data, &ev) != nil || ev.ID == "" || ev.Timestamp.IsZero() {
				return missing
			}
			if ev.Type != "http_request" || ev.Source != plan.Source || !inside(ev.Timestamp) || !inside(rec.TS) {
				return nil
			}
			var details struct{ Path string }
			if json.Unmarshal(ev.Details, &details) != nil {
				return missing
			}
			if _, ok := seen[details.Path]; !ok {
				return nil
			}
			if seen[details.Path] != 0 {
				return errors.New("repeated marker path")
			}
			if ids[ev.ID] {
				return errors.New("duplicate event ID")
			}
			ids[ev.ID] = true
			seen[details.Path]++
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	absent := 0
	for _, n := range seen {
		if n == 0 {
			absent++
		}
	}
	if absent != 0 {
		return 0, fmt.Errorf("%d missing marker paths out of %d expected", absent, len(seen))
	}
	return len(seen), nil
}

func walkWindowArchive(path string, visit func([]byte) error) error {
	bad := errors.New("cannot verify a closed, intact archive")
	f, err := os.Open(path)
	if err != nil {
		return bad
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return bad
	}
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return bad
		}
		defer gz.Close()
		r = gz
	}
	reader := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	for {
		piece, err := reader.ReadSlice('\n')
		if len(piece)+len(line) > 4<<20 {
			return bad
		}
		line = append(line, piece...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return bad
		}
		if err := visit(line); err != nil {
			return err
		}
		line = line[:0]
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return bad
	}
	return nil
}
