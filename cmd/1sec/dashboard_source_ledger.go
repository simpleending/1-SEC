package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Decode only the vocabulary displayed. An older engine may omit the ledger;
// absence or a malformed response must never imply healthy or zero coverage.
func renderSourceLedger(w io.Writer, raw json.RawMessage) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		fmt.Fprintln(w, "  File-source coverage: unknown (this engine did not report the per-source ledger)")
		return
	}
	var g struct {
		TTL           int64 `json:"reader_ttl_seconds"`
		Schema        int
		Configuration string
		Declared      *int
		Omitted       *int
		Rows          []struct {
			Slot        int
			Kind        string
			State       string `json:"reader_state"`
			Reason      string
			Checked     *time.Time `json:"last_reader_check"`
			Line        *time.Time `json:"last_line_at"`
			Lines       *uint64    `json:"lines"`
			Unconfirmed *uint64    `json:"unconfirmed_lines"`
			RecordsLeft uint64     `json:"records_left_out"`
			FilesLeft   uint64     `json:"files_left_out"`
		}
	}
	if len(raw) > 256<<10 || json.Unmarshal(raw, &g) != nil || g.Schema != 1 || g.Declared == nil || g.Omitted == nil || *g.Declared < 0 || *g.Omitted < 0 {
		fmt.Fprintln(w, "  File-source coverage: unknown")
		return
	}
	switch g.Configuration {
	case "off":
		if len(g.Rows) != 0 || *g.Omitted != 0 {
			fmt.Fprintln(w, "  File-source coverage: unknown")
			return
		}
		fmt.Fprintln(w, "  Configured file readers: off")
		return
	case "no_denominator":
		if *g.Declared != 0 || *g.Omitted != 0 || len(g.Rows) != 0 {
			fmt.Fprintln(w, "  File-source coverage: unknown")
			return
		}
		fmt.Fprintln(w, "  Configured file readers: no sources declared")
		return
	case "declared":
	default:
		fmt.Fprintln(w, "  File-source coverage: unknown")
		return
	}
	if g.Rows == nil || len(g.Rows) > 128 || *g.Declared == 0 || *g.Omitted > *g.Declared || *g.Declared-*g.Omitted != len(g.Rows) {
		fmt.Fprintln(w, "  File-source coverage: unknown")
		return
	}
	fmt.Fprintln(w, "  SOURCE READERS  local checks only; downstream delivery not verified")
	shown := min(len(g.Rows), 12)
	fmt.Fprintf(w, "    Declared slots: %d; rows in engine reply: %d; rows shown: %d\n", *g.Declared, len(g.Rows), shown)
	fmt.Fprintln(w, "    File lines are not events. Per-source event stages are not measured here.")
	fmt.Fprintln(w, "    Production, broker acknowledgement, processing, emission: unknown.")
	fmt.Fprintln(w, "    Independent delivery, drops and backlog: unknown.")
	now := time.Now()
	for i, r := range g.Rows[:shown] {
		kind := "source"
		fileReader := false
		switch r.Kind {
		case "nginx", "auth", "pfsense", "json", "falco", "tetragon", "sysmon", "wazuh", "osquery", "mail", "firewall", "suricata", "zeek", "netflow", "vpc_flow":
			fileReader = true
			kind = r.Kind
		case "github", "okta", "keycloak", "entra", "office365", "aws_posture", "aws_s3", "cluster_posture", "imap", "windows_events":
			kind = r.Kind
		}
		label := "unknown"
		hasCheck := fileReader && r.Checked != nil && !r.Checked.IsZero() && !r.Checked.After(now)
		countsFit := hasCheck && r.Lines != nil && r.Unconfirmed != nil && *r.Unconfirmed <= *r.Lines
		lineEvidence := countsFit && ((*r.Lines == 0 && r.Line == nil) ||
			(*r.Lines > 0 && r.Line != nil && !r.Line.IsZero() && !r.Line.After(*r.Checked)))
		readerCurrent := countsFit && g.TTL > 0 && g.TTL <= 60 && now.Sub(*r.Checked) <= time.Duration(g.TTL)*time.Second
		if r.Slot == i+1 {
			switch r.State + "/" + r.Reason {
			case "fresh/readable_quiet":
				if readerCurrent && *r.Lines == 0 && r.Line == nil {
					label = "readable, no lines since startup"
				}
			case "fresh/readable":
				if readerCurrent && *r.Lines > *r.Unconfirmed && r.Line != nil && !r.Line.IsZero() && !r.Line.After(*r.Checked) {
					label = "readable, recent reader check"
				}
			case "partial/start_failed":
				label = "could not start; check the configured source"
			case "partial/reader_stopped":
				label = "reader stopped"
			case "partial/reader_impaired":
				label = "read failed; check file access"
			case "partial/unconfirmed_input":
				if lineEvidence && *r.Unconfirmed > 0 {
					label = "latest line not confirmed; inspect parser and broker"
				}
			case "stale/reader_check_overdue":
				label = "reader check overdue"
			case "unreported/not_started", "unreported/awaiting_first_check":
				label = "no reader evidence yet"
			case "unsupported/not_a_file_reader":
				label = "not a file reader"
			}
		}
		fmt.Fprintf(w, "    #%d %-7s %s\n", i+1, kind, label)
		if !fileReader {
			continue
		}
		// These are a reader's own file-line counters at its last check,
		// not attributed event counts or an acknowledgement from a receiver.
		measured := lineEvidence && r.Slot == i+1 && label != "unknown" &&
			(r.State == "fresh" || r.State == "stale" || (r.State == "partial" && r.Reason != "start_failed"))
		if measured {
			fmt.Fprintf(w, "      File lines: %d; unconfirmed lines: %d (at last reader check)\n", *r.Lines, *r.Unconfirmed)
			if r.RecordsLeft > 0 || r.FilesLeft > 0 {
				fmt.Fprintf(w, "      Not read: %d records and %d files, over a limit or damaged\n", r.RecordsLeft, r.FilesLeft)
			}
		} else {
			fmt.Fprintln(w, "      File lines: unknown")
		}
	}
	if hidden := len(g.Rows) - shown; hidden > 0 || *g.Omitted > 0 {
		fmt.Fprintf(w, "    Additional rows hidden by this view: %d; slots omitted from engine reply: %d\n", hidden, *g.Omitted)
	}
}
