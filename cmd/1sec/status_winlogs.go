package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/collect"
)

// auditHints name the part of the audit policy for a group that Windows does
// not write, in the words of the policy editor.
var auditHints = map[string]string{
	"signins": "Audit Logon", "processes": "Audit Process Creation", "tasks": "Audit Other Object Access Events",
	"accounts": "Audit User Account Management and Audit Security Group Management", "directory": "Audit Directory Service Access",
	"kerberos": "Audit Kerberos Authentication Service and Service Ticket Operations, on a domain controller", "shares": "Audit Detailed File Share",
}

// writeWindowsLogs shows what the windows_events source cannot read.
func writeWindowsLogs(w io.Writer, status map[string]any) {
	raw, err := json.Marshal(status["windows_logs"])
	var s *collect.WindowsEventsStatus
	if err != nil || json.Unmarshal(raw, &s) != nil || s == nil {
		return
	}
	fmt.Fprintf(w, "\n  %s\n", bold("Windows logs:"))
	for _, log := range s.Logs[:min(len(s.Logs), 20)] {
		state := green("reading")
		if log.State != "reading" {
			state = yellow(strings.ReplaceAll(plainWord(log.State), "_", " "))
		}
		fmt.Fprintf(w, "    %s: %s, %d records, %d passed on\n", plainWord(log.Log), state, log.Records, log.Events)
		if log.Detail != "" {
			fmt.Fprintf(w, "      %s\n", plainWord(log.Detail))
		}
		if log.Gaps > 0 {
			fmt.Fprintf(w, "      %s\n", yellow(fmt.Sprintf("Records are missing (%d times, at least %d records). Last: %s", log.Gaps, log.Missing, plainWord(log.LastGap))))
		}
		for _, n := range []struct {
			count uint64
			text  string
		}{{log.Skipped, "old records were skipped"}, {log.Unreadable, "records could not be read"}, {log.Over, "file records were over the limit"}, {log.Cut, "scripts were checked only in part"}} {
			if n.count > 0 {
				fmt.Fprintf(w, "      %s\n", yellow(fmt.Sprintf("%d %s", n.count, n.text)))
			}
		}
	}
	if !s.AuditingKnown {
		fmt.Fprintln(w, "    Which records Windows writes is unknown: that needs administrator rights.")
	}
	slices.Sort(s.NotAudited)
	for _, group := range s.NotAudited {
		fmt.Fprintf(w, "    %s\n", yellow(fmt.Sprintf("Windows does not write the records for %s. Turn on: %s.", plainWord(group), auditHints[group])))
	}
}

// plainWord keeps a text from the engine on one line of the terminal.
func plainWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
	return s[:min(len(s), 300)]
}
