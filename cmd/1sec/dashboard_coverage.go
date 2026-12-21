package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Advice is local, keyed by known module, and never interpolates event data.
var inputAdvice = map[string]string{
	"network_guardian":   "Check connection records for both endpoint addresses.",
	"api_fortress":       "Check the route, tenant and HTTP method from the gateway.",
	"iot_shield":         "Compare device firmware reports and observation times with inventory.",
	"injection_shield":   "Check which request fields are available and whether the body was truncated.",
	"supply_chain":       "Check artifact digest, issuer, workflow and source revision against the build.",
	"ransomware":         "Confirm backup and restore evidence with the recovery owner.",
	"auth_fortress":      "Confirm session, authentication method and principal from the issuer.",
	"deepfake_shield":    "Check consent, audio format and sampling. Confirm sensitive requests separately.",
	"identity_monitor":   "Check tenant, principal, account, action and resource in the audit feed.",
	"llm_firewall":       "Check message availability and truncation without logging prompt contents.",
	"ai_containment":     "Compare grant owner, scope, expiry and attestation with the tool gateway.",
	"data_poisoning":     "Compare dataset lineage and digest with the approved source.",
	"quantum_crypto":     "Check asset owner and observation time in the migration inventory.",
	"runtime_watcher":    "Check host identity and parent process in the runtime feed.",
	"cloud_posture":      "Confirm provider, region, scope and the last complete scan.",
	"ai_analysis_engine": "Check tenant context on advisory inputs. Local rules run independently.",
}

func selectedEvidence(s monitorStatus, now time.Time, details io.Writer) string {
	if len(s.Modules) == 0 {
		return ""
	}
	var empty, unknown, partial, total int
	var oldest time.Time
	for _, m := range s.Modules {
		if m.Enabled != nil && !*m.Enabled {
			continue
		}
		total++
		var in monitorInputs
		reason := ""
		switch {
		case m.Enabled == nil || json.Unmarshal(m.Input, &in) != nil || !in.valid() || (in.LastReceipt != nil && in.LastReceipt.After(now)):
			unknown++
			reason = "unknown"
		case *in.Samples == 0:
			empty++
			reason = "no samples"
		default:
			if oldest.IsZero() || in.LastReceipt.Before(oldest) {
				oldest = *in.LastReceipt
			}
			if *in.Reported < *in.Samples {
				partial++
				reason = "prior gaps"
				if in.Last != core.InputReported {
					reason = string(in.Last)
				}
			}
		}
		if details != nil && reason != "" {
			if hint, ok := inputAdvice[m.Name]; ok {
				fmt.Fprintf(details, "  %-20s %-12s %s\n", m.Name, reason, hint)
			}
		}
	}
	if total == 0 {
		return ""
	}
	if details != nil && !oldest.IsZero() {
		fmt.Fprintf(details, "  Oldest last receipt across sampled modules was %s ago. Compare each source with its expected cadence.\n", now.Sub(oldest).Truncate(time.Second))
	}
	return fmt.Sprintf("Selected inputs   no samples %d   gaps since start %d   unknown %d", empty, partial, unknown)
}

func fileReaderStatus(raw json.RawMessage, details io.Writer) string {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	var f struct {
		Active        *uint64    `json:"active"`
		Waiting       *uint64    `json:"waiting_for_line"`
		Impaired      *uint64    `json:"impaired"`
		Starts        *uint64    `json:"starts"`
		Interruptions *uint64    `json:"interruptions"`
		Reopens       *uint64    `json:"reopens"`
		Lines         *uint64    `json:"lines"`
		Unconfirmed   *uint64    `json:"unconfirmed_lines"`
		Partial       *uint64    `json:"unfinished_at_boundary"`
		Last          *time.Time `json:"last_line_receipt"`
	}
	if json.Unmarshal(raw, &f) != nil || f.Active == nil || f.Waiting == nil || f.Impaired == nil || f.Starts == nil || f.Interruptions == nil || f.Reopens == nil || f.Lines == nil || f.Unconfirmed == nil || f.Partial == nil ||
		*f.Active > *f.Starts || *f.Waiting > *f.Active || *f.Impaired > *f.Active || *f.Impaired > *f.Interruptions || *f.Unconfirmed > *f.Lines || (*f.Lines == 0) != (f.Last == nil) || (f.Last != nil && f.Last.IsZero()) {
		return "File readers   unknown"
	}
	if details != nil {
		last := "none"
		if f.Last != nil {
			last = f.Last.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(details, "  FILE READERS  %d starts, %d interruptions, %d reopens, %d unfinished at boundaries\n", *f.Starts, *f.Interruptions, *f.Reopens, *f.Partial)
		fmt.Fprintf(details, "  %d lines, %d unconfirmed. Latest receipt across readers %s.\n", *f.Lines, *f.Unconfirmed, last)
		fmt.Fprintln(details, "  Unconfirmed includes filtered lines and publish errors. Earlier coverage and downstream delivery remain unknown.")
	}
	return fmt.Sprintf("File readers   impaired %d   waiting %d   active %d   unconfirmed %d", *f.Impaired, *f.Waiting, *f.Active, *f.Unconfirmed)
}
