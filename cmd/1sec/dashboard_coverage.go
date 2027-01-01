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

// The caller's clock is intentionally unused. Receipt age is an as-of
// comparison within the existing engine reply, not elapsed browser or CLI time.
func selectedEvidence(s monitorStatus, _ time.Time, details io.Writer) string {
	return selectedEvidenceWidth(s, details, 0)
}

func selectedEvidenceWidth(s monitorStatus, details io.Writer, width int) string {
	_, inputs := selectedInputLines(s, details, width)
	return inputs
}

// The enabled count and input gap counts describe the supplied rows. Keep the
// built-in denominator separate, using the same validated receipts in one pass.
func selectedInputLines(s monitorStatus, details io.Writer, width int) (string, string) {
	fit := func(full, short string) string {
		if width > 0 && len(full) > width {
			return short
		}
		return full
	}
	switch {
	case s.Modules == nil:
		return "Built-ins: roster unknown", fit("Selected inputs   module roster not reported", "Inputs: no module roster")
	case len(s.Modules) > maxInputEvidenceModules:
		return "Built-ins: roster unknown", fit("Selected inputs   roster unknown (exceeds local display limit)", "Inputs: roster too large")
	}
	names, counts := inputModuleLabels(s)
	snapshot := inputSnapshotTime(s.SnapshotTime)
	var empty, unknown, partial, total, ageUnknown int
	var oldest time.Time
	missing := builtinModuleNames()
	var sampled, off, zero, other int
	for i, m := range s.Modules {
		_, builtin := missing[m.Name]
		if builtin {
			missing[m.Name] = false
		} else {
			other++
		}
		unique := builtin && counts[m.Name] == 1
		if m.Enabled != nil && !*m.Enabled {
			if unique {
				off++
			}
			continue
		}
		total++
		var in monitorInputs
		reason := ""
		switch {
		case names[i] == "" || counts[names[i]] > 1 || m.Enabled == nil ||
			json.Unmarshal(m.Input, &in) != nil || !in.valid() ||
			(!snapshot.IsZero() && in.LastReceipt != nil && in.LastReceipt.After(snapshot)):
			unknown++
			reason = "unknown"
		case *in.Samples == 0:
			empty++
			if unique {
				zero++
			}
			reason = "no samples"
		default:
			if unique {
				sampled++
			}
			if _, ok := inputReceiptAge(snapshot, *in.LastReceipt); !ok {
				ageUnknown++
			} else if oldest.IsZero() || in.LastReceipt.Before(oldest) {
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
	// As in the saved report, a collision after terminal formatting means
	// ambiguous, even when neither supplied name was an exact catalog key.
	var absent int
	for _, m := range allModules {
		if missing[m.Name] && counts[m.Name] <= 1 {
			absent++
		} else if counts[m.Name] > 1 {
			missing[m.Name] = false
		}
	}
	roster := builtinInputLine(width, sampled, absent, off, zero, other)
	if details != nil {
		if age, ok := inputReceiptAge(snapshot, oldest); ok {
			fmt.Fprintf(details, "  Oldest age among measured selected-input receipts: %s at engine snapshot.\n", age)
			fmt.Fprintln(details, "  Compare each source with its cadence. Module execution is not measured.")
		}
		if ageUnknown != 0 {
			fmt.Fprintf(details, "  Selected-input receipt age unknown for %d sampled module(s).\n", ageUnknown)
		}
		if absent > 0 {
			writeAbsentInputs(details, missing)
		}
	}
	if len(s.Modules) == 0 {
		return roster, fit("Selected inputs   empty module roster", "Inputs: empty module roster")
	}
	if total == 0 {
		return roster, ""
	}
	var summary string
	if ageUnknown != 0 {
		summary = fmt.Sprintf("Inputs: receipt age unknown %d; gaps since start %d; no samples %d; unknown %d", ageUnknown, partial, empty, unknown)
	} else {
		summary = fmt.Sprintf("Selected inputs   no samples %d   gaps since start %d   unknown %d", empty, partial, unknown)
	}
	if width <= 0 || len(summary) <= width {
		return roster, summary
	}
	// Keep all module counts visible down to the 32-column content minimum.
	return roster, fmt.Sprintf("Inputs: gaps %d, no samples %d\nUnknown %d | age unknown %d", partial, empty, unknown, ageUnknown)
}

func builtinInputLine(width, sampled, absent, off, empty, other int) string {
	// Sampled and absent are disjoint. Their sum cannot exceed the catalog
	// size, which keeps the first two counts within 32 columns for 16 entries.
	n := len(allModules)
	line := fmt.Sprintf("Built-ins %d/%d sampled %d absent", sampled, n, absent)
	unknown := n - sampled - absent - off - empty
	states := fmt.Sprintf(" | %d off %d empty %d unknown", off, empty, unknown)
	if width > 0 && len(line)+len(states) > width {
		return line
	}
	line += states
	extra := fmt.Sprintf(" | %d other", other)
	if width > 0 && len(line)+len(extra) > width {
		return line
	}
	return line + extra
}

func writeAbsentInputs(w io.Writer, missing map[string]bool) {
	line := "  Absent from reply"
	for _, m := range allModules {
		if !missing[m.Name] {
			continue
		}
		if len(line)+2+len(m.Name) > 80 {
			fmt.Fprintln(w, line)
			line = "  "
		}
		line += "  " + m.Name
	}
	fmt.Fprintln(w, line)
}

func fileReaderStatus(raw json.RawMessage, details io.Writer) string {
	text, _ := fileReaderRows(raw, details, 0)
	return text
}

func fileReaderRows(raw json.RawMessage, details io.Writer, width int) (string, []string) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", nil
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
		RecordsLeft   uint64     `json:"records_left_out"`
		FilesLeft     uint64     `json:"files_left_out"`
	}
	if json.Unmarshal(raw, &f) != nil || f.Active == nil || f.Waiting == nil || f.Impaired == nil || f.Starts == nil || f.Interruptions == nil || f.Reopens == nil || f.Lines == nil || f.Unconfirmed == nil || f.Partial == nil ||
		*f.Active > *f.Starts || *f.Waiting > *f.Active || *f.Impaired > *f.Active || *f.Impaired > *f.Interruptions || *f.Unconfirmed > *f.Lines || (*f.Lines == 0) != (f.Last == nil) || (f.Last != nil && f.Last.IsZero()) {
		return "File readers   unknown", nil
	}
	if details != nil {
		last := "none"
		if f.Last != nil {
			last = f.Last.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(details, "  FILE READERS  %d starts, %d interruptions, %d reopens, %d unfinished at boundaries\n", *f.Starts, *f.Interruptions, *f.Reopens, *f.Partial)
		fmt.Fprintf(details, "  %d lines, %d unconfirmed. Latest receipt across readers %s.\n", *f.Lines, *f.Unconfirmed, last)
		if f.RecordsLeft > 0 || f.FilesLeft > 0 {
			fmt.Fprintf(details, "  Not read: %d records and %d files, over a limit or damaged.\n", f.RecordsLeft, f.FilesLeft)
		}
		fmt.Fprintln(details, "  Unconfirmed includes filtered lines and publish errors. Earlier coverage and downstream delivery remain unknown.")
	}
	return layoutReaderCounts(width, *f.Impaired, *f.Waiting, *f.Active, *f.Unconfirmed)
}
