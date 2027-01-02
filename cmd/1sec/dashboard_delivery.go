package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Two optional parts of the existing status response. Alert notifications
// and the response dispatcher have separate queues and separate counters.
type statusDelivery struct {
	RemoteSources json.RawMessage `json:"remote_sources"`
	AlertWebhooks json.RawMessage `json:"alert_webhooks"`
	AlertOutputs  json.RawMessage `json:"alert_outputs"`
}

type deliveryView struct {
	details  []string
	warnings []string
}

var remoteNames = map[string]string{"okta": "Okta", "keycloak": "Keycloak", "entra": "Entra ID", "office365": "Microsoft 365", "aws_posture": "AWS", "aws_s3": "AWS log files", "cluster_posture": "Kubernetes cluster", "imap": "Mailbox"}

func (s statusDelivery) view(width int) deliveryView {
	var v deliveryView
	v.polls(s.RemoteSources)
	v.alerts(s.AlertWebhooks, width)
	v.outputs(s.AlertOutputs)
	return v
}

// Only documented source kinds and poll states can appear on screen. Count
// poll rows rather than inferring how many distinct accounts were covered.
func (v *deliveryView) polls(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var rows []json.RawMessage
	if len(raw) > 64<<10 || json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 512 {
		v.details = append(v.details, "  Remote polls unknown")
		v.warnings = append(v.warnings, "Remote polls unknown")
		return
	}
	if len(rows) == 0 {
		v.details = append(v.details, "  Remote polls  None listed")
		return
	}
	current := 0
	totals := make(map[string]int)
	for _, rawRow := range rows {
		var item struct{ Kind, State string }
		key := "Other  unknown"
		if json.Unmarshal(rawRow, &item) == nil && remoteNames[item.Kind] != "" {
			name := remoteNames[item.Kind]
			state := "unknown"
			switch item.State {
			case "current":
				current++
				state = "current"
			case "overdue", "stopped", "partial", "partial_response", "rate_limited", "clock_behind", "log_off",
				"catching_up", "checkpoint_failed", "publish_failed", "fetch_failed",
				"client_refused", "token_refused", "role_missing":
				state = strings.ReplaceAll(item.State, "_", " ")
			}
			key = name + "  " + state
		}
		totals[key]++
	}
	title := fmt.Sprintf("Remote polls %d/%d current", current, len(rows))
	v.details = append(v.details, "  "+title)
	if current < len(rows) {
		v.warnings = append(v.warnings, title)
	}
	for _, key := range slices.Sorted(maps.Keys(totals)) {
		v.details = append(v.details, fmt.Sprintf("  %d  %s", totals[key], key))
	}
}

func (v *deliveryView) alerts(raw json.RawMessage, width int) {
	if len(raw) == 0 {
		return
	}
	if string(raw) == "null" {
		v.details = append(v.details, "  Alert webhooks  None listed")
		return
	}
	var fields map[string]json.RawMessage
	if len(raw) > 16<<10 || json.Unmarshal(raw, &fields) != nil || len(fields) == 0 {
		v.details = append(v.details, "  Alert webhooks unknown")
		v.warnings = append(v.warnings, "Alert webhooks unknown")
		return
	}
	count := func(key string) *uint64 {
		var n *uint64
		if json.Unmarshal(fields[key], &n) != nil {
			return nil
		}
		return n
	}
	depth, capacity := count("queue_depth"), count("queue_capacity")
	if depth != nil && capacity != nil && *depth > *capacity {
		depth, capacity = nil, nil
	}
	waiting, held, dead, open := count("waiting"), count("held"), count("dead_letters"), count("open_circuits")
	delivered := count("delivered")
	var stored *bool
	if json.Unmarshal(fields["stored"], &stored) != nil {
		stored = nil
	}

	// Keep a backlog distinct from failures. The displayed HTTP count is
	// cumulative, while queue, hold and dead-letter counts are gauges.
	v.details = append(v.details, "  ALERT WEBHOOKS")
	partial := false
	var line string
	add := func(text string) {
		if line != "" && width > 0 && len(line)+3+len(text) > width {
			v.details = append(v.details, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += "  " + text
	}
	for _, m := range []struct {
		label string
		value *uint64
	}{
		{"Queued", depth}, {"Capacity", capacity}, {"Waiting", waiting}, {"Held", held},
		{"Dead letters", dead}, {"Open circuits", open}, {"HTTP 2xx", delivered},
	} {
		value := "?"
		if m.value == nil {
			partial = true
		} else {
			value = strconv.FormatUint(*m.value, 10)
		}
		if width > 0 && len(m.label)+3+len(value) > width {
			add(m.label)
			add(value)
		} else {
			add(m.label + " " + value)
		}
	}
	storage := "?"
	if stored == nil {
		partial = true
	} else if *stored {
		storage = "on"
	} else {
		storage = "off"
	}
	add("Disk queue " + storage)
	v.details = append(v.details, line, "  HTTP 2xx since engine start.", "  Receiver action unknown.")
	for _, m := range []struct {
		label string
		value *uint64
	}{
		{"dead letters", dead}, {"open circuits", open}, {"held", held}, {"waiting", waiting},
	} {
		if m.value != nil && *m.value > 0 {
			warning := fmt.Sprintf("Alert webhooks %s %d", m.label, *m.value)
			if width > 0 && len(warning) > width {
				warning = "Alert webhooks " + m.label
			}
			v.warnings = append(v.warnings, warning)
			return
		}
	}
	if partial {
		v.warnings = append(v.warnings, "Alert webhooks partial")
	}
}

// outputs shows the mail, syslog and search servers of alerts.outputs. The
// reason of a failure stays in "1sec enforce webhooks stats".
func (v *deliveryView) outputs(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var rows []struct {
		Type                           string `json:"type"`
		Sent, Waiting, Failed, Dropped uint64
		Failing                        bool
	}
	if len(raw) > 64<<10 || json.Unmarshal(raw, &rows) != nil || len(rows) > 64 {
		v.details = append(v.details, "  Alert outputs unknown")
		v.warnings = append(v.warnings, "Alert outputs unknown")
		return
	}
	for i, row := range rows {
		name := fmt.Sprintf("Alert output %d", i+1)
		if slices.Contains(core.AlertOutputTypes(), row.Type) {
			name += " " + row.Type
		}
		state := "ok"
		if row.Failing || row.Failed+row.Dropped > 0 {
			state = "not delivering"
			if !row.Failing {
				state = "lost alerts"
			}
			v.warnings = append(v.warnings, strings.ToLower(name[:1])+name[1:]+": "+state)
		}
		v.details = append(v.details, fmt.Sprintf("  %s  %s   Sent %d   Waiting %d   Failed %d   Dropped %d", name, state, row.Sent, row.Waiting, row.Failed, row.Dropped))
	}
}

func writeStatusDelivery(w io.Writer, status map[string]any) {
	var s statusDelivery
	if value, ok := status["remote_sources"]; ok {
		s.RemoteSources, _ = json.Marshal(value)
	}
	if value, ok := status["alert_webhooks"]; ok {
		s.AlertWebhooks, _ = json.Marshal(value)
	}
	if value, ok := status["alert_outputs"]; ok {
		s.AlertOutputs, _ = json.Marshal(value)
	}
	for _, line := range s.view(78).details {
		fmt.Fprintln(w, line)
	}
}
