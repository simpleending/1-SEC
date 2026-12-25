package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// everyAlert is above any useful alerts.max_store. The engine returns what it has.
const everyAlert = 10_000_000

// alertField reads one text of an alert that came from the engine.
func alertField(alert map[string]any, name string) string {
	if value, ok := alert[name]; ok && value != nil {
		return fmt.Sprint(value)
	}
	return ""
}

func alertSource(alert map[string]any) string {
	metadata, _ := alert["metadata"].(map[string]any)
	return alertField(metadata, "source_ip")
}

// repeats is the same finding about the same address with the same status.
// Without an address it must be about the same file, or say the same.
func repeats(alert map[string]any) string {
	about := alertSource(alert)
	if about == "" {
		metadata, _ := alert["metadata"].(map[string]any)
		if about = alertField(metadata, "affected_path"); about == "" {
			about = alertField(alert, "description")
		}
	}
	return strings.Join([]string{alertField(alert, "module"), alertField(alert, "type"), alertField(alert, "severity"),
		alertField(alert, "title"), alertField(alert, "status"), about}, "\x00")
}

// groupAlerts keeps the newest alert of each kind and adds how often it
// happened. The engine lists the newest first, and so does this.
func groupAlerts(alerts []any) []any {
	groups := make([]any, 0, len(alerts))
	at := map[string]map[string]any{}
	for _, row := range alerts {
		alert := row.(map[string]any)
		key := repeats(alert)
		group := at[key]
		if group == nil {
			group = make(map[string]any, len(alert)+2)
			for name, value := range alert {
				group[name] = value
			}
			group["repeats"] = 0
			at[key] = group
			groups = append(groups, group)
		}
		group["repeats"] = group["repeats"].(int) + 1
		group["first_seen"] = alert["timestamp"]
	}
	return groups
}

// severities counts the rows that a limited list leaves out.
func severities(rows []any) map[string]int {
	count := map[string]int{}
	for _, row := range rows {
		count[alertField(row.(map[string]any), "severity")]++
	}
	return count
}

func seriousOnes(count map[string]int) string {
	var serious []string
	for _, severity := range []string{"CRITICAL", "HIGH"} {
		if count[severity] > 0 {
			serious = append(serious, fmt.Sprintf("%d %s", count[severity], severity))
		}
	}
	if len(serious) == 0 {
		return ""
	}
	return ", with " + strings.Join(serious, " and ")
}

// sameAlerts returns the IDs of the other alerts that repeat the named one.
func sameAlerts(alerts []any, id string) ([]string, error) {
	kind := ""
	for _, row := range alerts {
		if alert := row.(map[string]any); alertField(alert, "id") == id {
			kind = repeats(alert)
		}
	}
	if kind == "" {
		return nil, fmt.Errorf("there is no alert %s", id)
	}
	var ids []string
	for _, row := range alerts {
		if alert := row.(map[string]any); alertField(alert, "id") != id && repeats(alert) == kind {
			ids = append(ids, alertField(alert, "id"))
		}
	}
	return ids, nil
}

// updateAlerts changes one alert after the other, so that each is checked and
// reviewed like a single one. It waits when the engine asks for a slower pace.
func updateAlerts(out io.Writer, ids []string, update func(id string) error) (done int, err error) {
	told := time.Now()
	for _, id := range ids {
		for wait := 50 * time.Millisecond; ; wait = min(2*wait, 2*time.Second) {
			if err = update(id); !errors.Is(err, errSlowDown) {
				break
			}
			time.Sleep(wait)
		}
		if errors.Is(err, errNotFound) {
			continue // deleted in the meantime
		}
		if err != nil {
			return done, err
		}
		done++
		if time.Since(told) > 5*time.Second {
			told = time.Now()
			fmt.Fprintf(out, "  %d of %d\n", done, len(ids))
		}
	}
	return done, nil
}
