package main

import "testing"

func TestExportFiltersBeforeItsLimit(t *testing.T) {
	alerts := []any{}
	for range 5 {
		alerts = append(alerts, map[string]any{"module": "injection_shield"})
	}
	alerts = append(alerts, map[string]any{"id": "rare", "module": "ransomware"})
	for _, c := range []struct {
		module      string
		limit, rows int
	}{
		{"ransomware", 2, 1}, // older than the limit reaches
		{"injection_shield", 2, 2},
		{"injection_shield", 5, 5},
		{"", 5, 5},
		{"", 6, 6},
		{"", 1000, 6},
		{"auth_fortress", 1, 0},
	} {
		rows := selectExportAlerts(alerts, c.module, c.limit)
		if len(rows) != c.rows {
			t.Errorf("%+v: %d rows", c, len(rows))
		}
	}
}
