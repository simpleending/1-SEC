package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// sourceWatchLine says which log sources stopped. It is empty for an engine
// that does not watch them.
func sourceWatchLine(status map[string]any) string {
	data, _ := json.Marshal(status["source_watch"])
	var s *core.SourceWatchStatus
	if json.Unmarshal(data, &s) != nil || s == nil {
		return ""
	}
	line := fmt.Sprintf("%d watched", s.Sources)
	if s.Learning > 0 {
		line += fmt.Sprintf(", %d without a known quiet time yet", s.Learning)
	}
	if s.Omitted > 0 {
		line += yellow(fmt.Sprintf(", %d NOT watched (too many)", s.Omitted))
	}
	if s.Problem != "" {
		line += ", " + yellow(core.PlainText(s.Problem, 200))
	}
	if len(s.Silent) == 0 {
		return line
	}
	var silent []string
	for i, source := range s.Silent {
		if i == 5 {
			silent = append(silent, fmt.Sprintf("and %d more", len(s.Silent)-i))
			break
		}
		what := "quiet"
		if source.Kind == "unreadable" {
			what = "cannot be read"
		}
		silent = append(silent, fmt.Sprintf("%s %s since %s", core.PlainText(source.Source, 100), what, source.Since.Local().Format("2006-01-02 15:04")))
	}
	return line + ", " + red(strings.Join(silent, "; "))
}

func aliveLine(status map[string]any) string {
	data, _ := json.Marshal(status["alive_call"])
	var s *core.AliveStatus
	if json.Unmarshal(data, &s) != nil || s == nil {
		return ""
	}
	last := "never answered yet"
	if s.LastOK != nil {
		last = "last answer " + s.LastOK.Local().Format(time.DateTime)
	}
	line := core.PlainText(s.Host, 200) + ", " + last
	if s.Failures > 0 {
		line += ", " + yellow(fmt.Sprintf("failed %d times: %s", s.Failures, core.PlainText(s.Problem, 200)))
	}
	return line
}
