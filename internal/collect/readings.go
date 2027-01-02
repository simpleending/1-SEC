package collect

import (
	"fmt"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var readerProblems = map[string]string{
	"start_failed":         "the file is missing, or 1-SEC may not read it",
	"reader_stopped":       "its reader stopped",
	"reader_impaired":      "reading it fails",
	"reader_check_overdue": "its reader does not answer",
}

// A source in the cloud misses a poll now and then, or has to wait for its turn.
const remotePatience = time.Hour

// Readings tells the source watch about every configured source.
func (m *Manager) Readings(cfg core.CollectorsConfig) []core.SourceReading {
	rows := m.SourceCoverage(cfg, time.Now()).Rows
	out := make([]core.SourceReading, 0, len(rows))
	m.mu.Lock()
	collectors := append([]Collector(nil), m.collectors...) // in the order of the settings
	m.mu.Unlock()
	for i, row := range rows {
		s := cfg.Sources[i]
		r := core.SourceReading{
			Key:         "log\x00" + s.Type + "\x00" + s.LogPath + s.Listen + "\x00" + s.Tag + strings.Join(s.Containers, "\x00"),
			Name:        fmt.Sprintf("the %s source %s", s.Type, s.LogPath),
			Label:       fmt.Sprintf("%s (source %d)", s.Type, i+1),
			Path:        s.LogPath,
			ExpectEvery: s.ExpectEvery,
		}
		if s.LogPath == "" {
			r.Name = "the " + s.Type + " source"
		}
		if len(s.Containers) > 0 {
			r.Name = "the " + s.Type + " source of the containers " + strings.Join(s.Containers, ", ")
		}
		if s.Listen != "" {
			r.Name += " on " + s.Listen
		}
		if row.Lines != nil {
			r.Lines = *row.Lines
		}
		if pollsRemote(s.Type) {
			r.Path, r.Patience = s.Type+":"+s.LogPath, remotePatience
			if i < len(collectors) {
				r.Problem = remoteProblem(collectors[i], time.Now())
			}
		} else {
			r.Problem = readerProblems[row.Reason]
		}
		out = append(out, r)
	}
	return out
}

func remoteProblem(c Collector, now time.Time) string {
	state := "unknown"
	switch c := c.(type) {
	case *awsAccounts:
		return c.problem(now)
	case *GitHubCollector:
		state, _ = c.pollState(now)
	case *EntraCollector:
		if state = c.pollState(now); state == "log_off" {
			return "" // without a paid licence there is only the audit log, and that one is read
		}
	case interface{ pollState(time.Time) string }: // every other one
		state = c.pollState(now)
	}
	if state == "unknown" || state == "current" || state == "catching_up" {
		return ""
	}
	return "the last call ended with " + state
}
