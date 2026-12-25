// Package activityhistory keeps a local, explicitly requested checkpoint of the
// aggregate activity report. Nothing in this package reads from or writes to
// the engine, or carries an incident, action, subject, or authenticated scope.
package activityhistory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	inputLimit = 2 << 20
	diskLimit  = 32 << 10
	retention  = 24 * time.Hour
	window     = 15 * time.Minute
	// An explicitly observed expiry is terminal for this checkpoint, even if
	// wall time is corrected backwards later. No capture details are retained.
	expiredMarker = `{"schema":1,"status":"expired"}`
)

var (
	errInvalid     = errors.New("incomplete, unsupported or inconsistent activity summary; checkpoint unchanged")
	errUnavailable = errors.New("no retained historical checkpoint")
	errBadStore    = errors.New("cannot verify private activity history; leave it in place for review")
	errSkew        = errors.New("clock precedes stored checkpoint; history is unavailable")
)

type group struct {
	Relationship string    `json:"relationship"`
	Provenance   string    `json:"provenance"`
	Samples      int       `json:"samples"`
	Kinds        []string  `json:"kinds"`
	First        time.Time `json:"first_receipt"`
	Last         time.Time `json:"last_receipt"`
}
type summary struct {
	Retained  int     `json:"retained_rows"`
	Conflicts int     `json:"retained_conflicts"`
	Total     int     `json:"total_reported_groups"`
	Groups    []group `json:"groups"`
}
type checkpoint struct {
	Schema     int       `json:"schema"`
	Status     string    `json:"status"`
	Assessment string    `json:"relationship_assessment"`
	SavedAt    time.Time `json:"saved_at"`
	Summary    summary   `json:"summary"`
}

func member(x string, options ...string) bool { return slices.Contains(options, x) }
func validSummary(s summary, at time.Time) bool {
	if at.IsZero() || s.Retained < 0 || s.Retained > 4096 || s.Conflicts < 0 || s.Conflicts > s.Retained ||
		s.Total < 0 || s.Total > 6*(s.Retained-s.Conflicts) || s.Groups == nil || len(s.Groups) != min(s.Total, 32) {
		return false
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		if !member(g.Relationship, "file", "request", "agent run", "process", "session") || !member(g.Provenance, "reported", "authenticated_sensor_transport", "local_polling", "local_realtime") ||
			g.Samples < 2 || g.Samples > s.Retained-s.Conflicts || g.First.IsZero() || g.Last.Before(g.First) || g.Last.After(at) ||
			at.Sub(g.First) >= window || len(g.Kinds) == 0 || len(g.Kinds) > 8 || len(g.Kinds) > g.Samples {
			return false
		}
		seen := map[string]bool{}
		for _, k := range g.Kinds {
			if !member(k, "process", "file", "network", "agent", "identity", "request", "artifact", "startup") || seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	return true
}

// Projection is an allowlist, not an archive of the inbound JSON. An older
// producer missing conflict information cannot be treated as reporting zero.
func project(data []byte, at time.Time) (summary, error) {
	// JSON permits surrounding ASCII whitespace. Trim it only after Run has
	// enforced the total input cap; both passes inspect the same document.
	data = bytes.Trim(data, " \t\r\n")
	if uniqueProjectedKeys(data) != nil {
		return summary{}, errInvalid
	}
	var src struct {
		Status   string `json:"status"`
		Activity *struct {
			Retained  *int    `json:"retained"`
			Conflicts *int    `json:"retained_relationship_conflicts"`
			Total     *int    `json:"total_groups"`
			Groups    []group `json:"groups"`
		} `json:"activity"`
	}
	if e := json.Unmarshal(data, &src); e != nil || src.Activity == nil || !member(src.Status, "", "running") {
		return summary{}, errInvalid
	}
	a := src.Activity
	if a.Retained == nil || a.Conflicts == nil || a.Total == nil {
		return summary{}, errInvalid
	}
	s := summary{*a.Retained, *a.Conflicts, *a.Total, a.Groups}
	if !validSummary(s, at) {
		return summary{}, errInvalid
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		g.First = g.First.UTC()
		g.Last = g.Last.UTC()
		slices.Sort(g.Kinds)
	}
	// The same aggregate report in a different order is not a new observation.
	sort.Slice(s.Groups, func(i, j int) bool {
		a, b := s.Groups[i], s.Groups[j]
		if a.Relationship != b.Relationship {
			return a.Relationship < b.Relationship
		}
		if a.Provenance != b.Provenance {
			return a.Provenance < b.Provenance
		}
		if !a.First.Equal(b.First) {
			return a.First.Before(b.First)
		}
		if !a.Last.Equal(b.Last) {
			return a.Last.Before(b.Last)
		}
		if a.Samples != b.Samples {
			return a.Samples < b.Samples
		}
		return strings.Join(a.Kinds, "/") < strings.Join(b.Kinds, "/")
	})
	return s, nil
}

func decodeDisk(data []byte) (checkpoint, error) {
	var c checkpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&c); e != nil || dec.Decode(&struct{}{}) != io.EOF || c.Schema != 1 || c.Status != "historical_advisory_only" || c.Assessment != "unverified_relationship" || !validSummary(c.Summary, c.SavedAt) {
		return c, errBadStore
	}
	encoded, e := json.Marshal(c)
	if e != nil || !bytes.Equal(encoded, data) {
		return c, errBadStore
	}
	return c, nil
}

// Run is an offline operator command. Save never connects to any service;
// the caller chooses the existing private directory and supplies a report.
// Show never reads stdin; it cannot refresh timestamps or contact a provider.
// An explicit show of an expired checkpoint atomically replaces it with a
// content-free marker using the same verified private storage boundary.
func Run(args []string, in io.Reader, out io.Writer, clock func() time.Time) error {
	if len(args) != 2 || !member(args[0], "save", "show") {
		return errors.New("usage: 1sec correlator history <save|show> <private-directory>")
	}
	var raw []byte
	var err error
	if args[0] == "save" {
		raw, err = io.ReadAll(io.LimitReader(in, inputLimit+1))
		if err != nil || len(raw) > inputLimit {
			return errInvalid
		}
	}
	// Observe wall time after the pipe is read, not when the pipeline was launched.
	now := clock().UTC()
	if now.IsZero() {
		return errSkew
	}
	var incoming summary
	if args[0] == "save" {
		incoming, err = project(raw, now)
		if err != nil {
			return err
		}
	}
	var shown []byte
	var unchanged, expired bool
	err = withStore(args[1], func(previous []byte) ([]byte, error) {
		if bytes.Equal(previous, []byte(expiredMarker)) {
			// Expiry leaves no summary to expose or refresh; only an explicit
			// save of a newly accepted report can replace this marker.
			previous = nil
		}
		var prior checkpoint
		if previous != nil {
			p, e := decodeDisk(previous)
			if e != nil {
				return nil, e
			}
			prior = p
			if now.Before(p.SavedAt) {
				return nil, errSkew
			}
		}
		if args[0] == "show" {
			if previous == nil {
				return nil, errUnavailable
			}
			if now.Sub(prior.SavedAt) >= retention {
				expired = true
				return []byte(expiredMarker), nil
			}
			// Re-encode only our closed projection, never disk-supplied extra fields.
			shown, _ = json.MarshalIndent(prior, "", "  ")
			return nil, nil
		}
		if previous != nil && now.Sub(prior.SavedAt) < retention {
			a, _ := json.Marshal(incoming)
			b, _ := json.Marshal(prior.Summary)
			if bytes.Equal(a, b) {
				unchanged = true
				return nil, nil
			}
		}
		c := checkpoint{1, "historical_advisory_only", "unverified_relationship", now, incoming}
		data, e := json.Marshal(c)
		if e != nil || len(data) > diskLimit {
			return nil, errBadStore
		}
		return data, nil
	})
	if err != nil {
		return err
	}
	if expired {
		return errUnavailable
	}
	if args[0] == "show" {
		_, err = fmt.Fprintln(out, string(shown))
	} else if unchanged {
		_, err = fmt.Fprintln(out, "Unchanged; original checkpoint time retained.")
	} else {
		_, err = fmt.Fprintln(out, "Saved one local advisory checkpoint. Earlier checkpoint, if any, replaced.")
	}
	return err
}
