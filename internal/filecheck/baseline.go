package filecheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxSaved = 64 << 20

// key tells two findings apart. The line is left out, because it moves with every
// edit. The detail is in it, so that one more open port is a new finding.
func (f *Finding) key() string {
	return strings.Join([]string{f.Check, f.Status, f.File, f.Resource, f.Detail}, "\x00")
}

// ReadReport reads a saved JSON report.
func ReadReport(saved io.Reader) (*Report, error) {
	data, err := io.ReadAll(io.LimitReader(saved, maxSaved+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSaved {
		return nil, fmt.Errorf("the saved result is larger than %d MiB", maxSaved>>20)
	}
	if data, err = plainText(data); err != nil {
		return nil, err
	}
	var old Report
	if err := json.Unmarshal(data, &old); err != nil {
		return nil, fmt.Errorf("the saved result is no JSON report: %w", err)
	}
	if old.Format != Format {
		return nil, errors.New("the saved result was not made with --json of this check")
	}
	return &old, nil
}

// KeepNew leaves only the findings that a saved JSON report does not have.
func (r *Report) KeepNew(saved io.Reader) error {
	old, err := ReadReport(saved)
	if err != nil {
		return err
	}
	switch {
	case old.Cluster != r.Cluster:
		return errors.New("one result is of files and the other of a cluster")
	case old.GitHub != r.GitHub:
		return errors.New("the saved result is not about the same GitHub repository")
	case old.NewOnly:
		return errors.New("the saved result was made with --new-only itself, so it does not have everything")
	case old.Dropped > 0:
		return errors.New("the saved result is not complete")
	}
	known := map[string]int{}
	for i := range old.Findings {
		known[old.Findings[i].key()]++
	}
	kept := []Finding{}
	r.Summary.Fail, r.Summary.Unknown, r.System.Fail, r.System.Unknown = 0, 0, 0, 0
	for _, f := range r.Findings {
		if f.Status != Skipped {
			if known[f.key()] > 0 {
				known[f.key()]--
				continue
			}
			total := &r.Summary
			if f.System {
				total = &r.System
			}
			if f.Status == Fail {
				total.Fail++
			} else {
				total.Unknown++
			}
		}
		kept = append(kept, f)
	}
	r.Findings, r.NewOnly = kept, true
	return nil
}
