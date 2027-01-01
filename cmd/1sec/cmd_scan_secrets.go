package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/secretscan"
)

func scanSecrets(args []string, out, notes io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan secrets", flag.ContinueOnError)
	fs.SetOutput(notes)
	o := scanOptions{maxDays: 1}
	var exclude commaList
	history := fs.Bool("history", false, "Also read every version in the Git history")
	staged := fs.Bool("staged", false, "Read only what the next Git commit adds")
	hook := fs.Bool("install-hook", false, "Write a Git hook that checks each commit")
	known := fs.String("known-findings", "", "File with fingerprints that were looked at")
	writeKnown := fs.String("write-known-findings", "", "Write the findings of this scan to a new file")
	reason := fs.String("reason", "", "Why these findings may stay, for --write-known-findings")
	asJSON := fs.Bool("json", false, "Same as --format json")
	fs.StringVar(&o.failOn, "fail-on", "medium", "Lowest severity that gives exit code 2")
	fs.StringVar(&o.format, "format", "table", "table, json or sarif")
	fs.StringVar(&o.output, "output", "", "Write the result to a file")
	fs.BoolVar(&o.allowUnchecked, "allow-unchecked", false, "Exit 0 although something was not read")
	fs.Var(&exclude, "exclude", "Folder or file below the project to leave out; can be repeated")
	target, err := oneTarget(fs, args, "a folder or a file")
	if err != nil {
		return 1, err
	}
	if *asJSON {
		o.format = "json"
	}
	if err := o.check(); err != nil {
		return 1, err
	}
	if *staged && (*history || len(exclude) > 0) {
		return 1, errors.New("--staged cannot be used with --history or --exclude")
	}
	if *hook {
		program, err := os.Executable()
		if err != nil {
			return 1, errors.New("the path of this program is unknown")
		}
		where, err := secretscan.InstallHook(target, program)
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "Wrote %s. Each commit of this copy of the project is checked from now on.\n", oneLine(where))
		return scanClean, nil
	}
	if *writeKnown != "" && len(strings.Fields(*reason)) == 0 {
		return 1, errors.New("--write-known-findings needs --reason, so that others can check it later")
	}
	options := secretscan.Options{History: *history, Staged: *staged}
	for _, x := range exclude {
		options.Exclude = append(options.Exclude, strings.Trim(filepath.ToSlash(filepath.Clean(x)), "/"))
	}
	if *known != "" {
		if options.Known, err = secretscan.ReadKnown(*known); err != nil {
			return 1, err
		}
	}
	r, err := secretscan.Scan(target, options)
	if err != nil {
		return 1, err
	}
	if *writeKnown != "" {
		if err := secretscan.WriteKnown(*writeKnown, *reason, r.Findings); err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "Wrote %d findings to %s. A new secret in the same setting of the same file gets the same fingerprint as an old password there.\n", len(r.Findings), oneLine(*writeKnown))
		return scanClean, nil
	}
	code := secretExit(r, o)
	err = writeTo(o.output, out, func(w io.Writer) error {
		switch o.format {
		case "json":
			e := json.NewEncoder(w)
			e.SetIndent("", "  ")
			return e.Encode(struct {
				*secretscan.Report
				ExitCode int `json:"exit_code"`
			}{r, code})
		case "sarif":
			var results []scanResult
			for _, f := range r.Findings {
				p := f.Places[0]
				severity := f.Severity
				if f.Untracked {
					severity = "low"
				}
				results = append(results, scanResult{rule: "secret/" + f.Kind, title: f.Title, severity: severity, message: secretState(f), file: p.File, line: p.Line, fingerprint: f.Fingerprint})
			}
			return scanSARIF(w, results, secretUnchecked(r))
		}
		secretTable(w, r, options)
		return nil
	})
	if err != nil {
		return 1, fmt.Errorf("writing the output: %w", err)
	}
	return code, nil
}

func secretExit(r *secretscan.Report, o scanOptions) int {
	order := []string{"low", "medium", "high", "critical"}
	for _, f := range r.Findings {
		// A file that Git does not know, such as a local .env, stays on this computer.
		if o.failOn != "never" && !f.Untracked && slices.Index(order, f.Severity) >= slices.Index(order, o.failOn) {
			return scanFound
		}
	}
	if len(r.Unchecked) > 0 && !o.allowUnchecked {
		return scanUnchecked
	}
	return scanClean
}

func secretState(f secretscan.Finding) string {
	text := f.Title
	if f.Gone {
		p := f.Places[0]
		text += fmt.Sprintf(" in the history since commit %.12s (%s). It is gone from the files, but every copy of the history has it. Replace it where it was made", p.Commit, p.When.Format("2006-01-02"))
	} else if f.Untracked {
		text += " in a file that is not part of the Git project. Keep it that way"
	} else {
		text += ". Replace it where it was made, then take it out of the file"
	}
	return text + "."
}

func secretUnchecked(r *secretscan.Report) (out []string) {
	for _, u := range r.Unchecked {
		if u.Path == "" {
			out = append(out, u.Reason)
		} else {
			out = append(out, u.Path+": "+u.Reason)
		}
	}
	return out
}

func secretTable(w io.Writer, r *secretscan.Report, o secretscan.Options) {
	line := func(format string, args ...any) { fmt.Fprintln(w, oneLine(fmt.Sprintf(format, args...))) }
	read := fmt.Sprintf("%d files", r.Files)
	if o.Staged {
		read = fmt.Sprintf("%d files of the next commit", r.Files)
	} else if o.History {
		read += fmt.Sprintf(" and %d older file versions in %d commits", r.Versions, r.Commits)
	}
	line("Read %s.", read)
	if n := r.Binary + r.Skipped + r.Links; n > 0 {
		line("Left out: %d binary files, %d folders with copies of other projects or named with --exclude, %d links.", r.Binary, r.Skipped, r.Links)
	}
	if r.Known > 0 {
		line("%d findings are in the list of known findings and are not shown.", r.Known)
	}
	if !o.History && !o.Staged {
		line("The Git history was not read. Add --history for that.")
	}
	fmt.Fprintln(w)
	if len(r.Findings) == 0 {
		line("No secret was found in what was read.")
	} else {
		line("%s. The secrets themselves are not shown.", bold(fmt.Sprintf("%d secrets", len(r.Findings))))
		t := NewTable(w, "SEVERITY", "KIND", "PLACE", "STATE", "FINGERPRINT")
		for _, f := range r.Findings {
			p := f.Places[0]
			place := fmt.Sprintf("%s:%d", p.File, p.Line)
			if p.Commit != "" {
				place += fmt.Sprintf(" in %.12s", p.Commit)
			}
			if n := len(f.Places) + f.More - 1; n > 0 {
				place += fmt.Sprintf(" and %d more", n)
			}
			state := "in the files"
			if f.Gone {
				state = "only in the history"
			} else if f.Untracked {
				state = "not in Git"
			} else if o.Staged {
				state = "in the next commit"
			}
			t.AddRow(f.Severity, f.Title, place, state, f.Fingerprint)
		}
		t.Render()
		line("A secret in a shared project counts as known to others. Replace it first, then take it out.")
	}
	if list := secretUnchecked(r); len(list) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d things were not read:", len(list))))
		for i, u := range list {
			if i == 50 {
				line("  and %d more; use --format json for all", len(list)-i)
				break
			}
			line("  %s", u)
		}
	}
}
