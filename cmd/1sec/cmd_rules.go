package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/sigma"
)

type rulesReport struct {
	Loaded  int                 `json:"loaded"`
	Refused []sigma.Refused     `json:"refused"`
	Sources []sigma.SourceCount `json:"sources"`
	Events  int                 `json:"events,omitempty"`
	Matches []ruleMatch         `json:"matches,omitempty"`
}

type ruleMatch struct {
	Event int    `json:"event"` // line number
	Rule  string `json:"rule"`
	ID    string `json:"id,omitempty"`
	Level string `json:"level"`
}

// cmdRules checks the operator's own rules offline. It never contacts an engine.
func cmdRules(args []string) {
	if len(args) == 0 || args[0] != "check" {
		cmdHelp("rules")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	events := fs.String("events", "", "Also run the rules on this file, one JSON event per line")
	strict := fs.Bool("strict", false, "Exit with 1 when any rule is refused")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	paths := parseMixedFlags(fs, args[1:])
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, red("error: ")+"name a rule file or folder")
		os.Exit(1)
	}
	report, err := checkRules(paths, *events)
	if err != nil {
		fmt.Fprintln(os.Stderr, red("error: ")+err.Error())
		os.Exit(1)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printRulesReport(os.Stdout, report)
	}
	if report.Loaded == 0 || *strict && len(report.Refused) > 0 {
		os.Exit(1)
	}
}

// parseMixedFlags allows flags before and after the paths.
func parseMixedFlags(fs *flag.FlagSet, args []string) []string {
	var paths []string
	for len(args) > 0 {
		_ = fs.Parse(args) // flag.ExitOnError
		if args = fs.Args(); len(args) > 0 {
			paths, args = append(paths, args[0]), args[1:]
		}
	}
	return paths
}

func checkRules(paths []string, events string) (rulesReport, error) {
	set, refused, err := sigma.Load(paths, nil)
	if err != nil {
		return rulesReport{}, err
	}
	report := rulesReport{Loaded: set.Len(), Refused: refused, Sources: set.Sources()}
	if events == "" {
		return report, nil
	}
	f, err := os.Open(events) // #nosec G304 -- the operator names the file
	if err != nil {
		return report, err
	}
	defer f.Close()
	in := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := in.ReadSlice('\n')
		if len(line) > 0 && !errors.Is(err, bufio.ErrBufferFull) {
			if len(line) == 1 {
				report.Events++
				continue
			}
			report.Events++
			var event core.SecurityEvent
			if bad := json.Unmarshal(line, &event); bad != nil {
				return report, fmt.Errorf("%s line %d is not an event: %w", events, report.Events, bad)
			}
			if event.Timestamp.IsZero() {
				event.Timestamp = time.Now()
			}
			for _, rule := range set.Match(core.RuleEvent(&event), event.Timestamp) {
				report.Matches = append(report.Matches, ruleMatch{report.Events, rule.Title, rule.ID, rule.Level})
			}
		}
		if errors.Is(err, io.EOF) {
			return report, nil
		}
		if err != nil {
			return report, fmt.Errorf("%s line %d: %w", events, report.Events+1, err)
		}
	}
}

func printRulesReport(w io.Writer, r rulesReport) {
	fmt.Fprintf(w, "%s %d rules can be used\n", green("✓"), r.Loaded)
	for i, s := range r.Sources {
		if i == 20 {
			fmt.Fprintf(w, "  and %d more kinds of source\n", len(r.Sources)-i)
			break
		}
		name := ""
		for _, part := range []string{s.Product, s.Category, s.Service} {
			if part != "" {
				name += part + " "
			}
		}
		if name == "" {
			name = "any "
		}
		fmt.Fprintf(w, "  %5d  %s\n", s.Rules, oneLine(name))
	}
	if len(r.Refused) > 0 {
		fmt.Fprintf(w, "%s %d refused\n", yellow("!"), len(r.Refused))
		for i, f := range r.Refused {
			if i == 50 {
				fmt.Fprintf(w, "  and %d more; use --json to see all\n", len(r.Refused)-i)
				break
			}
			fmt.Fprintf(w, "  %s: %s\n", oneLine(f.File), oneLine(f.Reason))
		}
	}
	if r.Events > 0 {
		fmt.Fprintf(w, "%d events read, %d matches\n", r.Events, len(r.Matches))
		for i, m := range r.Matches {
			if i == 50 {
				fmt.Fprintf(w, "  and %d more; use --json to see all\n", len(r.Matches)-i)
				break
			}
			fmt.Fprintf(w, "  line %d: %s (%s)\n", m.Event, oneLine(m.Rule), m.Level)
		}
	}
}
