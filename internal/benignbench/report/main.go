package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/1sec-project/1sec/internal/reportfile"
)

func ratio(n, total int) string {
	if total == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d", n, total)
}

func writeTable(dst io.Writer, s summary) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "1-SEC   Saved benign benchmark\n%d modules | %d with quiet cases | %d distinct cases\n", len(s.Modules), s.ScoredModules, s.Totals.Inputs)
	if s.ConfirmedSHA256 != "" {
		fmt.Fprintln(&b, "Second run agrees on individual outcomes. Timings use the first run only.")
	}
	fmt.Fprintln(&b, "\nFlags = unexpected / quiet. Misses = absent / expected warnings.")
	fmt.Fprintln(&b, "Unscored = flagged / unscored. A dash means no cases in that group.")
	const line = "%-20s %7v %11s %11s %11s\n"
	fmt.Fprintf(&b, line, "Module", "Cases", "Flags", "Misses", "Unscored")
	row := func(name string, c counts) {
		fmt.Fprintf(&b, line, name, c.Inputs, ratio(c.UnexpectedFlags, c.Quiet), ratio(c.WarningMissing, c.WarningExpected), ratio(c.UnscoredFlags, c.Unscored))
	}
	for _, m := range s.Modules {
		row(m.Module, m.counts)
	}
	row("Total", s.Totals)
	fmt.Fprintln(&b, "\nMedian of five rounds per profile in nanoseconds")
	fmt.Fprintln(&b, "Values near clock cost have limited precision.")
	fmt.Fprintf(&b, "%-20s %7s %9s %9s %9s %7s\n", "Module", "Profile", "p50", "p95", "p99", "Clock")
	for _, m := range s.Modules {
		for i, t := range []timing{m.Spread, m.Repeat} {
			fmt.Fprintf(&b, "%-20s %7s %9d %9d %9d %7d\n", m.Module, []string{"spread", "repeat"}[i], t.P50NS, t.P95NS, t.P99NS, t.ClockNS)
		}
	}
	fmt.Fprintln(&b, "\nSynthetic cases only. No production false-positive rate or detection estimate.")
	_, err := b.WriteTo(dst)
	return err
}

func writeCSV(dst io.Writer, s summary) error {
	w := csv.NewWriter(dst)
	header := []string{"module", "scope", "distinct_cases", "receipts", "quiet", "unexpected_flags", "warning_expected", "warning_missing", "unscored", "unscored_flags",
		"spread_p50_ns", "spread_p95_ns", "spread_p99_ns", "spread_clock_ns", "repeat_p50_ns", "repeat_p95_ns", "repeat_p99_ns", "repeat_clock_ns",
		"sample_kind", "fixture_event", "source_sha256", "confirmed_sha256"}
	if err := w.Write(header); err != nil {
		return err
	}
	for _, m := range s.Modules {
		row := []string{m.Module, m.Scope}
		for _, v := range []int{m.Inputs, m.Receipts, m.Quiet, m.UnexpectedFlags, m.WarningExpected, m.WarningMissing, m.Unscored, m.UnscoredFlags} {
			row = append(row, strconv.Itoa(v))
		}
		for _, t := range []timing{m.Spread, m.Repeat} {
			for _, v := range []int64{t.P50NS, t.P95NS, t.P99NS, t.ClockNS} {
				row = append(row, strconv.FormatInt(v, 10))
			}
		}
		row = append(row, "synthetic", m.FixtureEvent, s.SourceSHA256, s.ConfirmedSHA256)
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func readFile(path string) (*run, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readRun(file)
}

func report(args []string, out, diagnostics io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	format := fs.String("format", "table", "table, json or csv. HTML is available with --compare")
	output := fs.String("output", "", "new file only, or - for standard output")
	var mode, second string
	for _, option := range []struct{ name, help string }{
		{"confirm", "second saved run to check outcomes only"},
		{"compare", "baseline file for timing and allocation changes, with matching outcomes"},
	} {
		fs.Func(option.name, option.help, func(path string) error {
			if path == "" || second != "" {
				return errors.New("use either --confirm or --compare once with a nonempty filename")
			}
			mode, second = option.name, path
			return nil
		})
	}
	fs.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: go run ./internal/benignbench/report [options] saved.jsonl")
		fmt.Fprintln(diagnostics, "       go run ./internal/benignbench/report --compare baseline.jsonl candidate.jsonl")
		fmt.Fprintln(diagnostics, "Compare only like-for-like runs. Use --confirm for different build modes.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format == "html" && mode != "compare" {
		return errors.New("HTML needs --compare with two saved benchmark runs")
	}
	if fs.NArg() != 1 || (*format != "table" && *format != "csv" && *format != "json" && *format != "html") {
		fs.Usage()
		return errors.New("expected a supported format and one saved JSONL file")
	}
	r, err := readFile(fs.Arg(0))
	if err != nil {
		return err
	}
	s, err := r.summarize()
	if err != nil {
		return err
	}
	if second != "" {
		other, err := readFile(second)
		if err != nil {
			return fmt.Errorf("%s: %w", mode, err)
		}
		if err := s.confirm(r, other); err != nil {
			if _, ok := errors.AsType[outcomeMismatch](err); ok {
				return fmt.Errorf("%s: %w\n%s", mode, err, mismatchDetails(r, other))
			}
			return fmt.Errorf("%s: %w", mode, err)
		}
		if mode == "compare" {
			comparison := compareRuns(other, r, s)
			return reportfile.WriteNew(*output, out, func(w io.Writer) error { return comparison.write(w, *format) })
		}
	}
	return reportfile.WriteNew(*output, out, func(w io.Writer) error {
		return writeSummary(w, *format, s)
	})
}

func writeSummary(out io.Writer, format string, s summary) error {
	switch format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	case "csv":
		return writeCSV(out, s)
	default:
		return writeTable(out, s)
	}
}

func main() {
	if err := report(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
}
