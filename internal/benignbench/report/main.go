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
	s.coverage().writeText(&b)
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
	if n := s.limitedProfiles(); n != 0 {
		fmt.Fprintf(&b, "* At least one round at or below its own clock cost in %d of %d profiles.\n", n, len(s.Modules)*2)
	}
	mark := func(value int64, hits int) string {
		label := strconv.FormatInt(value, 10)
		if hits > 0 {
			label += "*"
		}
		return label
	}
	fmt.Fprintf(&b, "%-20s %7s %9s %9s %9s %7s\n", "Module", "Profile", "p50", "p95", "p99", "Clock")
	for _, m := range s.Modules {
		for i, t := range []timing{m.Spread, m.Repeat} {
			l := t.ClockLimited
			fmt.Fprintf(&b, "%-20s %7s %9s %9s %9s %7d\n", m.Module, []string{"spread", "repeat"}[i], mark(t.P50NS, l.P50), mark(t.P95NS, l.P95), mark(t.P99NS, l.P99), t.ClockNS)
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

// Write primary measurements in catalog order only after validation and
// optional confirmation. Keep the original one-row-per-module CSV stable.
func (r *run) writeRoundsCSV(dst io.Writer, s summary) error {
	w := csv.NewWriter(dst)
	if err := w.Write([]string{"module", "profile", "round_index", "batch_inputs", "p50_ns", "p95_ns", "p99_ns", "clock_ns",
		"p50_at_clock", "p95_at_clock", "p99_at_clock", "batch_bytes", "batch_allocs", "sample_kind", "scope", "fixture_event", "source_sha256", "confirmed_sha256"}); err != nil {
		return err
	}
	num := func(n int64) string { return strconv.FormatInt(n, 10) }
	for _, m := range s.Modules {
		for _, profile := range []string{"spread", "repeat"} {
			for i := range rounds {
				v := r.trials[slot{series{m.Module, profile}, i}]
				if err := w.Write([]string{m.Module, profile, strconv.Itoa(i), strconv.Itoa(v.Samples), num(v.MedianNS), num(v.P95NS), num(v.P99NS), num(v.ClockNS),
					strconv.FormatBool(v.MedianNS <= v.ClockNS), strconv.FormatBool(v.P95NS <= v.ClockNS), strconv.FormatBool(v.P99NS <= v.ClockNS),
					num(v.Bytes), num(v.Allocs), "synthetic", m.Scope, m.FixtureEvent, s.SourceSHA256, s.ConfirmedSHA256}); err != nil {
					return err
				}
			}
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
	format := fs.String("format", "table", "table, json, csv, self-contained html or rounds-csv (primary timings only)")
	verifyRounds := fs.Bool("verify-rounds", false, "reject exact duplicate measurements within each module and profile, including across files")
	verifyWarnings := fs.Bool("verify-warnings", false, "require unambiguous critical integrity warnings for all 992 expected dataset cases")
	verifyOutcomes := fs.Bool("verify-outcomes", false, "require zero unexpected flags on quiet cases and verify dataset warnings. Unscored cases stay unscored")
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
	if fs.NArg() != 1 || (*format != "table" && *format != "csv" && *format != "rounds-csv" && *format != "json" && *format != "html") {
		fs.Usage()
		return errors.New("expected a supported format and one saved JSONL file")
	}
	if *format == "rounds-csv" && mode == "compare" {
		return errors.New("rounds-csv shows one primary run. Use csv for --compare")
	}
	r, err := readFile(fs.Arg(0))
	if err != nil {
		return err
	}
	s, err := r.summarize()
	if err != nil {
		return err
	}
	if *verifyWarnings && !*verifyOutcomes {
		if err := r.verifyWarnings(); err != nil {
			return err
		}
	}
	var other *run
	if second != "" {
		other, err = readFile(second)
		if err != nil {
			return fmt.Errorf("%s: %w", mode, err)
		}
		if err := s.confirm(r, other); err != nil {
			if _, ok := errors.AsType[outcomeMismatch](err); ok {
				return fmt.Errorf("%s: %w\n%s", mode, err, mismatchDetails(other, r, mode == "compare"))
			}
			return fmt.Errorf("%s: %w", mode, err)
		}
	}
	// A confirmed pair has identical states and type counts. Check the
	// expectations once, after retaining any useful mismatch diagnostics.
	if *verifyOutcomes {
		if err := r.verifyOutcomes(s); err != nil {
			return err
		}
	}
	if *verifyRounds {
		if err := r.verifyRounds(other, mode); err != nil {
			return err
		}
	}
	if mode == "compare" {
		comparison := compareRuns(other, r, s)
		return reportfile.WriteNew(*output, out, func(w io.Writer) error { return comparison.write(w, *format) })
	}
	return reportfile.WriteNew(*output, out, func(w io.Writer) error {
		if *format == "rounds-csv" {
			return r.writeRoundsCSV(w, s)
		}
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
	case "html":
		return s.writeHTML(out)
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
