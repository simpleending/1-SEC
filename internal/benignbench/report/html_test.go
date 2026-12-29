package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComparisonHTML(t *testing.T) {
	tmp := t.TempDir()
	build := func(name string, data []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	input := example(t, 100)
	a, b := build("private first.jsonl", input), build("private second.jsonl", example(t, 200))
	same := build("copy.jsonl", bytes.ReplaceAll(input, []byte("\n"), []byte("\r\n")))
	clipped := build("clipped.jsonl", input[:len(input)/2])
	target := filepath.Join(tmp, "report.html")
	for _, args := range [][]string{{clipped}, {"--confirm", a, same}, {"--confirm", a, clipped}, {"--confirm", clipped, b}, {"--compare", a, same}, {"--compare", a, clipped}, {"--compare", clipped, b}} {
		var out bytes.Buffer
		err := report(append([]string{"--format", "html", "--output", target}, args...), &out, io.Discard)
		if err == nil || out.Len() != 0 {
			t.Fatal("created an unverified comparison", args)
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatal("created a file on failure")
		}
	}
	args := []string{"--format", "html", "--compare", a, b}
	var dst bytes.Buffer
	if err := report(args, &dst, io.Discard); err != nil {
		t.Fatal(err)
	}
	s := dst.String()
	if strings.Contains(s, "input:focus-visible+label:after") {
		t.Error("selected metrics must not draw an extra underline")
	}
	for _, cue := range []string{"input:checked:focus-visible+label{background:var(--ink);text-decoration:none}", "scroll-margin-block:3.5rem 7rem", "@media screen and (forced-colors:active)", "grid-auto-columns:minmax(0,1fr)", ".strip .lo,.records strong.lower:before", ".strip .hi,.records strong.higher:before", ".strip i:not([class]),.records strong.overlap:before", ".strip .floor,.records strong.clock:before"} {
		if !strings.Contains(s, cue) {
			t.Errorf("missing keyboard or high-contrast cue %q", cue)
		}
	}
	for _, token := range []string{"<h1>Benchmark comparison</h1>", `rel="icon"`, `class="brand"`, ".brand{color:#000;", `default-src 'none'`, "Rows group marks by outcome", ".panel{break-before:page}", `id="p95_ns" aria-controls="view-p95_ns" checked`, "30,720", "25,216", "4,512", "992", mustRead(t, input).digest, mustRead(t, example(t, 200)).digest} {
		if strings.Count(s, token) != 1 {
			t.Errorf("expected one occurrence of %q", token)
		}
	}
	for _, token := range []string{"private first", "private second", "private example", tmp, "LOW/example", "RecordStates", "<script", `href="https:`, `id="review"`, "ZgotmplZ"} {
		if strings.Contains(s, token) {
			t.Errorf("unexpected %q", token)
		}
	}
	for _, m := range catalog {
		if strings.Count(s, "<code>"+m.name+"</code>") != 10 {
			t.Fatal("incomplete metric panels", m.name)
		}
	}
	if err := report(args, brokenWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost write error", err)
	}
	save := append([]string{"--output", target}, args...)
	if err := report(save, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := report(save, io.Discard, io.Discard); !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced previous HTML", err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, dst.Bytes()) {
		t.Fatal("print and file differ", err)
	}
}

func TestComparisonHTMLReview(t *testing.T) {
	a, b := mustRead(t, example(t, 180)), mustRead(t, example(t, 100))
	for i := range rounds {
		key := slot{series{"supply_chain", "repeat"}, i}
		row := b.trials[key]
		row.P99NS = 300
		if i == 1 {
			row.ClockNS = row.MedianNS
		}
		b.trials[key] = row
	}
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	var out bytes.Buffer
	if err := c.write(&out, "html"); err != nil {
		t.Fatal(err)
	}
	for token, n := range map[string]int{`Mixed or clock-limited (1 of 32)`: 1, `class="review"`: 5, `class="flag">Mixed`: 5, `class="flag">Clock on p50</span>`: 5, `class="clock">clock`: 1, `<small>—</small>`: 65} {
		if got := strings.Count(out.String(), token); got != n {
			t.Errorf("%q got %d, want %d", token, got, n)
		}
	}
}
