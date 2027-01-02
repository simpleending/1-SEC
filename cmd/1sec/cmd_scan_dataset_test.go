package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScanDatasetCommand(t *testing.T) {
	dir := t.TempDir()
	good := writeModel(t, dir, "good.csv", "text,label\nhello there,a\ngood bye,b\n")
	stdout, stderr, code := runCommand(t, nil, "scan", "dataset", good)
	if code != 0 || !strings.Contains(stdout, `2 rows, text in "text", label in "label"`) {
		t.Fatal(code, stdout, stderr)
	}
	bad := writeModel(t, dir, "bad.csv", "text,label\nhello there,b\ngood bye,b\ngood bye,a\nkey AKIAIOSFODNN7QWERTYU,a\n")
	stdout, _, code = runCommand(t, nil, "scan", "dataset", bad, "--against", good, "--limit", "1")
	for _, want := range []string{"Same text, other label than before: 1", "Same text with two labels: 1", "AWS Access Key", "before 50.0%"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("%q is missing in %s", want, stdout)
		}
	}
	if code != 3 || strings.Contains(stdout, "AKIA") {
		t.Error(code, stdout)
	}
	stdout, _, code = runCommand(t, nil, "scan", "dataset", good, "--odd-labels")
	if code != 3 || !strings.Contains(stdout, "odd labels: at least 200 different texts are needed") || strings.Contains(stdout, "none among") {
		t.Error(code, stdout)
	}
	stdout, _, code = runCommand(t, nil, "scan", "dataset", "--json", bad)
	if !json.Valid([]byte(stdout)) || code != 3 {
		t.Error(code, stdout)
	}
	for _, args := range [][]string{{}, {"missing.csv"}, {good, bad}, {good, "--limit", "0"}, {good, "--text", "nothing"}, {good, "--against", "missing.csv"}} {
		if _, stderr, code = runCommand(t, nil, append([]string{"scan", "dataset"}, args...)...); code != 2 || stderr == "" {
			t.Errorf("%q: %d", args, code)
		}
	}
}
