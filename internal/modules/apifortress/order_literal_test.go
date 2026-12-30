package apifortress

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestOrderLiteralEquivalence(t *testing.T) {
	// The schema originates in YAML. Request numbers retain the JSON spelling.
	// Include mixed values as well as arrays and objects in both positions.
	values := []any{
		nil, true, false, "", "true", "false", "null", "0", "1", "0.0",
		"expected", "EXPECTED", "name\nsecond", "white space", "Renée", "Rene\u0301",
		"語", "𐐀", "n:0", "[]", "{}", "0x1.0", "item 1", 0, 1, -1,
		math.Copysign(0, -1), int64(1), uint64(1), 1.0, 0.5,
		json.Number("-0"), json.Number("1"), json.Number("1.00"), json.Number("0.50"),
		[]any{}, []any{nil}, []any{0, "tea"}, []any{json.Number("0"), "tea"},
		map[string]any{}, map[string]any{"x": true}, map[string]any{"x": "true"},
		map[string]any{"x": []any{json.Number("5")}}, map[string]any{"x": []any{5}},
	}
	for i := 0; i < 256; i++ {
		values = append(values, string([]byte{byte(i)}))
	}
	keys := make([]string, len(values))
	for i, value := range values {
		keys[i] = canonical(value)
	}
	for i, expected := range values {
		for j, actual := range values {
			if sameSchemaLiteral(expected, actual) != (keys[i] == keys[j]) {
				t.Fatalf("different equality for %d and %d", i, j)
			}
		}
	}
	t.Logf("checked %d literal pairs", len(values)*len(values))
}

func TestOrderPropertyNameFormatting(t *testing.T) {
	// Preserve the earlier %q output, including the 40-byte clipping boundary.
	checks := 0
	check := func(name string) {
		want := fmt.Sprintf("%q", truncateStr(name, 40))
		if got := safeName(name); got != want[1:len(want)-1] {
			t.Fatalf("unexpected formatting at length %d for %q", len(name), name)
		}
		checks++
	}
	for _, label := range []string{"", "A", "simple-name_2", "~", "box 6", "número", "計画", "☁️", "café", "“Studio”", "name\n", "line\t2", "lot\\1", "\"quoted\""} {
		for _, n := range []int{0, 1, 34, 37, 38, 39, 40, 41, 80} {
			check(strings.Repeat("a", n) + label)
		}
	}
	for i := 0; i < 256; i++ {
		for _, n := range []int{0, 12, 38, 39, 40} {
			check(strings.Repeat("a", n) + string([]byte{byte(i)}) + "z")
		}
	}
	t.Logf("checked %d property names", checks)
}

func BenchmarkOrderLiteralComparison(b *testing.B) {
	for _, example := range []struct {
		name             string
		expected, actual any
		match            bool
	}{
		{"SameLabel", "studio", "studio", true},
		{"DifferentLabel", "studio", "walk", false},
		{"Number", 1, json.Number("1.00"), true},
		{"DifferentTypes", true, "true", false},
	} {
		b.Run(example.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if sameSchemaLiteral(example.expected, example.actual) != example.match {
					b.Fatal("unexpected result")
				}
			}
		})
	}
}
