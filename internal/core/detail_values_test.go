package core

import (
	"math"
	"testing"
)

func TestDetailValues(t *testing.T) {
	for _, c := range []struct {
		value any
		text  string
		float float64
		whole int
	}{
		{nil, "", 0, 0},
		{"plain", "plain", 0, 0},
		{" 42 ", " 42 ", 42, 42},
		{"4.5", "4.5", 4.5, 4},
		{"NaN", "NaN", 0, 0},
		{42.0, "42", 42, 42},
		{1234567890.0, "1234567890", 1234567890, 1234567890},
		{0.25, "0.25", 0.25, 0},
		{-3, "-3", -3, -3},
		{int64(7), "7", 7, 7},
		{true, "true", 0, 0},
		{false, "false", 0, 0},
		{math.Inf(1), "", math.Inf(1), math.MaxInt},
		{-1e300, DetailText(&SecurityEvent{Details: map[string]any{"x": -1e300}}, "x"), -1e300, math.MinInt},
		{[]any{"a"}, "", 0, 0},
		{map[string]any{"a": 1}, "", 0, 0},
	} {
		e := &SecurityEvent{Details: map[string]any{"x": c.value}}
		if got := DetailText(e, "x"); got != c.text {
			t.Errorf("%#v as text: %q", c.value, got)
		}
		if got := DetailFloat(e, "x"); got != c.float {
			t.Errorf("%#v as a number: %v", c.value, got)
		}
		if got := DetailInt(e, "x"); got != c.whole {
			t.Errorf("%#v as a whole number: %v", c.value, got)
		}
	}
	if DetailText(&SecurityEvent{}, "x") != "" || DetailInt(&SecurityEvent{}, "x") != 0 {
		t.Error("an event without details must read as empty")
	}
}
