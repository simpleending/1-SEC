package core

import (
	"math"
	"strconv"
	"strings"
)

// Senders write the same field as 42 or "42", and as true or "true". These
// readers accept both, so a check does not depend on the sender's style.

// DetailText returns a text, number or yes/no detail as text, or "" for
// anything else.
func DetailText(event *SecurityEvent, key string) string {
	switch v := event.Details[key].(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return ""
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// DetailList is DetailText, and also joins a list of texts with sep.
func DetailList(event *SecurityEvent, key, sep string) string {
	list, ok := event.Details[key].([]any)
	if !ok {
		return DetailText(event, key)
	}
	parts := make([]string, 0, len(list))
	for _, item := range list {
		if text, ok := item.(string); ok {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, sep)
}

// DetailFloat returns a numeric detail, or 0 when it is missing or not a number.
func DetailFloat(event *SecurityEvent, key string) float64 {
	switch v := event.Details[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return 0
		}
		return n
	}
	return 0
}

// DetailInt is DetailFloat without the fraction, kept inside the range of int.
func DetailInt(event *SecurityEvent, key string) int {
	if v, ok := event.Details[key].(int); ok {
		return v
	}
	switch n := DetailFloat(event, key); {
	case math.IsNaN(n):
		return 0
	case n >= math.MaxInt32 && n >= float64(math.MaxInt):
		return math.MaxInt
	case n <= math.MinInt32 && n <= float64(math.MinInt):
		return math.MinInt
	default:
		return int(n)
	}
}
