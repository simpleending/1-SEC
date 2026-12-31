package main

import (
	"errors"
	"strings"
	"testing"
)

func TestRefusedRequestKeepsTheReasonOfTheEngine(t *testing.T) {
	open := notAuthorized(403, []byte(`{"error":"mutating endpoints are disabled in open mode"}`))
	if !errors.Is(open, errNotAuthorized) || !strings.Contains(open.Error(), "open mode") {
		t.Fatal(open)
	}
	for _, e := range []error{notAuthorized(401, []byte(`{"error":"x"}`)), notAuthorized(403, []byte("<html>"))} {
		if !strings.Contains(e.Error(), "--api-key") {
			t.Fatal(e)
		}
	}
}
