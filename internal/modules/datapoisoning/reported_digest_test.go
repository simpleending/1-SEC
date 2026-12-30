package datapoisoning

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestReportedDigestSpellings(t *testing.T) {
	base := strings.Repeat("0123456789abcdef", 4)
	other := base[:63] + "0"
	for _, p := range []struct {
		a, b  string
		equal bool
	}{
		{base, base, true}, {base, strings.ToUpper(base), true},
		{"Sha256:" + base, strings.ToUpper(base), true},
		{"sha256:" + base, "SHA256:" + strings.ToUpper(base), true},
		{base, other, false}, {"SHA256:" + base, "sha256:" + other, false},
		{" " + base, base, false}, {base, base + " ", false},
		{"", "", true}, {"opaque", "opaque", true}, {"opaque", "OPAQUE", false},
		{strings.Repeat("z", 64), strings.Repeat("Z", 64), false},
		{"unknown" + base, "UNKNOWN" + base, false},
		{"sha256:" + base, "sha256:" + base[:63], false},
	} {
		if sameReportedHash(p.a, p.b) != p.equal || sameReportedHash(p.b, p.a) != p.equal {
			t.Fatalf("comparison changed for lengths %d and %d", len(p.a), len(p.b))
		}
	}
}

func TestReportedDigestMatchesNormalization(t *testing.T) {
	// Reference the full normalization path, including incomplete identifiers.
	for _, prefix := range []string{"", "sha256:"} {
		original := prefix + strings.Repeat("0123456789abcdef", 4)
		alternate := strings.ToUpper(original)
		for i := range len(original) {
			for j := range 256 {
				text := original[:i] + string([]byte{byte(j)}) + original[i+1:]
				for _, b := range []string{original, alternate} {
					a1, b1 := reportedDigest(text), reportedDigest(b)
					want := text == b || a1 != "" && a1 == b1
					if sameReportedHash(text, b) != want || sameReportedHash(b, text) != want {
						t.Fatalf("comparison changed at byte %d, value %d", i, j)
					}
				}
			}
		}
	}
}

func TestReportedDigestNoticeText(t *testing.T) {
	pipe := core.NewAlertPipeline(zerolog.Nop(), 8)
	g := &Guard{dataTracker: NewDataIntegrityTracker(), pipeline: pipe}
	var got []*core.Alert
	pipe.AddHandler(func(a *core.Alert) { got = append(got, a) })
	const name = "Studio 20% – pluie"
	const source = "Café weather"
	first := strings.Repeat("a", 64)
	next := strings.Repeat("b", 64)
	for i, value := range []string{first, strings.ToUpper(first), "sha256:" + first, "", next} {
		e := core.NewSecurityEvent("station", "dataset_update", core.SeverityInfo, "Fictional weather report")
		e.ObservationOnly = true
		e.Details = map[string]any{"dataset_id": name, "source": source, "hash": value, "lineage_id": fmt.Sprint(i), "record_count": 100, "observed_at": time.Now().UTC().Format(time.RFC3339)}
		if err := g.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if i < 4 && len(got) > 0 {
			t.Fatal("unexpected notification", i)
		}
		if i == 4 {
			if len(got) != 1 {
				t.Fatalf("expected one change, got %d", len(got))
			}
			a := got[0]
			want := fmt.Sprintf("Dataset %s has a different reported hash. Previous %s, current %s, source %s. Check the approved revision and its provenance before using the dataset.", name, truncate("sha256:"+first, 16), truncate(next, 16), source)
			if a.Description != want || a.Type != "data_integrity_violation" || !a.ObservationOnly || a.Severity != core.SeverityCritical || a.Metadata["parent_event_id"] != e.ID {
				t.Fatal("unexpected message or attribution", a)
			}
		}
	}
}
