package maildomain

import (
	"context"
	"maps"
	"slices"
	"testing"
)

func TestStrengths(t *testing.T) {
	mx := map[string]string{"corp.example": "mx.corp.example."}
	for name, tc := range map[string]struct {
		spf, dmarc, broken string
		want               map[string]int
	}{
		"good":            {"v=spf1 mx -all", "v=DMARC1; p=reject; rua=mailto:d@corp.example", "", map[string]int{"SPF": 2, "DMARC": 3, "MTA-STS": 0}},
		"quarantine":      {"v=spf1 mx ~all", "v=DMARC1; p=quarantine", "", map[string]int{"SPF": 2, "DMARC": 2, "MTA-STS": 0}},
		"only watches":    {"v=spf1 +all", "v=DMARC1; p=none", "", map[string]int{"SPF": 1, "DMARC": 1, "MTA-STS": 0}},
		"a part only":     {"v=spf1 mx -all", "v=DMARC1; p=reject; pct=20", "", map[string]int{"SPF": 2, "DMARC": 1, "MTA-STS": 0}},
		"nothing":         {"", "", "", map[string]int{"SPF": 0, "DMARC": 0, "MTA-STS": 0}},
		"no answer":       {"v=spf1 mx -all", "v=DMARC1; p=reject", "_dmarc", map[string]int{"SPF": 2, "MTA-STS": 0}},
		"strange reports": {"v=spf1 mx -all", "v=DMARC1; p=reject; rua=mailto:d@other.example", "", map[string]int{"SPF": 2, "DMARC": 3, "MTA-STS": 0}},
	} {
		z := &zone{mx: mx, broken: tc.broken, txt: map[string][]string{}}
		if tc.spf != "" {
			z.txt["corp.example"] = []string{tc.spf}
		}
		if tc.dmarc != "" {
			z.txt["_dmarc.corp.example"] = []string{tc.dmarc}
		}
		if got := Check(context.Background(), z, "corp.example", Options{SkipLookAlikes: true}).Strengths(); !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestFreeNamesAreThoseWithAClearAnswer(t *testing.T) {
	z := &zone{mx: map[string]string{"corq.example": "mx.corq.example."}, broken: "corp.com"}
	r := Check(context.Background(), z, "corp.example", Options{Slow: true})
	if len(r.Free) < 50 || slices.Contains(r.Free, "corq.example") || slices.Contains(r.Free, "corp.com") || r.Unanswered == 0 {
		t.Errorf("%d free names, %d without an answer: %v", len(r.Free), r.Unanswered, r.Free)
	}
}
