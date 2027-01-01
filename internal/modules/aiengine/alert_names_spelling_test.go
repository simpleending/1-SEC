package aiengine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Names with letters that change when they become small, or with quotation
// marks, must not reach a model either.
func TestNamesInUnusualSpelling(t *testing.T) {
	for _, c := range []struct{ name, text, secret string }{
		{"İlker Yılmaz", "Changed by İlker Yılmaz yesterday", "lker"},
		{"JÖRG WEIẞ", "Changed by JÖRG WEIẞ yesterday", "WEI"},
		{"ΝΙΚΟΣ ΠΑΠΑΣ", "Changed by ΝΙΚΟΣ ΠΑΠΑΣ yesterday", "ΝΙΚ"},
		{`Kim "KL" Larsen`, fmt.Sprintf("Changed by %q yesterday", `Kim "KL" Larsen`), "Larsen"},
	} {
		e := core.NewSecurityEvent("collector", "account_change", core.SeverityMedium, "x")
		e.Details["display_name"] = c.name
		a := core.NewAlert(e, "Account changed", c.text)
		core.NewAlertPipeline(zerolog.Nop(), 5).Process(a)
		if got := string(packEvidence(a, nil, nil, nil, newPlaceholders()).data); strings.Contains(got, c.secret) {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}
