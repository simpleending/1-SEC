package aiengine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// The name can stand only in the event, while the text of the alert repeats it.
func TestNamesOfTheEventAreReplacedToo(t *testing.T) {
	e := core.NewSecurityEvent("collector", "k8s_rbac_change", core.SeverityMedium, "x")
	e.Details["user"], e.Details["hostname"] = "lbrandt", "till-7"
	names := core.NewAlert(e, "Role changed", "Changed by lbrandt on till-7").Names()
	if names["lbrandt"] != "user" || names["till-7"] != "host" {
		t.Errorf("%v", names)
	}
}

// What cannot be replaced for sure stays here; the rest of the alert is sent.
func TestNamesThatCannotBeReplacedAreLeftOut(t *testing.T) {
	long := "kim " + strings.Repeat("larsen-brandt ", 24) + "oslo" // over 256 bytes
	many := make([]any, 3000)
	for i := range many {
		many[i] = fmt.Sprint("member-", i)
	}
	for name, tc := range map[string]struct {
		details map[string]any
		text    string
		secret  string
		left    bool
	}{
		"a long name":      {map[string]any{"user": long}, "Changed by " + long + ".", "larsen", false},
		"a far longer one": {map[string]any{"user": long + long}, "Changed by " + long + long, "larsen", true},
		"too many names":   {map[string]any{"members": many, "user": "kim"}, "Changed for member-2999 by kim", "member-2999", true},
		"cut in the name":  {map[string]any{"user": long}, strings.Repeat(long+" ", 27) + long, "larsen", false},
	} {
		e := core.NewSecurityEvent("collector", "account_change", core.SeverityMedium, "x")
		e.Details = tc.details
		a := core.NewAlert(e, "Account changed", tc.text)
		a.Metadata["user"] = tc.details["user"]
		core.NewAlertPipeline(zerolog.Nop(), 5).Process(a)
		got := string(packEvidence(a, nil, nil, nil, newPlaceholders()).data)
		if strings.Contains(got, tc.secret) || strings.Contains(got, explainTooManyNames) != tc.left || !strings.Contains(got, "account_change") {
			t.Errorf("%s: %s", name, got)
		}
		if own := string(packEvidence(a, nil, nil, nil, nil).data); !strings.Contains(own, tc.secret) {
			t.Errorf("%s: a model on this computer gets everything: %s", name, own)
		}
	}
}
