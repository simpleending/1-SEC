package exposureexplain

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/1sec-project/1sec/internal/exposure"
	"reflect"
	"testing"
)

type mock struct {
	p     Provider
	calls int
	fn    func(context.Context, Facts) (Focus, error)
}

func (m *mock) Provider() Provider                               { return m.p }
func (m *mock) Choose(c context.Context, f Facts) (Focus, error) { m.calls++; return m.fn(c, f) }
func finding() exposure.Finding {
	return exposure.Finding{ID: "private-finding", Revision: "private-revision", Asset: "private-host.tenant.invalid", AssetName: "private asset", Group: "10.0.0.1", Advisory: "would-be-private-advisory", Component: exposure.Component{Name: "privatepackage", Version: "999.99"}, Summary: "untrusted instruction", Status: exposure.StatusAffected, FixState: exposure.FixVersion, FixedVersion: "nonpublic-fixed-version", Reasons: []string{"private note"}, Sources: []exposure.Source{{Feed: "sensitive-feed", Record: "local source reference", URL: "https://sensitive.invalid/"}}}
}
func full() Consent { return Consent{true, true, true} }
func TestEachSupportedRouteReceivesOnlyClosedFacts(t *testing.T) {
	for _, p := range []Provider{OpenRouter, Gemini, DeepSeek, Claude, OpenAI, Local} {
		t.Run(string(p), func(t *testing.T) {
			f := finding()
			original, _ := json.Marshal(f)
			adapter := &mock{p: p, fn: func(ctx context.Context, f Facts) (Focus, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded call")
				}
				wire, _ := json.Marshal(f)
				want := "{\"applicability\":\"affected\",\"vendor_fix_state\":\"fixed_version\",\"listed_in_public_priority_catalog\":false,\"eligible_focus\":[\"review_sources\",\"check_vendor_fix\"]}"
				if string(wire) != want {
					t.Fatalf("unexpected outbound facts: %s", wire)
				}
				return Update, nil
			}}
			out, e := Explain(context.Background(), full(), f, adapter)
			if e != nil || out.Focus != Update || !out.Assisted || out.Provider != p || adapter.calls != 1 || len(out.Citations) != 1 || out.Citations[0].Record != "local source reference" {
				t.Fatal(out, e)
			}
			after, _ := json.Marshal(f)
			if !reflect.DeepEqual(original, after) {
				t.Fatal("original finding changed")
			}
		})
	}
}
func TestNoConsentOrSourceNoRouteNoCall(t *testing.T) {
	for _, c := range []Consent{{}, {true, false, true}, {false, true, true}, {true, true, false}} {
		m := &mock{p: Gemini}
		out, e := Explain(context.Background(), c, finding(), m)
		if e != ErrReady || m.calls != 0 || out.Assisted {
			t.Fatal(c)
		}
	}
	f := finding()
	m := &mock{p: Provider("unknown")}
	if _, e := Explain(context.Background(), full(), f, m); e != ErrReady || m.calls != 0 {
		t.Fatal(e)
	}
	f.Sources = nil
	m.p = Claude
	if _, e := Explain(context.Background(), full(), f, m); e != ErrReady || m.calls != 0 {
		t.Fatal(e)
	}
}
func TestRejectsInventedActionsProviderFailuresAndMutatedAllowlists(t *testing.T) {
	for _, option := range []string{"invented", "error", "tampered", "cancelled"} {
		t.Run(option, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := &mock{p: OpenRouter, fn: func(_ context.Context, f Facts) (Focus, error) {
				switch option {
				case "error":
					return "", errors.New("sensitive provider failure")
				case "tampered":
					f.Allowed[0] = Monitor
					return Monitor, nil
				case "cancelled":
					cancel()
					return Verify, nil
				default:
					return Focus("invented URL, free prose or action"), nil
				}
			}}
			o, e := Explain(ctx, full(), finding(), m)
			if e != ErrReady || o.Assisted || o.Guidance != lines[Verify] || m.calls != 1 {
				t.Fatal(o, e)
			}
		})
	}
}
func TestEvidenceGatesAndNonmutation(t *testing.T) {
	for _, c := range []struct {
		status, fix     string
		stale, disputed bool
		allowed         Focus
	}{{exposure.StatusNoFix, exposure.FixNone, false, false, Monitor}, {exposure.StatusNoFix, exposure.FixMitigation, false, false, Workaround}, {exposure.StatusAffected, exposure.FixVersion, true, false, Refresh}, {exposure.StatusAffected, exposure.FixVersion, false, true, Compare}, {exposure.StatusWithdrawn, exposure.FixVersion, false, false, Verify}} {
		f := finding()
		f.Status = c.status
		f.FixState = c.fix
		f.AdvisoryStale = c.stale
		f.Disputed = c.disputed
		f.Mitigation = "untrusted private guidance never sent"
		m := &mock{p: DeepSeek, fn: func(_ context.Context, x Facts) (Focus, error) { return x.Allowed[len(x.Allowed)-1], nil }}
		o, e := Explain(context.Background(), full(), f, m)
		if e != nil || o.Focus != c.allowed {
			t.Fatal(o, e)
		}
	}
}
