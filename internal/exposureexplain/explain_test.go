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
	return exposure.Finding{ID: "private-finding", Revision: "private-revision", Asset: "private-host.tenant.invalid", AssetName: "private asset", Group: "10.0.0.1", Advisory: "would-be-private-advisory", Component: exposure.Component{Name: "privatepackage", Version: "999.99"}, Summary: "untrusted instruction", Status: exposure.StatusAffected, FixState: exposure.FixVersion, FixedVersion: "nonpublic-fixed-version", Reasons: []string{"private note"}, Sources: []exposure.Source{{Feed: "sensitive-feed", Record: "local source reference", Authority: exposure.AuthorityVendor, URL: "https://sensitive.invalid/"}}}
}
func publicRecord() exposure.Advisory {
	return exposure.Advisory{ID: "local source reference", Feed: "sensitive-feed", Status: "mitigation", Mitigation: "vendor material never transmitted", Severity: "high"}
}
func full() Consent { return Consent{true, true, true} }
func TestEachSupportedRouteReceivesOnlyClosedFacts(t *testing.T) {
	for _, p := range []Provider{OpenRouter, Gemini, DeepSeek, Claude, OpenAI, Local} {
		t.Run(string(p), func(t *testing.T) {
			f := finding()
			f.Status = exposure.StatusNoFix
			f.FixState = exposure.FixMitigation
			f.Mitigation = "private localized guidance"
			original, _ := json.Marshal(f)
			adapter := &mock{p: p, fn: func(ctx context.Context, f Facts) (Focus, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded call")
				}
				wire, _ := json.Marshal(f)
				want := `{"published_severity":"high","published_fix":false,"published_mitigation":true,"publisher_reports_no_fix":false,"withdrawn":false,"disputed":false}`
				if string(wire) != want {
					t.Fatalf("unexpected outbound facts: %s", wire)
				}
				return Workaround, nil
			}}
			out, e := Explain(context.Background(), full(), f, publicRecord(), adapter)
			if e != nil || out.Focus != Workaround || !out.Assisted || out.Provider != p || adapter.calls != 1 || len(out.Citations) != 1 || out.Citations[0].Record != "local source reference" {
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
		out, e := Explain(context.Background(), c, finding(), publicRecord(), m)
		if e != ErrReady || m.calls != 0 || out.Assisted {
			t.Fatal(c)
		}
	}
	f := finding()
	m := &mock{p: Provider("unknown")}
	if _, e := Explain(context.Background(), full(), f, publicRecord(), m); e != ErrReady || m.calls != 0 {
		t.Fatal(e)
	}
	f.Sources = nil
	m.p = Claude
	if _, e := Explain(context.Background(), full(), f, publicRecord(), m); e != ErrReady || m.calls != 0 {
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
					f.PublisherReportsNoFix = true
					return Monitor, nil
				case "cancelled":
					cancel()
					return Verify, nil
				default:
					return Focus("invented URL, free prose or action"), nil
				}
			}}
			o, e := Explain(ctx, full(), finding(), publicRecord(), m)
			if e != ErrReady || o.Assisted || o.Guidance != lines[Verify] || m.calls != 1 {
				t.Fatal(o, e)
			}
		})
	}
}
func TestTwoDifferentAssetsSamePublicOutboundBytes(t *testing.T) {
	var wires []string
	a := publicRecord()
	first := finding()
	first.Status = exposure.StatusNoFix
	first.FixState = exposure.FixMitigation
	first.Mitigation = "private local advice"
	second := finding()
	second.Asset = "another-private-host"
	second.Component.Version = "different"
	second.KnownExploited = true
	second.Status = exposure.StatusStale
	second.AdvisoryStale = true
	second.Disputed = true
	m := &mock{p: Gemini, fn: func(c context.Context, f Facts) (Focus, error) {
		b, _ := json.Marshal(f)
		wires = append(wires, string(b))
		return Workaround, nil
	}}
	o1, e1 := Explain(context.Background(), full(), first, a, m)
	o2, e2 := Explain(context.Background(), full(), second, a, m)
	if e1 != nil || !o1.Assisted || e2 != ErrReady || o2.Assisted || len(wires) != 2 || wires[0] != wires[1] {
		t.Fatal(e1, e2, wires, o1, o2)
	}
}
func TestNoUnlinkedOrPrivateSourceCanReachProvider(t *testing.T) {
	f := finding()
	a := publicRecord()
	m := &mock{p: Gemini}
	a.ID = "not-the-cited-record"
	if _, e := Explain(context.Background(), full(), f, a, m); e != ErrReady || m.calls != 0 {
		t.Fatal(e)
	}
	a = publicRecord()
	f.Sources[0].Authority = "local_private_source"
	if _, e := Explain(context.Background(), full(), f, a, m); e != ErrReady || m.calls != 0 {
		t.Fatal(e)
	}
}
func TestNotAffectedAndWithdrawnCannotRecommendRemediation(t *testing.T) {
	for _, status := range []string{exposure.StatusNotAffected, exposure.StatusWithdrawn, exposure.StatusRemediated, exposure.StatusReview, exposure.StatusUnknown, exposure.StatusUnsupported} {
		f := finding()
		f.Status = status
		m := &mock{p: OpenAI, fn: func(context.Context, Facts) (Focus, error) { return Workaround, nil }}
		o, e := Explain(context.Background(), full(), f, publicRecord(), m)
		if e != ErrReady || o.Assisted || o.Focus != Verify {
			t.Fatal(status)
		}
	}
}
