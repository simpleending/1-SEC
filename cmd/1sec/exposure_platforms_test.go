package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

const platformRoster = `[{"asset":"studio","expected_version":"2.0","required_platforms":[{"arch":"arm64","release_train":"spring"},{"arch":"amd64","release_train":"winter"}]}]`

func savedPlatformRow(asset, arch, train, version string) string {
	item := lookupItem(asset, "npm", "sketch", version, false)
	item = strings.Replace(item, "arm64", arch, 1)
	return strings.Replace(item, "spring", train, 1)
}

func TestRolloutPlatformCoverage(t *testing.T) {
	arm := savedPlatformRow("studio", "arm64", "spring", "2.0")
	amd := savedPlatformRow("studio", "amd64", "winter", "2.0")
	wrongTrain := savedPlatformRow("studio", "amd64", "spring", "2.0")
	other := savedPlatformRow("annex", "amd64", "winter", "2.0")
	body := func(roster string, items ...string) string {
		return stagedBody(roster, lookupPage(0, len(items), items[0]), lookupPage(1, len(items), items[1:]...))
	}
	// The same observed version can meet a per-asset expectation without
	// answering whether both required platforms supplied evidence.
	legacy := `[{"asset":"studio","expected_version":"2.0"}]`
	r := runStaged(t, body(legacy, arm, arm), false, true)
	if r.Assets[0].RequiredPlatforms != nil {
		t.Error("inferred a requirement")
	}
	for _, tc := range []struct {
		name          string
		items         []string
		want          string
		first, second bool
	}{
		{"complete", []string{arm, amd}, "same", true, true},
		{"duplicate", []string{arm, arm}, "platform_gap", true, false},
		{"other asset", []string{arm, other}, "platform_gap", true, false},
		{"wrong train", []string{arm, wrongTrain}, "platform_gap", true, false},
		{"swapped trains", []string{savedPlatformRow("studio", "arm64", "winter", "2.0"), wrongTrain}, "platform_gap", false, false},
		{"missing architecture", []string{arm, strings.Replace(amd, `"arch":"amd64",`, "", 1)}, "platform_gap", true, false},
		{"missing train", []string{arm, strings.Replace(amd, `"release_train":"winter",`, "", 1)}, "platform_gap", true, false},
		{"exact case", []string{arm, strings.Replace(amd, "amd64", "AMD64", 1)}, "platform_gap", true, false},
		{"stale", []string{arm, strings.Replace(amd, "09:00", "08:59", 1)}, "stale", true, false},
		{"unknown", []string{arm, strings.Replace(amd, "2.0", "", 1)}, "unknown", true, false},
		{"wrong version", []string{arm, strings.Replace(amd, "2.0", "1.9", 1)}, "mixed", true, false},
		{"future", []string{arm, strings.Replace(amd, "09:00", "11:00", 1)}, "time_conflict", true, false},
		{"unlisted version", []string{arm, amd, savedPlatformRow("studio", "other", "winter", "1.9")}, "mixed", true, true},
		{"extra stale", []string{arm, amd, strings.Replace(wrongTrain, "09:00", "08:59", 1)}, "stale", true, true},
		{"no row", []string{other, other}, "unconfirmed", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 2 {
				doc := body(platformRoster, tc.items...)
				for _, filtered := range []bool{false, true} {
					pass := tc.want == "same"
					got := runStaged(t, doc, filtered, pass)
					if (got.Matched == 1) != pass {
						t.Fatal(got.Matched)
					}
					if filtered && pass {
						if len(got.Assets) != 0 {
							t.Fatal("unexpected exception")
						}
						continue
					}
					if len(got.Assets) != 1 || got.Assets[0].Result != tc.want {
						t.Fatal(got.Assets)
					}
					ps := got.Assets[0].RequiredPlatforms
					if len(ps) != 2 || ps[0].Arch != "arm64" || ps[1].Arch != "amd64" || ps[0].Train != "spring" || ps[1].Train != "winter" || ps[0].ExpectedSeen != tc.first || ps[1].ExpectedSeen != tc.second {
						t.Fatal(ps)
					}
				}
				tc.items[0], tc.items[1] = tc.items[1], tc.items[0]
			}
		})
	}
}

func TestRolloutPlatformRoster(t *testing.T) {
	mk := func(s string) string {
		return `[{"asset":"studio","expected_version":"2.0","required_platforms":` + s + `}]`
	}
	arm := savedPlatformRow("studio", "arm64", "spring", "2.0")
	winter := savedPlatformRow("studio", "arm64", "winter", "2.0")
	one := lookupPage(0, 1, arm)
	for _, s := range []string{
		"null", "false", "{}", "[]", "[null]", `["private"]`, `[{}]`,
		`[{"arch":"arm64","unknown":"private"}]`, `[{"arch":"arm64","expected_seen":true}]`,
		`[{"arch":" "}]`, `[{"arch":null}]`, `[{"arch":"arm64","release_train":null}]`,
		`[{"arch":"arm64","release_train":""}]`, `[{"arch":"arm64","release_train":1}]`,
		`[{"arch":"arm64","Arch":"private"}]`, `[{"arch":"arm64"},{"arch":"arm64"}]`,
		`[{"arch":"arm64","release_train":"private"},{"arch":"arm64","release_train":"private"}]`,
		`[{"arch":"arm64","release_train":"private"},{"arch":"arm64"}]`,
		`[{"arch":"arm64"},{"arch":"arm64","release_train":"private"}]`,
	} {
		var out bytes.Buffer
		err := runVersionLookup(stagedArgs(), strings.NewReader(stagedBody(mk(s), one)), &out)
		if err == nil || errors.Is(err, errRolloutUnconfirmed) || out.Len() > 0 || strings.Contains(err.Error(), "private") {
			t.Fatal(s, err)
		}
	}
	anyTrain := mk(`[{"arch":"arm64"}]`)
	for _, row := range []string{arm, winter, strings.Replace(arm, `"release_train":"spring",`, "", 1)} {
		runStaged(t, stagedBody(anyTrain, lookupPage(0, 1, row)), false, true)
	}
	both := mk(`[{"arch":"arm64","release_train":"winter"},{"arch":"arm64","release_train":"spring"}]`)
	runStaged(t, stagedBody(both, one), false, false)
	runStaged(t, stagedBody(both, lookupPage(0, 2, arm, winter)), false, true)
	withOther := strings.TrimSuffix(anyTrain, "]") + `,{"asset":"annex","expected_version":"1.9"}]`
	other := savedPlatformRow("annex", "amd64", "summer", "1.9")
	got := runStaged(t, stagedBody(withOther, lookupPage(0, 2, arm, other)), false, true)
	if got.Assets[1].RequiredPlatforms != nil {
		t.Error("inherited requirements")
	}
}

func TestRolloutPlatformOutput(t *testing.T) {
	arm := savedPlatformRow("studio", "arm64", "spring", "2.0")
	doc := stagedBody(platformRoster, lookupPage(0, 1, arm))
	var out bytes.Buffer
	err := runVersionLookup(append(stagedArgs(), "--exceptions"), strings.NewReader(doc), &out)
	if !errors.Is(err, errRolloutUnconfirmed) || !strings.Contains(out.String(), `"studio"`) || !strings.Contains(out.String(), `No timely match for arch "amd64" on release train "winter"`) || strings.Contains(out.String(), "hidden") || strings.Contains(out.String(), "spring") {
		t.Fatal(err, out.String())
	}
	for _, args := range [][]string{stagedArgs(), append(stagedArgs(), "--json")} {
		if err := runVersionLookup(args, strings.NewReader(doc), lookupBrokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("write failure masked", err)
		}
		out.Reset()
		if err := runVersionLookup(args, strings.NewReader(stagedBody(platformRoster, lookupPage(0, 1, arm), "{}")), &out); err == nil || out.Len() > 0 {
			t.Fatal("partial output")
		}
	}
	// Unchanged format when no requirement was supplied.
	out.Reset()
	_ = runVersionLookup(append(stagedArgs(), "--json"), strings.NewReader(stagedBody(stagedRoster, lookupPage(0, 1, arm))), &out)
	if strings.Contains(out.String(), "required_platforms") || !json.Valid(out.Bytes()) {
		t.Fatal("new field on ordinary roster")
	}
}

func TestRolloutPlatformBounds(t *testing.T) {
	const limit = versionPageLimit * versionRowLimit
	var plan strings.Builder
	for i := range limit {
		fmt.Fprintf(&plan, `{"arch":"sample-%d"},`, i)
	}
	entry := `{"asset":"studio","expected_version":"2.0","required_platforms":[` + strings.TrimSuffix(plan.String(), ",") + `]}`
	page := lookupPage(0, 0)
	runStaged(t, stagedBody("["+entry+"]", page), false, false)
	over := "[" + entry + `,{"asset":"annex","expected_version":"2.1","required_platforms":[{"arch":"arm64"}]}]`
	if err := runVersionLookup(stagedArgs(), strings.NewReader(stagedBody(over, page)), io.Discard); err == nil || errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal("accepted more platform requirements than possible rows")
	}
}

func BenchmarkStagedPlatformFourThousand(b *testing.B) {
	data := strings.ReplaceAll(stagedInventory(4000), `"expected_version"`, `"required_platforms":[{"arch":"arm64","release_train":"spring"}],"expected_version"`)
	args := append(stagedArgs(), "--exceptions", "--json")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if err := runVersionLookup(args, strings.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRolloutPlatformOwnership(t *testing.T) {
	const roster = `[{"asset":"studio","expected_version":"2.0","required_platforms":[{"arch":"arm64","release_train":"spring"}]},{"asset":"loft","expected_version":"2.0"},{"asset":"annex","expected_version":"1.9","required_platforms":[{"arch":"amd64"},{"arch":"arm64","release_train":"winter"}]}]`
	rows := []string{
		savedPlatformRow("studio", "arm64", "spring", "2.0"),
		savedPlatformRow("loft", "other", "other", "2.0"),
		savedPlatformRow("annex", "amd64", "spring", "1.9"),
		savedPlatformRow("annex", "arm64", "winter", "1.9"),
		savedPlatformRow("annex", "arm64", "spring", "1.9"),
		savedPlatformRow("studio", "arm64", "winter", "2.0"),
	}
	// Exhaust every subset. Neither an extra train nor another asset can
	// satisfy a missing obligation. Row order does not affect the result.
	for mask := 0; mask < 1<<len(rows); mask++ {
		okStudio := mask&1 != 0
		okLoft := mask&2 != 0
		okAnnex := mask&12 == 12
		var items []string
		for i, row := range rows {
			if mask&(1<<i) != 0 {
				items = append(items, row, row)
			}
		}
		for range 2 {
			doc := stagedBody(roster, lookupPage(0, len(items), items...))
			result := runStaged(t, doc, false, okStudio && okLoft && okAnnex)
			for i, want := range []bool{okStudio, okLoft, okAnnex} {
				if (result.Assets[i].Result == "same") != want {
					t.Fatalf("mask %d row %d: %s", mask, i, result.Assets[i].Result)
				}
			}
			for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
	bad := strings.Replace(roster, `"arch":"amd64"`, `"arch":"amd64","release_train":null`, 1)
	var out bytes.Buffer
	if err := runVersionLookup(stagedArgs(), strings.NewReader(stagedBody(bad, lookupPage(0, 0))), &out); err == nil || !strings.Contains(err.Error(), "position 3") || out.Len() != 0 {
		t.Fatal("bad list assigned to wrong row", err)
	}
}
