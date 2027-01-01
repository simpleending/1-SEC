package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderPeople(t *testing.T) {
	var out bytes.Buffer
	body := `{"total":9,"people":[{"kind":"user","id":"u1","name":"ana","admin":true,"score":75,"level":"high","reasons":[
		{"title":"A","severity":"HIGH","last":"2026-12-30T01:00:00Z","points":60},{"title":"B","severity":"LOW","last":"2026-12-30T01:00:00Z","points":5},
		{"title":"C","severity":"LOW","last":"2026-12-30T01:00:00Z","points":5},{"title":"D","severity":"LOW","last":"2026-12-30T01:00:00Z","points":5}]},
		{"kind":"host_user","id":"bo on web1","name":"bo","score":5,"level":"low","reasons":[]},{"kind":"account","id":"u3","score":5,"level":"low","reasons":[]}]}`
	if err := renderPeople(&out, []byte(body)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"75 high", "ana", "A (high, 2026-12-30, +60)", "and 1 more", "bo on web1", "account u3", "3 of 9"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := renderPeople(&out, []byte(`{"people":[]}`)); err != nil || !strings.Contains(out.String(), "No open alert") {
		t.Errorf("%s %v", out.String(), err)
	}
	if renderPeople(&out, []byte(`{}`)) == nil || renderPeople(&out, []byte(`x`)) == nil {
		t.Error("an older engine was not noticed")
	}
}
