package core

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestVisitHTTPHeadersOrder(t *testing.T) {
	type pair [2]string
	for _, tt := range []struct {
		name   string
		fields any
		state  InputState
		want   []pair
	}{
		{
			"plain", map[string]string{"alpha": " last ", "Z": " middle ", "Alpha": " first "},
			InputReported, []pair{{"alpha", "first"}, {"z", "middle"}, {"alpha", "last"}},
		},
		{
			"multi", map[string][]string{"B": {" one ", "two"}, "A": {"first"}},
			InputReported, []pair{{"a", "first"}, {"b", "one"}, {"b", "two"}},
		},
		{
			"http", http.Header{"Z": {"1", "2"}, "A": {"blue"}},
			InputReported, []pair{{"a", "blue"}, {"z", "1"}, {"z", "2"}},
		},
		{
			"decoded", map[string]any{"C": "last", "A": []any{"x", " y "}, "B": []string{"one", "two"}},
			InputReported, []pair{{"a", "x"}, {"a", "y"}, {"b", "one"}, {"b", "two"}, {"c", "last"}},
		},
		{
			"mixed", map[string]any{"B": []any{"one", 17, "two"}, "A": []string{}, "C": "three"},
			InputInconsistent, []pair{{"b", "one"}, {"b", "two"}, {"c", "three"}},
		},
		{"empty", map[string][]string{"A": nil}, InputInconsistent, nil},
		{
			"lines", "Z: blue\r\nÉté: green\nÉté: gray\nZ: orange",
			InputReported, []pair{{"z", "blue"}, {"été", "green"}, {"été", "gray"}, {"z", "orange"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []pair
			state := VisitHTTPHeaders(tt.fields, func(k, v string) { got = append(got, pair{k, v}) })
			if state != tt.state || !slices.Equal(got, tt.want) {
				t.Fatalf("got %s %q, want %s %q", state, got, tt.state, tt.want)
			}
		})
	}
}

func TestVisitHTTPHeadersLimits(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 511, 512, 513} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			fields := make(map[string]string, size)
			for i := size - 1; i >= 0; i-- {
				fields[fmt.Sprintf("X-Note-%03d", i)] = fmt.Sprint(i)
			}
			want, count := InputReported, size
			if size == 0 {
				want = InputMissing
			}
			if size > 512 {
				want, count = InputTruncated, 0
			}
			n := 0
			state := VisitHTTPHeaders(fields, func(k, v string) {
				if k != fmt.Sprintf("x-note-%03d", n) || v != fmt.Sprint(n) {
					t.Fatalf("field %d: got %q = %q", n, k, v)
				}
				n++
			})
			if state != want || n != count {
				t.Fatalf("got %s with %d fields, want %s with %d", state, n, want, count)
			}
		})
	}
	for _, tt := range []struct {
		name   string
		fields any
		state  InputState
		count  int
	}{
		{"atFieldLimit", map[string][]string{"A": make([]string, 512)}, InputReported, 512},
		{"overFieldLimit", map[string][]string{"A": make([]string, 513)}, InputTruncated, 512},
		{"atByteLimit", map[string]string{"A": strings.Repeat("x", LongText-1)}, InputReported, 1},
		{"overByteLimit", map[string]string{"A": strings.Repeat("x", LongText)}, InputTruncated, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := 0
			state := VisitHTTPHeaders(tt.fields, func(string, string) { n++ })
			if state != tt.state || n != tt.count {
				t.Fatalf("got %s with %d fields, want %s with %d", state, n, tt.state, tt.count)
			}
		})
	}
}

func BenchmarkVisitHTTPHeaders(b *testing.B) {
	for _, fixture := range headerVisitBenchmarks() {
		b.Run(fixture.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				VisitHTTPHeaders(fixture.fields, func(string, string) {})
			}
		})
	}
}

type headerVisitFixture struct {
	name   string
	fields any
}

func headerVisitBenchmarks() []headerVisitFixture {
	makeFields := func(n int) map[string]string {
		m := make(map[string]string, n)
		for i := range n {
			m[fmt.Sprintf("X-Label-%03d", i)] = "example"
		}
		return m
	}
	multi := make(http.Header)
	for i := range 8 {
		name := fmt.Sprintf("X-Note-%02d", i)
		for range 8 {
			multi[name] = append(multi[name], "example")
		}
	}
	return []headerVisitFixture{
		{"Decoded6", map[string]any{
			"Host": "catalog.example.invalid", "User-Agent": "ExampleStore/1.0",
			"Content-Type": "application/json", "Content-Length": "120",
			"Accept": "application/json", "Accept-Language": "en-US",
		}},
		{"Map1", makeFields(1)},
		{"Map16", makeFields(16)},
		{"Map17", makeFields(17)},
		{"Map128", makeFields(128)},
		{"Map512", makeFields(512)},
		{"Repeated8x8", multi},
		{"Lines", "X-Note: blue\r\nX-Label: green\r\n"},
	}
}

func TestOfflineHTTPMetadata(t *testing.T) {
	for _, kind := range []string{"http_request", "api_request"} {
		s, ok := EventSchemaFor(kind)
		if !ok {
			t.Fatal(kind)
		}
		for _, k := range []string{"headers", "headers_truncated", "body", "body_truncated", "cookies"} {
			n := 0
			for _, field := range s.OptionalKeys {
				if field == k {
					n++
				}
			}
			if n != 1 || slices.Contains(s.RequiredKeys, k) {
				t.Fatalf("%s should list %s once and only as optional", kind, k)
			}
		}
	}
	for _, state := range []InputState{InputMissing, InputReported, InputInconsistent, InputUnavailable, InputTruncated} {
		for _, flag := range []any{true, false, "false", nil, 1} {
			want := InputInconsistent
			if state == InputTruncated || flag == true {
				want = InputTruncated
			} else if flag == false {
				want = state
			}
			if got := WithHTTPTruncation(state, map[string]any{"cut": flag}, "cut"); got != want {
				t.Fatalf("%s %v returned %s, want %s", state, flag, got, want)
			}
		}
		if WithHTTPTruncation(state, nil, "cut") != state {
			t.Fatal("missing flag changed input status")
		}
	}
}

func TestOfflineHTTPMediaTypes(t *testing.T) {
	for _, tt := range []struct {
		a, b       string
		compatible bool
	}{
		{"application/json", "Application/JSON; Charset=UTF-8", true},
		{"application/json; charset=utf-8", "Application/JSON; Charset=\"UTF-8\"", true},
		{"text/plain; title=Thursday; charset=utf-8", "TEXT/PLAIN; CHARSET=UTF-8; title=Thursday", true},
		{"multipart/form-data; boundary=Sheet", "multipart/form-data", true},
		{"multipart/form-data; boundary=Sheet", "multipart/form-data; boundary=sheet", false},
		{"application/json", "application/problem+json", false},
		{"text/plain; charset=utf-8", "text/plain; charset=ascii", false},
		{"text/plain; title=A", "text/plain; name=A", false},
		{"text/plain", "text/plain; broken", false},
		{"text/plain", "text/plain; title=" + strings.Repeat("t", 4096), false},
	} {
		for _, pair := range [][2]string{{tt.a, tt.b}, {tt.b, tt.a}} {
			value, ok := MergeHTTPContentType(pair[0], pair[1])
			if ok != tt.compatible || !ok && value != pair[0] {
				t.Fatalf("media compatibility %t, want %t", ok, tt.compatible)
			}
			if ok && strings.Contains(tt.a, "boundary") && !strings.Contains(value, "boundary=Sheet") {
				t.Fatal("lost multipart boundary")
			}
		}
	}
}
