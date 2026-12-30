package apifortress

import (
	"strings"
	"testing"
)

func TestOrderQuantities(t *testing.T) {
	raw := strings.Replace(shopSchema, "type: integer, minimum: 1, maximum: 3", "type: number, multipleOf: 0.01", 1)
	s, err := parseAPISchema([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		amount        string
		faults, skips int
	}{
		{"0", 0, 0}, {"-1.50", 0, 0}, {"0.29", 0, 0}, {"1e-2", 0, 0}, {"0.30000000000000001", 1, 0},
		{"1e-3", 1, 0}, {"1.025", 1, 0}, {"9007199254740993.01", 0, 0}, {"9007199254740993.019", 1, 0},
		{"1e+308", 0, 0}, {"1e-512", 1, 0}, {"1e513", 0, 1}, {"1e-513", 0, 1},
		{"0." + strings.Repeat("1", 255), 0, 1},
	} {
		body := "{\"line\":[\"art\"," + tc.amount + "]}"
		result := s.check(apiRequest{method: "POST", target: "/order", body: &body})
		if len(result.violations) != tc.faults || len(result.unchecked) != tc.skips {
			t.Errorf("amount %.25q returned %+v", tc.amount, result)
		}
	}
	for _, bad := range []string{"-2", "0", "false", "null", "'0.25'", "[2]"} {
		if _, err := parseAPISchema([]byte(strings.Replace(raw, "multipleOf: 0.01", "multipleOf: "+bad, 1))); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
func TestOrderConditionalQuantities(t *testing.T) {
	raw := strings.Replace(deliverySchema, "required: [mode]\n                properties:\n                  mode: {const: ship}", "properties:\n                  boxes: {multipleOf: 2}", 1)
	s, err := parseAPISchema([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body          string
		faults, skips int
	}{
		{"{\"boxes\":2,\"destination\":\"Studio\"}", 0, 0},
		{"{\"boxes\":3,\"time\":0}", 0, 0},
		{"{\"boxes\":5,\"destination\":\"Square\"}", 1, 0},
		{"{\"boxes\":1e513}", 0, 1},
	} {
		result := s.check(apiRequest{method: "POST", target: "/options", body: &tc.body})
		if len(result.violations) != tc.faults || len(result.unchecked) != tc.skips {
			t.Errorf("unexpected result %+v", result)
		}
	}
}
