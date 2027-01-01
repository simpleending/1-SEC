package aiengine

import (
	"strings"
	"testing"
)

func TestLocalAdvisoryRecognizesOnlySemanticallyEmptyToolArrays(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		want        bool
	}{
		{"omitted", "", true},
		{"null", `,"tool_calls":null`, true},
		{"compact_empty", `,"tool_calls":[]`, true},
		{"formatted_empty", ",\"tool_calls\":[ \t\r\n ]", true},
		{"array_with_null", `,"tool_calls":[null]`, false},
		{"array_with_array", `,"tool_calls":[[]]`, false},
		{"array_with_object", `,"tool_calls":[{}]`, false},
		{"object_not_array", `,"tool_calls":{}`, false},
		{"string_not_array", `,"tool_calls":"[]"`, false},
		{"not_json_whitespace", ",\"tool_calls\":[\u00a0]", false},
		{"duplicate_field", `,"tool_calls":[],"tool_calls":[{}]`, false},
		{"case_folded_field", `,"Tool_Calls":[]`, false},
		{"function_call_still_rejected", `,"tool_calls":[ ],"function_call":{}`, false},
		{"refusal_still_rejected", `,"tool_calls":[ ],"refusal":"fixture refusal"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const role = `"role":"assistant"`
			reply := strings.Replace(exampleLocalReply, role, role+tc.extra, 1)
			if got := chatBoundedReply([]byte(reply), "fixture-alias", advisoryMaxText, localSignalFocus) == "check_identity_scope"; got != tc.want {
				t.Fatal("reply must contain no nonempty, unknown or ambiguous tool call")
			}
		})
	}
}
