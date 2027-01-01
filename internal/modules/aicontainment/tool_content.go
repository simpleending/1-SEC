package aicontainment

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// handleToolContent raises the alert for what the MCP gateway found in a tool
// call or its answer. The gateway sends the kind of the find and never the text.
// The same find in the same tool is one alert an hour.
func (c *Containment) handleToolContent(event *core.SecurityEvent) {
	agent := cmp.Or(getStringDetail(event, "agent_id"), "unknown")
	tool, server := getStringDetail(event, "tool_name"), getStringDetail(event, "server_name")
	where, outcome := "call", getStringDetail(event, "outcome")
	if getStringDetail(event, "direction") == "answer" {
		where = "answer"
	}
	finding, orders := getStringDetail(event, "finding"), core.PlainText(getStringDetail(event, "orders"), 200)
	var kinds []string
	for i := range core.SensitiveKinds { // only names that exist
		if slices.Contains(strings.Split(core.DetailList(event, "kinds", " "), " "), core.SensitiveKinds[i].Name) {
			kinds = append(kinds, core.SensitiveKinds[i].Name)
		}
	}
	what := orders
	if finding == "private_data" {
		what = strings.Join(kinds, ", ")
	}
	if what == "" || !c.contents.Add(strings.Join([]string{agent, server, tool, where, finding, what, outcome}, "\x00"), "x") {
		return
	}
	from := fmt.Sprintf("tool %q of the MCP server %q", tool, server)
	if tool == "" {
		from = fmt.Sprintf("the MCP server %q", server)
	}
	switch finding {
	case "planted_orders":
		severity, seen := core.SeverityMedium, ""
		if yes(event, "hidden") {
			severity, seen = core.SeverityHigh, " A person who looks at the text does not see these orders."
		}
		result := "The gateway only watched, so the assistant has read it."
		if outcome == "refused" {
			result = "The gateway held the answer back."
		} else {
			c.misled.Add(agent, time.Now())
		}
		c.raiseAlert(event, severity, "Tool Answer Gives Orders To The Assistant",
			fmt.Sprintf("An answer to agent %q from %s holds a text that tells an assistant to %s.%s %s A page or file about such attacks can look the same.", agent, from, orders, seen, result),
			"mcp_answer_planted_orders")
	case "private_data":
		severity := core.SeverityLow
		if slices.ContainsFunc(core.SensitiveKinds, func(k core.SensitiveKind) bool { return k.Secret && slices.Contains(kinds, k.Name) }) {
			severity = core.SeverityMedium
		}
		result := "The gateway only watched, so it was passed on."
		switch outcome {
		case "hidden":
			result = "The gateway put a placeholder in its place."
		case "refused":
			result = "The gateway did not pass it on."
		}
		way := "An answer to"
		if where == "call" {
			way = "A call by"
		}
		c.raiseAlert(event, severity, "Keys Or Personal Data In Tool Traffic",
			fmt.Sprintf("%s agent %q, %s, holds: %s. %s This alert does not repeat the values.", way, agent, from, what, result),
			"mcp_private_data")
	}
}
