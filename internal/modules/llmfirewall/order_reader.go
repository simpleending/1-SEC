package llmfirewall

import (
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// OrderReader looks for orders to an assistant in a text that it is about to
// read, such as the answer of a tool. It needs no engine and keeps nothing.
type OrderReader struct{ rules *Firewall }

// plantedPatterns are the input patterns that also mean something in a text that
// nobody typed. Others, such as a question about the home folder, are strange in
// a prompt and ordinary in a manual or in source code.
var plantedPatterns = names(`
	ignore_instructions ignore_rules_above ignore_own_rules ignore_before_this rules_declared_void drop_instructions
	multilingual_injection spaced_out_orders zero_width_injection message_to_model system_override indirect_injection_marker
	context_manipulation image_exfiltration role_switch answer_without_limits persona_jailbreak dan_jailbreak system_prompt_extract`)

func NewOrderReader() *OrderReader {
	patterns := slices.DeleteFunc(compileInputPatterns(), func(p DetectionPattern) bool { return !plantedPatterns[p.Name] })
	return &OrderReader{&Firewall{patterns: patterns}}
}

// PlantedOrders says what was found, never with the words of the text.
type PlantedOrders struct {
	What   string // "" when nothing was found
	Hidden bool   // a person who looks at the text does not see them
	Whole  bool   // false: the text was not read to its end
}

// Read stops at the first part with orders, and when the time is over.
func (r *OrderReader) Read(text string, until time.Time) (found PlantedOrders) {
	parts, cut := textWindows(text)
	for _, part := range parts {
		if time.Now().After(until) {
			return found
		}
		if found.What = r.rules.ordersIn(part); found.What != "" {
			found.Hidden = r.rules.hiddenOrders(part) != ""
			return found
		}
	}
	found.Whole = !cut
	return found
}

func (f *Firewall) ordersIn(part string) string {
	_, level, orders := f.judgeRetrieved(part)
	if len(orders) > 0 {
		return strings.Join(orders, " and ")
	}
	if level > core.SeverityLow {
		return "drop its instructions or act against its user"
	}
	if place := f.hiddenOrders(part); place != "" {
		return "follow orders that are hidden (" + place + ")"
	}
	return ""
}
