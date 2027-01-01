package mcpgate

// What is in the calls and in the answers: orders to the assistant that somebody
// planted, and keys or personal data. The search runs here, so the text goes
// nowhere and the search works without the engine. The engine gets only the kind
// of the find, for the alert.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
)

// What to do with a find.
const (
	ContentOff    = "off"
	ContentWatch  = "watch"
	ContentHide   = "hide" // put a placeholder in its place; only for private values
	ContentRefuse = "refuse"
)

const (
	maxRead     = 256 << 10 // text of one message
	maxReadTime = 2 * time.Second
	maxPrivate  = 200 // values in one message
	maxReports  = 1000
	hiddenValue = "[hidden:" // begins a placeholder
)

func (g *gateway) checkModes() error {
	if !slices.Contains([]string{ContentOff, ContentWatch, ContentRefuse}, g.Orders) {
		return errors.New("orders in answers can be off, watch or refuse")
	}
	if !slices.Contains([]string{ContentOff, ContentWatch, ContentHide, ContentRefuse}, g.Private) {
		return errors.New("private data can be off, watch, hide or refuse")
	}
	if g.Watch && (g.Orders == ContentRefuse || g.Private == ContentHide || g.Private == ContentRefuse) {
		return errors.New("a gateway that only watches cannot hide or refuse anything")
	}
	return nil
}

var orderReader = sync.OnceValue(llmfirewall.NewOrderReader)

// A textPart is a text inside a JSON value, and where it stands.
type textPart struct {
	begin, end int
	text       string
	name       string // of the field that holds it
	number     bool
}

// shortestNumber has as many digits as the shortest personal number.
const shortestNumber = 9

// readTexts returns every text and long number of a JSON value, names of fields
// included, so that a field that stands twice hides nothing. Pictures and other
// files are left out. Whole is false if there is more text than is read.
func readTexts(data []byte) (parts []textPart, whole bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	type level struct {
		fields, value bool // value: the next word belongs to name
		name          string
	}
	open := []level{{}}
	for size := 0; ; {
		from := int(d.InputOffset())
		word, err := d.Token()
		if err != nil {
			return parts, true // the message was valid, so this is its end
		}
		at := &open[len(open)-1]
		if mark, ok := word.(json.Delim); ok {
			if mark == '}' || mark == ']' {
				open = open[:len(open)-1]
				continue
			}
			at.value = false
			open = append(open, level{fields: mark == '{', name: at.name})
			continue
		}
		part := textPart{}
		begins := "\""
		switch word := word.(type) {
		case string:
			part.text = word
		case json.Number:
			part.text, part.number, begins = word.String(), true, "-0123456789"
		}
		if at.fields && !at.value {
			at.name, at.value = part.text[max(0, len(part.text)-64):], true
		} else {
			part.name, at.value = at.name, false
		}
		if part.text == "" || part.number && len(part.text) < shortestNumber || encodedFile(part.text) {
			continue
		}
		part.begin, part.end = from+bytes.IndexAny(data[from:], begins), int(d.InputOffset())
		if size += len(part.text); size > maxRead {
			part.text = part.text[:len(part.text)-(size-maxRead)]
			return append(parts, part), false
		}
		parts = append(parts, part)
	}
}

// encodedFile is true for the base64 form of a file. Nobody can read it, and no
// blank is in it.
func encodedFile(text string) bool {
	return len(text) > 1<<10 && !strings.ContainsFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("+/=-_", r))
	})
}

// content is what was found in one call or answer.
type content struct {
	value  json.RawMessage // to pass on, perhaps with placeholders
	found  []string        // for the record
	refuse string          // why it must not pass
}

// readContent searches a call, or what a tool answered.
func (g *gateway) readContent(value json.RawMessage, tool string, answer bool) content {
	c := content{value: value}
	orders := g.Orders
	if !answer {
		orders = ContentOff // the assistant wrote it
	}
	if orders == ContentOff && g.Private == ContentOff {
		return c
	}
	until := time.Now().Add(maxReadTime)
	parts, whole := readTexts(value)
	where := "call"
	if answer {
		where = "answer"
	}

	if g.Private != ContentOff {
		kinds, hidden, all := findPrivate(value, parts, until)
		whole = whole && all
		if len(kinds) > 0 {
			names := slices.Sorted(maps.Keys(kinds))
			what, action := "holds "+strings.Join(names, ", "), "watched"
			switch g.Private {
			case ContentHide:
				c.value, action = hidden, "hidden"
			case ContentRefuse:
				c.refuse, action = "the "+where+" "+what, "refused"
			}
			c.found = append(c.found, what)
			g.told1(where+what, "the %s of tool %s %s: %s", where, quote(tool), what, action)
			g.reportFind(map[string]any{"tool_name": tool, "direction": where, "finding": "private_data", "kinds": names, "outcome": action})
		}
	}
	if orders != ContentOff {
		var b strings.Builder
		for _, part := range parts {
			if !part.number {
				b.WriteString(part.text)
				b.WriteByte('\n')
			}
		}
		planted := orderReader().Read(b.String(), until)
		whole = whole && (planted.Whole || planted.What != "")
		if planted.What != "" {
			what, action := "holds a text that tells the assistant to "+planted.What, "watched"
			if orders == ContentRefuse {
				c.refuse, action = "the answer "+what, "refused"
			}
			c.found = append(c.found, what)
			g.told1("orders "+tool+planted.What, "the answer of tool %s %s: %s", quote(tool), what, action)
			g.reportFind(map[string]any{"tool_name": tool, "direction": where, "finding": "planted_orders", "orders": planted.What, "hidden": planted.Hidden, "outcome": action})
		}
	}
	if !whole {
		c.found = append(c.found, "was not read to its end")
		g.mu.Lock()
		g.partly++
		g.mu.Unlock()
		if c.refuse == "" && (orders == ContentRefuse || g.Private == ContentHide || g.Private == ContentRefuse) {
			c.refuse = fmt.Sprintf("the %s is too long to check: more than %d KB of text, %d private values or %s", where, maxRead>>10, maxPrivate, maxReadTime)
		}
		g.told1("partly "+where+tool, "the %s of tool %s was too long to read to its end", where, quote(tool))
	}
	return c
}

// told1 tells the person once in a session.
func (g *gateway) told1(once, format string, a ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.say(once, format, a...)
}

// findPrivate counts keys and personal numbers by kind, and returns the value
// with a placeholder for each. Mail addresses and phone numbers are ordinary.
func findPrivate(value []byte, parts []textPart, until time.Time) (kinds map[string]int, hidden json.RawMessage, whole bool) {
	kinds = map[string]int{}
	wanted := func(k *core.SensitiveKind) bool { return k.Name != "email" && k.Name != "phone" }
	var out []byte
	done, left := 0, maxPrivate
	for _, part := range parts {
		if left <= 0 || time.Now().After(until) {
			return kinds, nil, false
		}
		// Some values are known only by the name beside them.
		lead := ""
		if part.name != "" {
			lead = part.name + ": "
		}
		found := core.FindSensitive(lead+part.text, wanted, left)
		left -= len(found)
		var b strings.Builder
		at := 0
		for _, m := range found {
			if m.Begin, m.End = m.Begin-len(lead), m.End-len(lead); m.Begin < 0 {
				continue
			}
			one := part.text[m.Begin:m.End]
			if !m.Sure || strings.HasPrefix(one, hiddenValue) || strings.HasPrefix(one, "pk_") { // Stripe's public key is made to be seen
				continue
			}
			kinds[m.Kind.Name]++
			b.WriteString(part.text[at:m.Begin])
			b.WriteString(hiddenValue + m.Kind.Name + "]")
			at = m.End
		}
		if at == 0 {
			continue
		}
		b.WriteString(part.text[at:])
		out = append(out, value[done:part.begin]...)
		out = append(out, encode(b.String())...)
		done = part.end
	}
	return kinds, append(out, value[done:]...), left > 0
}

// reportFind sends one event for the same find in a session. After a failure
// the next find tries again.
func (g *gateway) reportFind(details map[string]any) {
	if g.Client == nil {
		return
	}
	key := fmt.Sprint(details) // maps print in the order of their names
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reported[key] {
		return
	}
	if len(g.reported) >= maxReports {
		g.unreported++
		return
	}
	g.reported[key] = true
	details["agent_id"], details["server_name"], details["session_id"], details["via"] = g.Agent, g.Name, g.session, "gateway"
	g.reports.Add(1)
	go func() {
		defer g.reports.Done()
		if err := g.Client.Report(context.Background(), "mcp_tool_content", "the MCP gateway found something in a tool call or its answer", details); err != nil {
			g.mu.Lock()
			delete(g.reported, key)
			g.unreported++
			g.say("report find", "a find was not reported to the engine: %v", err)
			g.mu.Unlock()
		}
	}()
}

// readAnswer searches what a tool or a resource answered. It is known by its
// form, so no answer can pass as another one. Held is the message in its place.
func (g *gateway) readAnswer(m, result object, tool string) (changed bool, found []string, held json.RawMessage) {
	field := "error"
	if result["content"] != nil || result["contents"] != nil || result["structuredContent"] != nil {
		field = "result"
	} else if m["error"] == nil {
		return false, nil, nil
	}
	c := g.readContent(m[field], tool, true)
	if c.refuse == "" {
		changed = len(c.value) != len(m[field]) || !bytes.Equal(c.value, m[field])
		m[field] = c.value
		return changed, c.found, nil
	}
	g.mu.Lock()
	g.heldBack++
	g.mu.Unlock()
	text := "1-SEC held back this answer: " + c.refuse + ". "
	if tool != "" {
		text += "The tool has already run, so do not call it again for the same; tell the person."
	} else {
		text += "Tell the person."
	}
	if result["content"] == nil && result["structuredContent"] == nil {
		return true, c.found, encode(failure(m["id"], -32000, text))
	}
	instead := map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": text}}}
	if kind := result["resultType"]; kind != nil {
		instead["resultType"] = "complete"
	}
	return true, c.found, encode(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": instead})
}
