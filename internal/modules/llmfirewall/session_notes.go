package llmfirewall

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// sessionNotes is what one conversation has seen so far. An answer that is
// ordinary by itself can be the last step of an attack that began in a mail.
type sessionNotes struct {
	webFetch    bool
	pages       map[string]bool // sites whose pages were read
	named       map[string]bool // sites named inside what was read
	orders      time.Time       // something read gave orders to the assistant
	wantsPrompt time.Time       // someone asked for the assistant's instructions
	prompt      map[string]bool // runs of words from those instructions
	evalFrom    string          // address of an evaluation run that used this conversation
}

const sessionMemory = 24 * time.Hour

func sessionKey(event *core.SecurityEvent) string {
	for _, key := range []string{"session_id", "conversation_id", "agent_id"} {
		if v := getStringDetail(event, key); v != "" {
			return v
		}
	}
	return event.SourceIP
}

// note changes the notes of a conversation under the lock.
func (f *Firewall) note(key string, change func(*sessionNotes)) {
	if key == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.sessions.Get(key)
	if !ok {
		n = &sessionNotes{pages: map[string]bool{}, named: map[string]bool{}}
		f.sessions.Add(key, n)
	}
	change(n)
}

// seen answers a question about a conversation under the lock.
func (f *Firewall) seen(key string, ask func(*sessionNotes) bool) bool {
	if key == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.sessions.Get(key)
	return ok && ask(n)
}

var addressInText = regexp.MustCompile(`(?i)https?://[^\s"'<>)\]]+`)

func (n *sessionNotes) nameSites(text string) {
	for _, address := range addressInText.FindAllString(text, 50) {
		if host := hostOf(address); host != "" && len(n.named) < 100 {
			n.named[host] = true
		}
	}
}

func hostOf(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// wordRuns returns every run of eight words, to compare an answer with the
// assistant's own instructions.
func wordRuns(text string, limit int) map[string]bool {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127)
	})
	if len(words) > limit {
		words = words[:limit]
	}
	runs := map[string]bool{}
	for i := 0; i+8 <= len(words); i++ {
		runs[strings.Join(words[i:i+8], " ")] = true
	}
	return runs
}

// repeatsPrompt is true when an answer gives away a large part of the
// instructions. A sentence or two may be meant for visitors.
func (n *sessionNotes) repeatsPrompt(answer string) bool {
	if len(n.prompt) < 8 {
		return false
	}
	same := 0
	for run := range wordRuns(answer, 4000) {
		if n.prompt[run] {
			same++
		}
	}
	return same*5 >= len(n.prompt)*2
}
