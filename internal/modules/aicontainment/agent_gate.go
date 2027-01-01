package aicontainment

// Answers for 1sec agent-hook and 1sec mcp-gateway: may this tool call run? The
// answer comes from the role policy and from the agents a person has paused.
// Only calls that go through the hook or the gateway are seen here.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/redact"
	"github.com/google/uuid"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxAgentSessions = 500
	maxSessionCalls  = 50 // kept for the view of one session
	maxSessionTools  = 100
	maxPauses        = 1000
	maxPauseTime     = 30 * 24 * time.Hour
	maxCallText      = 4 << 10 // of one argument in the event
)

// AgentCall is one tool call before it runs, as the hook or gateway saw it.
type AgentCall struct {
	Agent     string         `json:"agent"`
	Session   string         `json:"session,omitempty"`
	Subagent  string         `json:"subagent,omitempty"`
	Assistant string         `json:"assistant,omitempty"`
	Via       string         `json:"via"` // hook or gateway
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Shortened []string       `json:"shortened,omitempty"` // arguments that were cut
	Folder    string         `json:"folder,omitempty"`
	Enforced  bool           `json:"enforced"`          // the sender refuses when told to
	CanAsk    bool           `json:"can_ask,omitempty"` // the sender can let a person decide
	Refused   string         `json:"refused,omitempty"` // the sender's own rule refused it
	Missed    int            `json:"missed,omitempty"`  // earlier calls it could not report
}

// AgentVerdict is the answer. Rule says what decided.
type AgentVerdict struct {
	Decision string `json:"decision"` // allow or refuse, or ask if the sender can
	Rule     string `json:"rule,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Pause says what is paused, so that the sender still knows it without us.
	Pause *AgentPause `json:"pause,omitempty"`
}

// Answers and the rule names a sender has to know.
const (
	AgentAllow  = "allow"
	AgentRefuse = "refuse"
	AgentAsk    = "ask"
	ruleAsk     = "ask_a_person"
	RulePaused  = "paused"
)

// AgentPause stops one agent, or one of its sessions, until a time.
type AgentPause struct {
	Agent   string     `json:"agent"`
	Session string     `json:"session,omitempty"`
	Since   time.Time  `json:"since"`
	Until   *time.Time `json:"until,omitempty"` // none: until a person lifts it
	Reason  string     `json:"reason,omitempty"`
}

// AgentSession is what one session did, without secrets and full arguments.
type AgentSession struct {
	Agent     string             `json:"agent"`
	Session   string             `json:"session"`
	Assistant string             `json:"assistant,omitempty"`
	Via       string             `json:"via"`
	First     time.Time          `json:"first"`
	Last      time.Time          `json:"last"`
	Calls     int                `json:"calls"`
	Refused   int                `json:"refused"`
	Missed    int                `json:"missed"` // the sender could not report these
	Paused    bool               `json:"paused"`
	Tools     map[string]int     `json:"tools"`
	Recent    []AgentSessionCall `json:"recent,omitempty"`
}

// AgentSessionCall is one line in the view of a session.
type AgentSessionCall struct {
	Time     time.Time `json:"time"`
	Tool     string    `json:"tool"`
	Subject  string    `json:"subject,omitempty"`
	Decision string    `json:"decision"` // allowed, refused, asked or observed
	Reason   string    `json:"reason,omitempty"`
}

// AgentView is the answer of the agent list.
type AgentView struct {
	Sessions  []AgentSession `json:"sessions"`
	Pauses    []AgentPause   `json:"pauses"`
	Forgotten int            `json:"forgotten"` // older sessions that no longer fit
	Problem   string         `json:"problem,omitempty"`
}

type agentGate struct {
	mu        sync.Mutex
	file      string
	problem   string
	pauses    []AgentPause
	sessions  *lru.Cache[[2]string, *AgentSession]
	forgotten int
	judged    *lru.Cache[string, roleFinding] // by event ID, until the event comes back
}

func (g *agentGate) start(folder string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sessions, _ = lru.NewWithEvict(maxAgentSessions, func([2]string, *AgentSession) { g.forgotten++ })
	g.judged, _ = lru.New[string, roleFinding](10000)
	g.pauses, g.problem, g.forgotten = nil, "", 0
	g.file = filepath.Join(folder, "agent-pauses.json")
	data, err := os.ReadFile(g.file)
	if err == nil {
		err = json.Unmarshal(data, &g.pauses)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		g.pauses = nil
		g.problem = "the list of paused agents could not be read, so no agent is paused: " + err.Error()
	}
}

func (g *agentGate) takeJudged(id string) (roleFinding, bool) {
	if g.judged == nil {
		return roleFinding{}, false
	}
	found, ok := g.judged.Get(id)
	if ok {
		g.judged.Remove(id)
	}
	return found, ok
}

// pausedLocked drops pauses that are over.
func (g *agentGate) pausedLocked(agent, session string) *AgentPause {
	now := time.Now()
	g.pauses = slices.DeleteFunc(g.pauses, func(p AgentPause) bool { return p.Until != nil && !now.Before(*p.Until) })
	for i, p := range g.pauses {
		if strings.EqualFold(p.Agent, agent) && (p.Session == "" || p.Session == session) {
			return &g.pauses[i]
		}
	}
	return nil
}

func (g *agentGate) saveLocked(next []AgentPause) error {
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(g.file), 0o700); err != nil {
		return err
	}
	if err := core.WritePrivateFile(g.file, data); err != nil {
		return err
	}
	g.pauses, g.problem = next, ""
	return nil
}

// KnowsAgent says if this agent, or this session of it, made a call since the
// engine started.
func (c *Containment) KnowsAgent(agent, session string) bool {
	g := &c.agents
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions != nil && slices.ContainsFunc(g.sessions.Keys(), func(key [2]string) bool {
		return strings.EqualFold(key[0], agent) && (session == "" || key[1] == session)
	})
}

// PauseAgent refuses the calls of an agent, or of one session, from now on. A
// person types the name, so its case does not count.
// Zero minutes means until ResumeAgent.
func (c *Containment) PauseAgent(agent, session string, minutes int, reason string) (AgentPause, error) {
	if err := policyLabel("agent", agent); err != nil {
		return AgentPause{}, err
	}
	if session != "" {
		if err := policyLabel("session", session); err != nil {
			return AgentPause{}, err
		}
	}
	if minutes < 0 || time.Duration(minutes)*time.Minute > maxPauseTime {
		return AgentPause{}, errors.New("minutes must be 0 to 43200; 0 means until you resume it")
	}
	pause := AgentPause{Agent: agent, Session: session, Since: time.Now().UTC().Truncate(time.Second), Reason: redact.Text(core.PlainText(reason, 200))}
	if minutes > 0 {
		until := pause.Since.Add(time.Duration(minutes) * time.Minute)
		pause.Until = &until
	}
	g := &c.agents
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pausedLocked("", "")
	next := slices.DeleteFunc(slices.Clone(g.pauses), func(p AgentPause) bool { return strings.EqualFold(p.Agent, agent) && p.Session == session })
	if len(next) >= maxPauses {
		return AgentPause{}, fmt.Errorf("limited to %d paused agents", maxPauses)
	}
	return pause, g.saveLocked(append(next, pause))
}

// ResumeAgent lifts a pause. Without a session it also lifts those of every
// session of the agent. It returns how many it lifted.
func (c *Containment) ResumeAgent(agent, session string) (int, error) {
	g := &c.agents
	g.mu.Lock()
	defer g.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(g.pauses), func(p AgentPause) bool {
		return strings.EqualFold(p.Agent, agent) && (session == "" || p.Session == session)
	})
	lifted := len(g.pauses) - len(next)
	if lifted == 0 {
		return 0, nil
	}
	return lifted, g.saveLocked(next)
}

// Agents lists sessions, newest first, and pauses. The single calls come only
// when one agent is asked for.
func (c *Containment) Agents(agent, session string) AgentView {
	g := &c.agents
	g.mu.Lock()
	defer g.mu.Unlock()
	view := AgentView{Sessions: []AgentSession{}, Pauses: []AgentPause{}, Forgotten: g.forgotten, Problem: g.problem}
	if g.sessions == nil {
		return view
	}
	for _, s := range g.sessions.Values() {
		if agent != "" && !strings.EqualFold(s.Agent, agent) || session != "" && s.Session != session {
			continue
		}
		one := *s
		one.Tools, one.Recent = maps.Clone(s.Tools), slices.Clone(s.Recent)
		one.Paused = g.pausedLocked(s.Agent, s.Session) != nil
		if agent == "" {
			one.Recent = nil
		}
		view.Sessions = append(view.Sessions, one)
	}
	slices.SortFunc(view.Sessions, func(a, b AgentSession) int { return b.Last.Compare(a.Last) })
	g.pausedLocked("", "")
	view.Pauses = append(view.Pauses, g.pauses...)
	return view
}

// DecideAgentCall answers before the call runs. The caller publishes the event,
// so the call also passes the usual checks and can raise an alert.
func (c *Containment) DecideAgentCall(call AgentCall) (AgentVerdict, *core.SecurityEvent, error) {
	for kind, value := range map[string]string{"agent": call.Agent, "tool": call.Tool} {
		if err := policyLabel(kind, value); err != nil {
			return AgentVerdict{}, nil, err
		}
	}
	for kind, value := range map[string]string{"session": call.Session, "subagent": call.Subagent, "assistant": call.Assistant} {
		if value != "" {
			if err := policyLabel(kind, value); err != nil {
				return AgentVerdict{}, nil, err
			}
		}
	}
	if call.Via != "hook" && call.Via != "gateway" {
		return AgentVerdict{}, nil, errors.New("via must be hook or gateway")
	}
	if c.agents.sessions == nil {
		return AgentVerdict{}, nil, errors.New("the module is not running")
	}

	verdict := AgentVerdict{Decision: AgentAllow}
	targets := callTargets(call)
	var found roleFinding
	c.agents.mu.Lock()
	pause := c.agents.pausedLocked(call.Agent, call.Session)
	if pause != nil {
		pause = &AgentPause{pause.Agent, pause.Session, pause.Since, pause.Until, pause.Reason}
	}
	c.agents.mu.Unlock()
	switch {
	case call.Refused != "":
		verdict = AgentVerdict{Decision: AgentRefuse, Rule: "local", Reason: redact.Text(core.PlainText(call.Refused, 300))}
	case pause != nil:
		reason := "a person has paused this agent"
		if pause.Until != nil {
			reason += " until " + pause.Until.Format("2006-01-02 15:04 UTC")
		}
		if pause.Reason != "" {
			reason += ": " + pause.Reason
		}
		verdict = AgentVerdict{AgentRefuse, RulePaused, reason, pause}
	case c.roleChecks.policy != nil:
		found = c.roleChecks.judge(roleCall{call.Agent, call.Session, call.Tool, targets, call.Arguments, call.Shortened})
		if found.alertType != "" {
			verdict = AgentVerdict{Decision: AgentRefuse, Rule: found.alertType, Reason: found.text}
		} else if found.ask != "" {
			verdict = AgentVerdict{Decision: AgentAsk, Rule: ruleAsk, Reason: found.ask}
			if !call.CanAsk {
				verdict.Decision = found.cannotAsk
				if call.Enforced {
					verdict.Reason += ", and nobody can be asked here"
				}
			}
		}
	}

	refused := verdict.Decision == AgentRefuse && (call.Enforced || verdict.Rule == RulePaused || verdict.Rule == "local")
	event := callEvent(call, targets, verdict, refused)
	c.agents.judged.Add(event.ID, found) // also without a finding: it was counted
	c.agents.record(call, callSubject(call, targets), verdict, refused)
	return verdict, event, nil
}

func (g *agentGate) record(call AgentCall, subject string, verdict AgentVerdict, refused bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now().UTC()
	key := [2]string{call.Agent, call.Session}
	s, ok := g.sessions.Get(key)
	if !ok {
		s = &AgentSession{Agent: call.Agent, Session: call.Session, First: now, Tools: map[string]int{}}
		g.sessions.Add(key, s)
	}
	s.Assistant, s.Via, s.Last = call.Assistant, call.Via, now
	s.Calls++
	s.Missed += max(0, min(call.Missed, 1_000_000))
	decision := "allowed"
	if refused {
		decision = "refused"
		s.Refused++
	} else if verdict.Decision == AgentAsk {
		decision = "asked" // the answer of the person is not known here
	} else if verdict.Decision == AgentRefuse {
		decision = "observed" // a rule said no, and the sender only watches
	}
	if _, known := s.Tools[call.Tool]; known || len(s.Tools) < maxSessionTools {
		s.Tools[call.Tool]++
	} else {
		s.Tools["(other tools)"]++
	}
	if len(s.Recent) >= maxSessionCalls {
		s.Recent = slices.Delete(s.Recent, 0, 1)
	}
	s.Recent = append(s.Recent, AgentSessionCall{now, call.Tool, subject, decision, verdict.Reason})
}

// targetNames are arguments that name a file, a folder or an address.
var targetNames = []string{"url", "uri", "urls", "href", "endpoint", "file_path", "filepath", "path", "paths", "file", "files", "filename", "notebook_path", "target_file",
	"source", "destination", "src", "dst", "directory", "dir", "folder"}

// callTargets collects every address and path of the call. Relative paths are
// seen from the working folder.
func callTargets(call AgentCall) map[string]any {
	out := map[string]any{}
	add := func(name string, value any) {
		text, ok := value.(string)
		if !ok {
			out[name] = value // not readable, so a limited tool is refused
			return
		}
		if text != "" && !strings.Contains(text, "://") && call.Folder != "" && !strings.HasPrefix(text, "/") && !strings.HasPrefix(text, `\`) &&
			!(len(text) > 1 && text[1] == ':') && !strings.HasPrefix(text, "~") {
			text = strings.TrimRight(call.Folder, `/\`) + "/" + text
		}
		out[name] = text
	}
	for name, value := range call.Arguments {
		if !slices.Contains(targetNames, strings.ToLower(name)) {
			continue
		}
		if slices.Contains(call.Shortened, name) {
			out[name] = nil
			continue
		}
		if list, ok := value.([]any); ok {
			for i, item := range list[:min(len(list), 1000)] {
				add(fmt.Sprintf("%s[%d]", name, i), item)
			}
			if len(list) > 1000 {
				out[name] = nil
			}
			continue
		}
		add(name, value)
	}
	patch, ok := call.Arguments["command"].(string)
	if !ok {
		patch, ok = call.Arguments["input"].(string)
	}
	if ok && call.Tool == "apply_patch" {
		n := 0
		if len(call.Shortened) > 0 {
			out["patch"] = nil // the rest could name other files
		}
		for line := range strings.Lines(patch) {
			for _, start := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
				if file, found := strings.CutPrefix(line, start); found && n < 1000 {
					add(fmt.Sprintf("patch[%d]", n), strings.TrimSpace(file))
					n++
				}
			}
		}
	}
	return out
}

// callSubject is one short line for a person.
func callSubject(call AgentCall, targets map[string]any) string {
	text := ""
	if len(targets) > 0 {
		names := slices.Sorted(maps.Keys(targets))
		text, _ = targets[names[0]].(string)
		text = safeTarget(text)
		if len(names) > 1 {
			text += fmt.Sprintf(" and %d more", len(names)-1)
		}
	} else if command, ok := call.Arguments["command"].(string); ok {
		text = redact.Text(command)
	} else if len(call.Arguments) > 0 {
		names := slices.Sorted(maps.Keys(call.Arguments))
		text = "arguments: " + strings.Join(names[:min(len(names), 10)], ", ")
	}
	return core.PlainText(redact.Text(text), 120)
}

func callEvent(call AgentCall, targets map[string]any, verdict AgentVerdict, refused bool) *core.SecurityEvent {
	// Not in the name of this module: the engine gives a module none of its own
	// events, and the alerts come from there.
	event := core.NewSecurityEvent("agent_gate", "tool_call", core.SeverityInfo, "An AI agent asked to use the tool "+core.PlainText(call.Tool, 100))
	event.ID = "agent-" + uuid.NewString()
	event.Source = "1sec-" + call.Via
	d := event.Details
	d["agent_id"], d["tool"], d["action"] = call.Agent, call.Tool, call.Tool
	d["decision"], d["via"] = "observed", call.Via
	if refused {
		d["decision"], d["blocked"] = "refused", true
	} else if verdict.Decision == AgentAsk {
		d["decision"] = "asked"
	}
	if verdict.Reason != "" {
		d["decision_reason"] = verdict.Reason
	}
	for key, value := range map[string]string{"session_id": call.Session, "subagent": call.Subagent, "assistant": call.Assistant, "working_folder": call.Folder} {
		if value != "" {
			d[key] = redact.Cut(value, 1000)
		}
	}
	if len(call.Arguments) > 0 {
		d["arguments"] = redact.Value(call.Arguments, maxCallText)
	}
	inside, known := cleanAbsolutePath(call.Folder)
	inside = strings.TrimSuffix(inside, "/") + "/"
	for _, name := range slices.Sorted(maps.Keys(targets)) {
		text, _ := targets[name].(string)
		if text == "" {
			continue
		}
		if strings.Contains(text, "://") {
			d["url"] = redact.Text(text)
		}
		if d["target"] == nil {
			d["target"] = redact.Text(safeTarget(text))
			// A file of the project is ordinary whatever its name is, so the
			// check for sensitive places must not see the name.
			if cleaned, ok := cleanAbsolutePath(text); ok && known && strings.HasPrefix(cleaned, inside) {
				d["target_in_folder"] = true
			}
		}
	}
	if d["target"] == nil && len(call.Arguments) > 0 {
		// The same call again is a loop, another call of the same tool is not.
		data, _ := json.Marshal(call.Arguments)
		d["target"] = fmt.Sprintf("call %x", sha256.Sum256(data))[:13]
	}
	return event
}
