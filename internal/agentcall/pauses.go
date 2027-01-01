package agentcall

import (
	"encoding/json"
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

const maxKeptPauses = 1000

// PausedFile keeps the pauses that the engine at this address reported. Each
// hook call is a new process, and the engine may be away when it runs.
func PausedFile(base string) string {
	folder := core.LocalKeyFolder()
	if folder == "" {
		return ""
	}
	sum := fnv.New64a()
	_, _ = sum.Write([]byte(base))
	return filepath.Join(folder, "agent-paused-"+strconv.FormatUint(sum.Sum64(), 16))
}

func (c *Client) readPauses() (pauses []aicontainment.AgentPause) {
	if c.Pauses == "" {
		return nil
	}
	if info, err := os.Stat(c.Pauses); err != nil || info.Size() > 4<<20 {
		return nil
	}
	data, err := os.ReadFile(c.Pauses)
	if err != nil || json.Unmarshal(data, &pauses) != nil {
		return nil
	}
	now := time.Now()
	return slices.DeleteFunc(pauses, func(p aicontainment.AgentPause) bool { return p.Until != nil && !now.Before(*p.Until) })
}

func covers(p aicontainment.AgentPause, call aicontainment.AgentCall) bool {
	return strings.EqualFold(p.Agent, call.Agent) && (p.Session == "" || p.Session == call.Session)
}

// keepPause writes down what the engine said about this agent.
func (c *Client) keepPause(call aicontainment.AgentCall, verdict aicontainment.AgentVerdict) {
	if c.Pauses == "" || call.Refused != "" { // the engine then says nothing about a pause
		return
	}
	before := c.readPauses()
	after := slices.DeleteFunc(slices.Clone(before), func(p aicontainment.AgentPause) bool { return covers(p, call) })
	if verdict.Rule == aicontainment.RulePaused {
		pause := aicontainment.AgentPause{Agent: call.Agent, Session: call.Session}
		if verdict.Pause != nil {
			pause = *verdict.Pause
		}
		pause.Reason = verdict.Reason // the whole text, for the agent
		if len(after) < maxKeptPauses {
			after = append(after, pause)
		}
	}
	if slices.EqualFunc(before, after, func(a, b aicontainment.AgentPause) bool {
		return a.Agent == b.Agent && a.Session == b.Session && a.Reason == b.Reason && a.Since.Equal(b.Since) && (a.Until == nil) == (b.Until == nil) && (a.Until == nil || a.Until.Equal(*b.Until))
	}) {
		return
	}
	data, err := json.Marshal(after)
	if err == nil && os.MkdirAll(filepath.Dir(c.Pauses), 0o700) == nil {
		_ = core.WritePrivateFile(c.Pauses, data) // without the file, a pause holds only while the engine answers
	}
}

// pausedBefore is the last answer for a paused agent, for when none comes now.
func (c *Client) pausedBefore(call aicontainment.AgentCall) (verdict aicontainment.AgentVerdict) {
	for _, p := range c.readPauses() {
		if covers(p, call) {
			return aicontainment.AgentVerdict{Decision: aicontainment.AgentRefuse, Rule: aicontainment.RulePaused, Reason: p.Reason, Pause: &p}
		}
	}
	return verdict
}
