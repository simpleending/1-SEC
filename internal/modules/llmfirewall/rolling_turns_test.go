package llmfirewall

import (
	"strings"
	"testing"
	"time"
)

func TestOrdinaryConversationCountsOnlyRetainedChronologicalTurns(t *testing.T) {
	tracker := NewMultiTurnTracker()
	const fixture = "fictional-session"
	const retained = 100
	var reference []turnRecord

	for i := 0; i < 360; i++ {
		// These synthetic labels are supplied directly to the tracker; all
		// content is ordinary, and no detector or integration is invoked.
		marked := i%3 == 0
		content := "Routine update " + strings.Repeat("a", i%17)
		got := tracker.RecordAndAnalyze(fixture, content, marked)
		reference = append(reference, turnRecord{suspicious: marked, length: len(content)})
		if len(reference) > retained {
			reference = reference[1:]
		}
		count := 0
		state, exists := tracker.sessions.Peek(fixture)
		if !exists || got.TurnCount != len(reference) || len(state.turns) != len(reference) {
			t.Fatalf("turn %d: incorrect retained window size", i)
		}
		for j, row := range reference {
			if row.suspicious {
				count++
			}
			if live := state.turns[j]; live.suspicious != row.suspicious || live.length != row.length {
				t.Fatalf("turn %d: retained turns lost chronological order at %d", i, j)
			}
		}
		if got.SuspiciousTurns != count {
			t.Fatalf("turn %d: reported %d marked turns for reference count %d", i, got.SuspiciousTurns, count)
		}
	}
	state, _ := tracker.sessions.Peek(fixture)
	state.lastSeen = time.Now().Add(-time.Hour)
	got := tracker.RecordAndAnalyze(fixture, "Ordinary fresh note", false)
	if got.TurnCount != 1 || got.SuspiciousTurns != 0 {
		t.Fatalf("fresh session inherited the retired window: %+v", got)
	}
}
