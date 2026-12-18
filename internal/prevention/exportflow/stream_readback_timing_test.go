package exportflow

import (
	"testing"
	"time"
)

// Use the real public observer method on the same owned inert receive
// record in both lanes. The fixture does not construct a gateway, open a
// pipe or call an executor; the existing CheckStream only reads the record.
func observeFixtureStream(a Action, facts localReceiveFacts, claim Receipt) Outcome {
	owner := &workloadTrial{}
	state := &preparedExportState{
		stream: &trialStream{trial: owner},
		pipe:   &localExportPipe{facts: facts},
	}
	observer := ExportObserver{observer: owner}
	return observer.CheckStream(ExportCut{action: a, origin: state}, PreparedExport{state: state}, claim)
}

// These cases use only reviewed reference items and receiver read records.
// No stream, external byte receiver, command, listener or action is opened.
func TestExportReceiptProjection(t *testing.T) {
	cut := time.Unix(1_700_000_000, 0)
	a := Action{
		binding:  Binding{InstanceID: ID{1}, GrantID: ID{2}, AlertID: ID{3}, ActionID: ID{4}},
		decision: "revoked", execution: "executed", kind: proofCut, expected: 24,
		signalAt: cut.Add(-20 * time.Microsecond), finishedAt: cut,
	}
	checked := cut.Add(50 * time.Microsecond)
	refused := cut.Add(40 * time.Microsecond)
	seven := int64(7)
	example := Receipt{Binding: a.binding, State: ReceiverEnded, ObservedAt: checked, ProtectedBytes: &seven, ResumeRefused: true}
	for _, c := range []struct {
		name          string
		start, finish int
		want          string
	}{
		{"strictly before cutoff", -8, -4, "interrupted"},
		{"read spans cutoff", -3, 4, "unverified"},
		{"read starts at cutoff", 0, 4, "unverified"},
		{"read finishes at cutoff", -4, 0, "unverified"},
		{"terminal read was strictly later", 3, 6, "failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			facts := localReceiveFacts{created: true, terminal: true, bytes: seven, lastBytes: seven,
				lastStart:  cut.Add(time.Duration(c.start) * time.Microsecond),
				lastFinish: cut.Add(time.Duration(c.finish) * time.Microsecond),
				seen:       cut.Add(20 * time.Microsecond), resumeRefusedAt: refused,
			}
			out := observeFixtureStream(a, facts, example)
			if out.Binding != a.binding || out.Execution != "executed" || out.Effect != c.want ||
				out.ProtectedBytes == nil || *out.ProtectedBytes != seven ||
				(out.SignalToEvidenceUS != nil) != (c.want != "unverified") {
				t.Fatalf("unexpected receiver projection: %+v", out)
			}
		})
	}

	t.Run("verified zero remains zero and no receipt remains unknown", func(t *testing.T) {
		zero := int64(0)
		facts := localReceiveFacts{created: true, terminal: true, seen: cut.Add(20 * time.Microsecond),
			resumeRefusedAt: refused}
		claim := example
		claim.ProtectedBytes = &zero
		got := observeFixtureStream(a, facts, claim)
		if got.Effect != "blocked_before_data" || got.ProtectedBytes == nil || *got.ProtectedBytes != 0 {
			t.Fatalf("approved zero lost: %+v", got)
		}
		got = a.Evaluate(nil)
		if got.Effect != "unverified" || got.ProtectedBytes != nil || got.SignalToEvidenceUS != nil {
			t.Fatalf("execution acquired effect without an observer: %+v", got)
		}
	})

	t.Run("post-cut finding retains unknown byte count", func(t *testing.T) {
		facts := localReceiveFacts{created: true, terminal: true, bytes: seven, lastBytes: seven,
			lastStart: cut.Add(time.Microsecond), lastFinish: cut.Add(2 * time.Microsecond), seen: cut.Add(3 * time.Microsecond), resumeRefusedAt: refused}
		claim := example
		claim.ProtectedBytes = nil
		got := observeFixtureStream(a, facts, claim)
		if got.Effect != "failed" || got.ProtectedBytes != nil || got.SignalToEvidenceUS == nil {
			t.Fatalf("known later receipt mislabeled its count: %+v", got)
		}
		claim.Binding.ActionID = ID{5}
		got = observeFixtureStream(a, facts, claim)
		if got.Effect != "unverified" || got.ProtectedBytes != nil || got.SignalToEvidenceUS != nil {
			t.Fatalf("foreign action admitted: %+v", got)
		}
	})

	t.Run("matching incomplete receipt identifiers are not proof", func(t *testing.T) {
		facts := localReceiveFacts{created: true, terminal: true, bytes: seven, lastBytes: seven,
			lastStart: cut.Add(-3 * time.Microsecond), lastFinish: cut.Add(-2 * time.Microsecond), seen: cut.Add(time.Microsecond), resumeRefusedAt: refused}
		for _, missing := range []string{"alert", "action"} {
			incomplete := a
			if missing == "alert" {
				incomplete.binding.AlertID = ID{}
			} else {
				incomplete.binding.ActionID = ID{}
			}
			claim := example
			claim.Binding = incomplete.binding
			got := observeFixtureStream(incomplete, facts, claim)
			if got.Effect != "unverified" || got.ProtectedBytes != nil || got.SignalToEvidenceUS != nil {
				t.Fatalf("missing %s ID was accepted: %+v", missing, got)
			}
		}
	})
}
