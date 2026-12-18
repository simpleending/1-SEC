package exportflow

import (
	"testing"
	"time"
)

func TestGenerationBeforeCountNeedsIndependentTiming(t *testing.T) {
	cut := time.Unix(1_700_000_000, 0)
	seven, three, zero := int64(7), int64(3), int64(0)
	for _, tc := range []struct {
		name                    string
		start, end              int
		noBytes                 bool
		missingClock            bool
		partialRead             bool
		terminalClaimWithoutEOF bool
		unopened                bool
		claimBefore             *int64
		claimAfter              *int64
		wantBefore              *int64
		wantAfter               *int64
		effect                  string
	}{
		{name: "all known bytes strictly before", start: -8, end: -4, claimBefore: &seven, wantBefore: &seven},
		{name: "before only is not an exact subset of the total", start: -8, end: -4, claimBefore: &three},
		{name: "read ends at cutoff", start: -8, end: 0, claimBefore: &seven},
		{name: "read spans cutoff", start: -3, end: 3, claimBefore: &seven},
		{name: "read starts at cutoff", start: 0, end: 3, claimBefore: &seven},
		{name: "later bytes are not before bytes", start: 3, end: 6, claimBefore: &seven},
		{name: "single later read proves zero before", start: 3, end: 6, claimBefore: &zero, wantBefore: &zero},
		{name: "undated bytes do not prove before", missingClock: true, claimBefore: &seven},
		{name: "known empty stays zero", noBytes: true, claimBefore: &zero, wantBefore: &zero},
		{name: "missing before is not synthesized", start: -8, end: -4},
		{name: "independently late bytes still prove failure", start: 3, end: 6, claimBefore: &zero, claimAfter: &seven, wantBefore: &zero, wantAfter: &seven, effect: "failed"},
		{name: "nonterminal zero may have an in-flight read", noBytes: true, partialRead: true, claimBefore: &zero},
		{name: "nonterminal prior subtotal is not final", start: -8, end: -4, partialRead: true, claimBefore: &seven},
		{name: "nonterminal late data still proves failure not before count", start: 3, end: 6, partialRead: true, claimBefore: &zero, claimAfter: &seven, wantAfter: &seven, effect: "failed"},
		{name: "claimed terminal without read-side EOF is refused", start: -8, end: -4, terminalClaimWithoutEOF: true, claimBefore: &seven},
		{name: "exact unopened reserved grant can prove zero", noBytes: true, unopened: true, claimBefore: &zero, wantBefore: &zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := Binding{InstanceID: ID{1}, GrantID: ID{2}, AlertID: ID{3}, ActionID: ID{4}}
			owner := &workloadTrial{}
			scope := trialIdentity{instance: b.InstanceID, workload: ID{5}, generation: ID{6}, owner: ID{7}}
			gen := &trialGeneration{identity: scope}
			facts := localReceiveFacts{created: !tc.unopened,
				terminal: !tc.partialRead && !tc.terminalClaimWithoutEOF && !tc.unopened}
			if facts.terminal || !tc.noBytes {
				facts.seen = cut.Add(20 * time.Microsecond)
			}
			if !tc.noBytes {
				facts.bytes, facts.lastBytes = seven, seven
				if !tc.missingClock {
					facts.lastStart = cut.Add(time.Duration(tc.start) * time.Microsecond)
					facts.lastFinish = cut.Add(time.Duration(tc.end) * time.Microsecond)
				}
			}
			grant := PreparedExport{state: &preparedExportState{
				stream: &trialStream{trial: owner, gen: gen, flow: &Flow{flowState: &flowState{
					target: Target{InstanceID: b.InstanceID, GrantID: b.GrantID}, expected: 24,
				}}},
				pipe: &localExportPipe{facts: facts},
			}}
			a := workloadAction{binding: b, subject: scope, decision: "contain_generation", execution: "executed",
				signalAt: cut.Add(-20 * time.Microsecond), finishedAt: cut, expected: map[ID]int64{b.GrantID: 24}}
			// Keep independent admission facts fixed while testing the byte timing cases.
			gen.action = &a
			gen.freshRefusedAt, gen.resumeRefusedAt = cut.Add(25*time.Microsecond), cut.Add(30*time.Microsecond)
			proof := GenerationReadback{Binding: b, Origin: grant, ObservedAt: cut.Add(50 * time.Microsecond),
				Streams:      []GrantReadback{{Grant: grant, Terminal: !tc.partialRead, Before: tc.claimBefore, After: tc.claimAfter}},
				FreshRefused: true, ResumeRefused: true, NewProtectedBytes: &zero}
			o := ExportObserver{observer: owner}.CheckGeneration(GenerationCut{trial: owner, action: a}, proof)
			wantEffect := tc.effect
			if wantEffect == "" {
				wantEffect = "unverified"
			}
			if o.Binding != b || o.Execution != "executed" || o.Effect != wantEffect ||
				(o.SignalToEvidenceUS != nil) != (wantEffect != "unverified") ||
				!sameObservedCount(o.ProtectedBytesAfter, tc.wantAfter) {
				t.Fatalf("unexpected execution or effect projection: execution=%s effect=%s", o.Execution, o.Effect)
			}
			if !sameObservedCount(o.ProtectedBytesBefore, tc.wantBefore) {
				var value int64 = -1
				if o.ProtectedBytesBefore != nil {
					value = *o.ProtectedBytesBefore
				}
				t.Fatalf("before count lacks exact independent timing: %d", value)
			}
		})
	}
}

func sameObservedCount(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}
