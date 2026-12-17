package fleetoutbox

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	runtimewatch "github.com/1sec-project/1sec/internal/modules/runtime"
)

// This is the genuine polling producer, not benignPipelineAlert. The actual
// scanner and normal emitter run once on one disposable text file; the
// engine never starts its bus, policy handlers, network, or real-time watch.
func TestProtectedFleetGenuineDisposableFileMonitor(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	if engine.Config.Enforcement != nil || engine.ResponseEngine != nil || engine.Bus != nil {
		t.Fatal("fixture must not enable enforcement or a transport")
	}
	lab := fixture(t)
	clock := func() time.Time { return time.Now().UTC() }
	grant := lab.grant
	grant.enabledAt = clock()
	grant.expiresAt = grant.enabledAt.Add(time.Minute)
	local, account := make(chan struct{}), make(chan struct{})
	defer close(local)
	defer close(account)
	link := attachEngineFleet(engine, actor, grant, local, account, [32]byte{0x5f}, lab.signer.Public().(ed25519.PublicKey), clock)
	if link == nil {
		t.Fatal("the confined local Fleet projector did not attach")
	}
	const original = "one-sec fixture text: planned review\n"
	const edited = "one-sec fixture text: review completed\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "ordinary-smoke-note.txt")
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal("could not write the disposable control file")
	}
	fim := runtimewatch.NewFileIntegrityMonitor([]string{dir}, time.Minute)
	fim.BaselineScan()
	if fim.ScanInto(engine.Pipeline) != 0 || engine.Pipeline.Count() != 0 || len(link.intake) != 0 {
		t.Fatal("unchanged baseline produced a local alert or staged Fleet row")
	}
	if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
		t.Fatal("could not update the disposable control file")
	}
	if fim.ScanInto(engine.Pipeline) != 1 || engine.Pipeline.Count() != 1 || len(link.intake) != 1 {
		t.Fatal("one real text edit must produce one local detector alert and one staged row")
	}
	if fim.ScanInto(engine.Pipeline) != 0 || engine.Pipeline.Count() != 1 || len(link.intake) != 1 {
		t.Fatal("the newly unchanged file generated a duplicate")
	}
	alerts := engine.Pipeline.GetAlerts(core.SeverityInfo, 2)
	if len(alerts) != 1 {
		t.Fatal("could not independently read the local detector signal")
	}
	a := alerts[0]
	oldHash, newHash := digestHex([]byte(original)), digestHex([]byte(edited))
	if a.Module != runtimewatch.ModuleName || a.Type != "file_integrity_violation" ||
		a.Severity != core.SeverityMedium || a.ObservationOnly || a.Sensor != nil || len(a.EventIDs) != 1 ||
		a.Metadata["affected_path"] != path ||
		!strings.Contains(a.Description, oldHash[:16]) || !strings.Contains(a.Description, newHash[:16]) {
		t.Fatal("local detector must preserve genuine MEDIUM evidence, not the synthetic LOW event")
	}
	observeOnly := false
	want, err := json.Marshal([]wireItem{{
		Kind: "alert", Seq: 1, Ref: link.spool.ref("a_", a.ID),
		ObservedAt: a.Timestamp.UTC().Truncate(time.Minute).Format(time.RFC3339),
		Detector:   runtimewatch.ModuleName, Category: "workload", Severity: "MEDIUM", Source: "engine",
		ObservationOnly: &observeOnly,
	}})
	if err != nil {
		t.Fatal("failed to build the expected fixed minimized row")
	}

	seen := 0
	delivered := link.drain(t.Context(), func(frame batch) (receipt, bool) {
		seen++
		if frame.first != 1 || frame.last != 1 || frame.body != string(want) || frame.digest != digestHex(want) {
			t.Fatal("the real detector did not give the fixed one-row Fleet envelope")
		}
		for _, forbidden := range []string{
			filepath.Base(path), dir, oldHash[:16], newHash[:16], a.ID, a.EventIDs[0],
			"planned review", "review completed", "affected_path", "description", "action", "execution", "effect",
		} {
			if strings.Contains(frame.body, forbidden) {
				t.Fatal("local evidence or policy outcome leaked into the minimized frame")
			}
		}
		return receipt{}, false // capture only; no receiver, transport or acknowledgement
	})
	if seen != 1 || delivered || link.spool.store.(*engineFleetJournal).state.acked != 0 ||
		engine.ResponseEngine != nil || engine.Bus != nil {
		t.Fatal("the private frame capture invented a receiver commit or actual policy response")
	}
}
