package datapoisoning

import (
	"errors"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const planSetting = "dataset_revision_plans"

var errPlan = errors.New("dataset_revision_plans requires local source, reporter, tenant_id and an ordered list of unique revisions with lineage_id, sha256 hash and record_count, separate from dataset_lineage and dataset_expectations")

type plannedRevision struct {
	lineage, hash string
	count         int64
}

// One operator-provided schedule per dataset. Only the tracker, under its
// record lock, advances the cursor. A mismatch breaks the schedule until restart.
type revisionPlan struct {
	source, reporter, tenant string
	steps                    []plannedRevision
	next                     int
}

func readPlans(cfg *core.Config) (map[string]*revisionPlan, error) {
	if cfg == nil {
		return nil, nil
	}
	settings := cfg.GetModuleSettings(ModuleName)
	raw, configured := settings[planSetting]
	if !configured {
		return nil, nil
	}
	rows, ok := raw.(map[string]any)
	_, signed := settings["dataset_lineage"]
	_, inventory := settings["dataset_expectations"]
	if signed || inventory || !ok || len(rows) == 0 || len(rows) > 4096 {
		return nil, errPlan
	}
	plans := make(map[string]*revisionPlan, len(rows))
	remaining := 16384
	for id, row := range rows {
		m, _ := row.(map[string]any)
		source, _ := m["source"].(string)
		reporter, _ := m["reporter"].(string)
		tenant, _ := m["tenant_id"].(string)
		steps, _ := m["revisions"].([]any)
		if !referenceID(id) || len(m) != 4 || !referenceID(source) || source == "external" ||
			!referenceID(reporter) || reporter == "external" || !referenceID(tenant) ||
			len(steps) < 2 || len(steps) > remaining {
			return nil, errPlan
		}
		remaining -= len(steps)
		p := &revisionPlan{source: source, reporter: reporter, tenant: tenant}
		used := map[string]bool{}
		for _, rawStep := range steps {
			step, _ := rawStep.(map[string]any)
			hash, _ := step["hash"].(string)
			label, _ := step["lineage_id"].(string)
			n, valid := core.InputCount(&core.SecurityEvent{Details: step}, "record_count")
			if len(step) != 3 || !valid || !referenceID(label) || !referenceDigest(hash) || used[hash] {
				return nil, errPlan
			}
			used[hash] = true
			p.steps = append(p.steps, plannedRevision{label, strings.TrimPrefix(hash, "sha256:"), n})
		}
		plans[id] = p
	}
	return plans, nil
}

// Strictly recognize two spellings of a complete SHA-256. Never collapse
// unknown or malformed identifiers to a shared empty digest.
func reportedDigest(s string) string {
	if (len(s) != 64 && len(s) != 71) || strings.TrimSpace(s) != s {
		return ""
	}
	return lineageHash(s)
}

func sameReportedHash(a, b string) bool {
	if a == b {
		return true
	}
	d := reportedDigest(a)
	return d != "" && d == reportedDigest(b)
}

func (p *revisionPlan) match(e *core.SecurityEvent, id string, state core.InputState) (plannedRevision, bool) {
	if e == nil || e.Sensor != nil || !e.ObservationOnly || state != core.InputReported ||
		e.Source != p.reporter || e.Details["source"] != p.source || e.Details["tenant_id"] != p.tenant ||
		e.Details["dataset_id"] != id {
		return plannedRevision{}, false
	}
	for _, key := range []string{"expected_hash", "host_id", "workload_id", "sensor_id", "process_host", "hostname", "syslog_hostname"} {
		if _, ok := e.Details[key]; ok {
			return plannedRevision{}, false
		}
	}
	label, _ := e.Details["lineage_id"].(string)
	hash, _ := e.Details["hash"].(string)
	n, ok := core.InputCount(e, "record_count")
	return plannedRevision{label, reportedDigest(hash), n}, ok
}

func (p *revisionPlan) advance(e *core.SecurityEvent, id string, state core.InputState, result *DataUpdateResult) {
	if p.next < 0 {
		return
	}
	step, ok := p.match(e, id, state)
	if ok && !result.UntrustedSource {
		if p.next > 0 && step == p.steps[p.next-1] {
			return
		}
		if p.next < len(p.steps) && step == p.steps[p.next] {
			result.plannedSuccessor = p.next > 0
			p.next++
			return
		}
	}
	p.next = -1
	result.planMismatch = true
}
