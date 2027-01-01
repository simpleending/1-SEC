package datapoisoning

import (
	"errors"
	"fmt"
	"maps"
	"slices"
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
	plans, err := parseRevisionPlans(cfg, true)
	if err != nil {
		return nil, errPlan
	}
	return plans, nil
}

// Validation and loading share one schema. A preflight check needs only
// the current dataset's digest index, never a second copy of every revision.
func parseRevisionPlans(cfg *core.Config, build bool) (map[string]*revisionPlan, error) {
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
	if signed || inventory {
		return nil, errors.New(planSetting + " cannot be combined with dataset_lineage or dataset_expectations")
	}
	if !ok || len(rows) == 0 || len(rows) > 4096 {
		return nil, errors.New(planSetting + " requires a map of 1 to 4096 datasets")
	}
	var plans map[string]*revisionPlan
	if build {
		plans = make(map[string]*revisionPlan, len(rows))
	}
	remaining := 16384
	for i, id := range slices.Sorted(maps.Keys(rows)) {
		// Only fixed field names and one-based positions may appear in errors.
		issue := func(reason string) error {
			return fmt.Errorf("%s dataset %d in sorted ID order: %s", planSetting, i+1, reason)
		}
		m, _ := rows[id].(map[string]any)
		source, _ := m["source"].(string)
		reporter, _ := m["reporter"].(string)
		tenant, _ := m["tenant_id"].(string)
		steps, _ := m["revisions"].([]any)
		switch {
		case !referenceID(id):
			return nil, issue("invalid dataset ID")
		case m == nil:
			return nil, issue("expected a map of plan fields")
		case !referenceID(source) || source == "external":
			return nil, issue("source requires a local identifier")
		case !referenceID(reporter) || reporter == "external":
			return nil, issue("reporter requires a local identifier")
		case !referenceID(tenant):
			return nil, issue("invalid or missing tenant_id")
		case len(steps) < 2:
			return nil, issue("revisions requires at least two entries")
		case len(steps) > remaining:
			return nil, issue("more than 16384 revisions across all datasets")
		case len(m) != 4:
			return nil, issue("unexpected field alongside source, reporter, tenant_id and revisions")
		}
		remaining -= len(steps)
		var p *revisionPlan
		if build {
			p = &revisionPlan{source: source, reporter: reporter, tenant: tenant, steps: make([]plannedRevision, len(steps))}
			plans[id] = p
		}
		used := make(map[string]int, len(steps))
		for j, rawStep := range steps {
			step, _ := rawStep.(map[string]any)
			hash, _ := step["hash"].(string)
			label, _ := step["lineage_id"].(string)
			n, valid := core.InputCount(&core.SecurityEvent{Details: step}, "record_count")
			var problem string
			switch {
			case step == nil:
				problem = "expected a map of revision fields"
			case !referenceID(label):
				problem = "invalid or missing lineage_id"
			case !referenceDigest(hash):
				problem = "hash requires sha256: followed by 64 lowercase hex digits"
			case !valid:
				problem = "record_count requires an integer from 0 to 9007199254740991"
			case len(step) != 3:
				problem = "unexpected field alongside lineage_id, hash and record_count"
			case used[hash] != 0:
				problem = fmt.Sprintf("hash duplicates revision %d", used[hash])
			}
			if problem != "" {
				return nil, issue(fmt.Sprintf("revision %d: %s", j+1, problem))
			}
			used[hash] = j + 1
			if build {
				p.steps[j] = plannedRevision{label, strings.TrimPrefix(hash, "sha256:"), n}
			}
		}
	}
	return plans, nil
}

// CheckSourceConfig checks both source lists using the same text parser as
// the module. A well-formed list can still exclude a planned dataset source.
// This advisory never adds a source to the list or alters a plan.
func CheckSourceConfig(cfg *core.Config) (warning string, err error) {
	if cfg == nil || !cfg.IsModuleEnabled(ModuleName) {
		return "", nil
	}
	settings := cfg.GetModuleSettings(ModuleName)
	names, err := core.TextListSetting(settings, "trusted_data_sources")
	if err != nil {
		return "", err
	}
	if _, err := core.TextListSetting(settings, "trusted_rag_sources"); err != nil {
		return "", err
	}
	if _, err := readModelRules(settings); err != nil {
		return "", err
	}
	rows, _ := settings[planSetting].(map[string]any)
	if len(names) == 0 || len(rows) == 0 {
		return "", nil
	}
	trusted := make(map[string]bool, len(names))
	for _, name := range names {
		trusted[name] = true
	}
	missing, first := 0, 0
	for i, id := range slices.Sorted(maps.Keys(rows)) {
		row, _ := rows[id].(map[string]any)
		source, _ := row["source"].(string)
		if !trusted[source] {
			if missing == 0 {
				first = i + 1
			}
			missing++
		}
	}
	if missing == 0 {
		return "", nil
	}
	return fmt.Sprintf("%s: %d of %d cannot advance because their source is absent from trusted_data_sources. Check dataset %d in sorted ID order against the approved source list.", planSetting, missing, len(rows), first), nil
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
	// For the same spelling length, two valid identifiers can differ only
	// in case if they name the same digest. Reject obvious differences
	// before decoding. EqualFold alone must never approve an identifier.
	if len(a) == len(b) && (len(a) == 64 || len(a) == 71) && !strings.EqualFold(a, b) {
		return false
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
