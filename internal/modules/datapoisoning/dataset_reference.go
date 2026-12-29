package datapoisoning

import (
	"errors"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var errDatasetReference = errors.New("dataset_expectations requires 1 to 4096 named datasets with a source, lineage_id and canonical sha256 digest; see the local reference guide")

func referenceID(s string) bool {
	if len(s) == 0 || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func referenceDigest(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || !strings.HasPrefix(s, prefix) {
		return false
	}
	for _, c := range s[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func datasetReferenceRows(cfg *core.Config) (map[string]any, error) {
	if cfg == nil {
		return nil, nil
	}
	opt, enabled := cfg.GetModuleSettings(ModuleName)["dataset_expectations"]
	if !enabled {
		return nil, nil
	}
	refs, ok := opt.(map[string]any)
	if !ok || len(refs) == 0 || len(refs) > 4096 {
		return nil, errDatasetReference
	}
	rows := make(map[string]any, len(refs))
	for id, raw := range refs {
		row, ok := raw.(map[string]any)
		if !referenceID(id) || !ok || len(row) != 3 {
			return nil, errDatasetReference
		}
		source, _ := row["source"].(string)
		lineage, _ := row["lineage_id"].(string)
		digest, _ := row["hash"].(string)
		if !referenceID(source) || source == "external" || !referenceID(lineage) || !referenceDigest(digest) {
			return nil, errDatasetReference
		}
		// Neither validated label can contain the separator. No observed
		// report ever creates or increases the configured denominator.
		rows[source+":"+id] = map[string]any{"lineage_id": lineage, "hash": digest}
	}
	return rows, nil
}

// ValidateDatasetReferenceConfig checks only the optional local schema; it
// starts no module, opens no files and never includes supplied values in errors.
func ValidateDatasetReferenceConfig(cfg *core.Config) error {
	if _, err := datasetReferenceRows(cfg); err != nil {
		return err
	}
	_, err := parseRevisionPlans(cfg, false)
	return err
}

func datasetReference(cfg *core.Config) (*core.InputMonitor, error) {
	rows, err := datasetReferenceRows(cfg)
	if rows == nil || err != nil {
		return nil, err
	}
	m := new(core.InputMonitor)
	if err := m.ConfigureInventory(map[string]any{"dataset_expectations": rows}, "dataset_expectations", "lineage_id", "hash"); err != nil {
		return nil, errDatasetReference
	}
	return m, nil
}

func (g *Guard) InputSummary() core.InputSummary {
	s := g.InputMonitor.InputSummary()
	if ref := g.datasetRef.Load(); ref != nil {
		s.Inventory = ref.InputSummary().Inventory
	}
	return s
}

// Compare an already supplied, explicitly observation-only, unscoped report.
// No external attestation or authority is inferred. Never change the original
// event, alert route, ordinary input count, or configured reference.
func (g *Guard) compareDatasetReference(e *core.SecurityEvent, state core.InputState) {
	ref := g.datasetRef.Load()
	if ref == nil || !e.ObservationOnly || e.Sensor != nil {
		return
	}
	// A local table has no tenant, host, workload or sensor dimension.
	// Even an empty/malformed explicit scope hint cannot enter this lane.
	for _, key := range [...]string{"tenant_id", "host_id", "workload_id", "sensor_id", "process_host", "hostname", "syslog_hostname"} {
		if _, present := e.Details[key]; present {
			return
		}
	}
	id, _ := e.Details["dataset_id"].(string)
	source, _ := e.Details["source"].(string)
	if !referenceID(id) || !referenceID(source) || source == "external" || e.Source != source {
		return
	}
	at, _ := e.Details["observed_at"].(string)
	projection := core.SecurityEvent{Details: map[string]any{"dataset_id": source + ":" + id, "observed_at": at}}
	lineage, _ := e.Details["lineage_id"].(string)
	digest, _ := e.Details["hash"].(string)
	if state == core.InputReported && referenceID(lineage) && referenceDigest(digest) {
		projection.Details["lineage_id"] = lineage
		projection.Details["hash"] = digest
	} else {
		// Malformed input is unknown, not an asserted mismatch. Preserve
		// the supplied clock for the existing out-of-order/conflict rules.
		state = core.InputUnavailable
	}
	ref.RecordInventory(&projection, "dataset_id", state) // comparison only; no alert/action
}
