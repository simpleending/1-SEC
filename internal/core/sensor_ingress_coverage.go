package core

import (
	"slices"
	"strings"
	"time"
)

// Scope: authenticated HTTP intake, current credential generation, this
// engine process. This is not a collector heartbeat or a per-signal receipt.
type sensorIngressReceipt struct {
	signals      map[SensorScope]*signalWitness
	count        uint64
	at, reported time.Time
}
type SensorIngressCoverage struct {
	State              string     `json:"state"`
	BrokerAcknowledged uint64     `json:"broker_acknowledged"`
	LastAck            *time.Time `json:"last_ack_at"`
	Reported           *time.Time `json:"last_ack_reported_event_time"`
	Age                *int64     `json:"last_ack_reported_age_seconds"`
	Clock              string     `json:"reported_clock_status"`
	// There is no counter for any of these stages keyed to this credential.
	Produced  *uint64 `json:"produced"`
	Processed *uint64 `json:"processed"`
	Emitted   *uint64 `json:"emitted"`
	Delivered *uint64 `json:"delivered"`
	Dropped   *uint64 `json:"dropped"`
	Backlog   *uint64 `json:"backlog"`
}
type SensorCoverageInfo struct {
	SensorInfo
	Coverage SensorIngressCoverage `json:"coverage"`
}

// ObserveBrokerAck is called only after successful publication. An event's freely supplied fields
// cannot identify a ledger slot; use only the registry's in-process binding.
func (r *SensorRegistry) ObserveBrokerAck(e *SecurityEvent, reported time.Time) {
	if e == nil || e.sensorAuthority == nil || e.sensorAuthority.registry != r {
		return
	}
	a := e.sensorAuthority
	if a.intakeID == "" || a.intakeID != e.ID || a.intakeScope != (SensorScope{e.Module, e.Type}) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, ok := r.records[a.id]
	if !ok || !r.activeLocked(record, a.credential) {
		return
	}
	record.coverage.count++
	record.coverage.at = time.Now().UTC()
	record.coverage.reported = reported.UTC()
	record.witnessSignal(e, record.coverage.at)
	r.records[a.id] = record
}

// ListWithIngressCoverage is only for callers already permitted to list this
// engine's grants. Never use an event's tenant_id as an authorization or join key.
func (r *SensorRegistry) ListWithIngressCoverage(now time.Time) []SensorCoverageInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SensorCoverageInfo, 0, len(r.records))
	for _, record := range r.records {
		v := record.coverage
		c := SensorIngressCoverage{State: "unreported", Clock: "unknown", BrokerAcknowledged: v.count}
		if v.count != 0 {
			c.State = "ingress_witnessed"
			a := v.at
			c.LastAck = &a
			if !v.reported.IsZero() {
				o := v.reported
				c.Reported = &o
				// A time that was in the future at its receipt never becomes good
				// evidence merely because the engine clock catches up later.
				if o.After(a) || now.Before(a) {
					c.Clock = "inconsistent"
				} else {
					c.Clock = "supplied"
					age := int64(now.Sub(o) / time.Second)
					c.Age = &age
				}
			}
		}
		switch {
		case r.failed:
			c.State = "registry_unavailable"
		case record.RevokedAt != nil:
			c.State = "revoked"
		case !now.Before(record.ExpiresAt):
			c.State = "expired"
		}
		out = append(out, SensorCoverageInfo{detachedSensor(record.SensorInfo), c})
	}
	slices.SortFunc(out, func(a, b SensorCoverageInfo) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Readings tells the source watch how much each active sensor sent.
func (r *SensorRegistry) Readings() []SourceReading {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SourceReading, 0, len(r.records))
	for id, record := range r.records {
		if r.activeLocked(record, record.CredentialID) {
			out = append(out, SourceReading{Key: "sensor\x00" + id, Name: "the sensor " + id, Label: "sensor " + id, Path: "sensor:" + id, Lines: record.coverage.count})
		}
	}
	slices.SortFunc(out, func(a, b SourceReading) int { return strings.Compare(a.Key, b.Key) })
	return out
}
