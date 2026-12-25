package core

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// A process-local reference crosses detector fanout but never the wire. No
// externally supplied event ID, module label or correlation can authorize action.
const activityLimit = 4096
const activityWindow = 15 * time.Minute

type activityRef struct {
	epoch *byte
	seq   uint64
}
type activityKey struct {
	relationship string
	digest       [32]byte
}
type activityRow struct {
	file       *fileFact
	at         time.Time
	ref        activityRef
	kind       string
	provenance string
	// A repeated scoped ID carried a different normalized relationship claim.
	// Keep the deduplication tombstone but abstain from relationship grouping.
	relationshipConflict bool
	keys                 []activityKey
	alertIDs             []string
}
type activityJournal struct {
	reportMu                                 sync.Mutex
	cached                                   activityReport
	links, conflicts                         uint64
	mu                                       sync.Mutex
	epoch                                    *byte
	next, evicted, missing, late, duplicates uint64
	rows                                     [activityLimit]activityRow
	seen                                     map[activityKey]uint64
	now                                      func() time.Time
}

func newActivityJournal() *activityJournal {
	return &activityJournal{epoch: new(byte), seen: make(map[activityKey]uint64), now: time.Now}
}

// ActivityGroup describes shared reported context. Groups can overlap and
// do not count incidents or prove compromise. Names and paths stay private.
type ActivityGroup struct {
	Sequences    []uint64 `json:"recent_sequences"`
	Relationship string   `json:"relationship"`
	// This describes transport, not verified ownership of a tenant or workload.
	Provenance string    `json:"provenance"`
	Samples    int       `json:"samples"`
	Kinds      []string  `json:"kinds"`
	First      time.Time `json:"first_receipt"`
	Last       time.Time `json:"last_receipt"`
	AlertIDs   []string  `json:"alert_ids,omitempty"`
}
type ActivityStatus struct {
	Files                         FileActivity    `json:"files"`
	Retained                      int             `json:"retained"`
	Missing                       uint64          `json:"missing_scope"`
	Evicted                       uint64          `json:"evicted"`
	Late                          uint64          `json:"unlinked_alerts"`
	Duplicates                    uint64          `json:"duplicate_ids"`
	RelationshipConflicts         uint64          `json:"relationship_conflicts"`
	RetainedRelationshipConflicts int             `json:"retained_relationship_conflicts"`
	Total                         int             `json:"total_groups"`
	Groups                        []ActivityGroup `json:"groups"`
}

func activityField(e *SecurityEvent, key string) string {
	v, ok := e.Details[key].(string)
	if !ok || !validActivityText(v, 192) {
		return ""
	}
	return v
}
func validActivityText(v string, n int) bool {
	return v != "" && len(v) <= n && strings.TrimSpace(v) == v && utf8.ValidString(v) && !strings.ContainsAny(v, "\x00\r\n")
}
func activityKind(t string) string {
	switch t {
	case "process_start", "process_exec", "process_exit":
		return "process"
	case "file_created", "file_deleted", "file_change", "file_modified", "file_renamed", "file_integrity_violation":
		return "file"
	case "network_connection", "connection_established", "network_flow":
		return "network"
	case "agent_action", "agent_spawn", "tool_call", "tool_integrity", "agent_delegation":
		return "agent"
	case "login_success", "auth_success", "account_mutation", "management_access", "session_created", "privilege_change":
		return "identity"
	case "api_request", "http_request", "http_response":
		return "request"
	case "package_install", "artifact_verified", "supply_chain_artifact":
		return "artifact"
	case "persistence_created", "scheduled_task", "systemd_service", "startup_item", "cron_job":
		return "startup"
	}
	return ""
}
func processIdentity(e *SecurityEvent, prefix string) string {
	key := prefix + "process_id"
	pid := activityField(e, key)
	if v, ok := e.Details[key].(json.Number); ok {
		pid = v.String()
	}
	if v, ok := e.Details[key].(float64); ok && v > 0 && v <= 4294967295 && v == float64(uint32(v)) {
		pid = strconv.FormatUint(uint64(v), 10)
	}
	n, err := strconv.ParseUint(pid, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != pid {
		return ""
	}
	start, err := time.Parse(time.RFC3339Nano, activityField(e, prefix+"process_start_time"))
	if err != nil || start.IsZero() {
		return ""
	}
	return pid + "@" + start.UTC().Format(time.RFC3339Nano)
}

func activityScope(e *SecurityEvent) string {
	tenant, host, work := activityField(e, "tenant_id"), activityField(e, "host_id"), activityField(e, "workload_id")
	if tenant == "" || host == "" || work == "" {
		return ""
	}
	origin := "reported"
	if e.Sensor != nil {
		if e.sensorAuthority == nil || e.Sensor.HostID != host || !validActivityText(e.Sensor.SensorID, 192) ||
			e.sensorAuthority.id != e.Sensor.SensorID || e.sensorAuthority.credential != e.Sensor.CredentialID {
			return ""
		}
		origin = "sensor:" + e.Sensor.SensorID + "\x00" + e.Sensor.CredentialID
	}
	return origin + "\x00" + tenant + "\x00" + host + "\x00" + work + "\x00" + strconv.FormatBool(e.ObservationOnly) + "\x00"
}

func (tc *ThreatCorrelator) Observe(e *SecurityEvent) { tc.observe(e, "") }
func (tc *ThreatCorrelator) observe(e *SecurityEvent, local string) {
	if e == nil || tc.activity == nil {
		return
	}
	e.activity = activityRef{}
	k := activityKind(e.Type)
	if local != "" {
		k = "file"
	} else if e.Type == "file_integrity_violation" && e.Details["host_id"] == nil {
		return
	}
	if k == "" {
		return
	}
	j := tc.activity
	scope := activityScope(e)
	if local != "" {
		scope = "local-monitor\x00" + local + "\x00"
	}
	if scope == "" || !validActivityText(e.ID, 192) {
		j.mu.Lock()
		j.missing++
		j.mu.Unlock()
		return
	}
	digest := func(rel, value string) activityKey {
		return activityKey{rel, sha256.Sum256([]byte(scope + rel + "\x00" + value))}
	}
	id := digest("id", e.ID)
	keys := make([]activityKey, 1, 6)
	keys[0] = id
	add := func(rel, v string) {
		if v != "" {
			keys = append(keys, digest(rel, v))
		}
	}
	proc := processIdentity(e, "")
	add("process", proc)
	if k == "process" && proc != "" {
		if parent := processIdentity(e, "parent_"); parent != proc {
			add("process", parent)
		}
	}
	if who, sess := activityField(e, "principal_id"), activityField(e, "session_id"); who != "" && sess != "" {
		add("session", who+"\x00"+sess)
	}
	if agent, run := activityField(e, "agent_id"), activityField(e, "run_id"); agent != "" && run != "" {
		add("agent run", agent+"\x00"+run)
	}
	req := activityField(e, "request_id")
	if e.RequestID != "" {
		_, nested := e.Details["request_id"]
		if validActivityText(e.RequestID, 192) && (!nested || req == e.RequestID) {
			req = e.RequestID
		} else {
			req = ""
		}
	}
	add("request", req)
	var fact *fileFact
	if k == "file" || k == "process" {
		fact = fileObservation(e, local, proc, digest)
		if fact != nil {
			keys = append(keys, fact.path)
		}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	if seq := j.seen[id]; seq != 0 && now.Sub(j.rows[(seq-1)%activityLimit].at) < activityWindow {
		j.duplicates++
		prior := &j.rows[(seq-1)%activityLimit]
		// Compare only inputs used by relatedGroups, not unrelated event payload or timestamps.
		// Keys are normalized and added in a fixed role order by the projection above.
		if !prior.relationshipConflict && (prior.kind != k || !slices.Equal(prior.keys, keys)) {
			prior.relationshipConflict = true
			j.conflicts++
		}
		return
	}
	slot := &j.rows[j.next%activityLimit]
	if slot.ref.seq != 0 {
		if j.seen[slot.keys[0]] == slot.ref.seq {
			delete(j.seen, slot.keys[0])
		}
		if now.Sub(slot.at) < activityWindow {
			j.evicted++
		}
	}
	j.next++
	e.activity = activityRef{j.epoch, j.next}
	provenance := "reported"
	switch {
	case local != "":
		provenance = "local_" + local
	case e.Sensor != nil:
		provenance = "authenticated_sensor_transport"
	}
	*slot = activityRow{at: now, ref: e.activity, kind: k, keys: keys, file: fact, provenance: provenance}
	j.seen[id] = j.next
}

func (j *activityJournal) link(a *Alert) {
	if a.activity.seq == 0 || j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	row := &j.rows[(a.activity.seq-1)%activityLimit]
	if row.ref != a.activity || len(row.alertIDs) >= 8 || j.now().Sub(row.at) >= activityWindow || len(a.ID) != 36 || uuid.Validate(a.ID) != nil {
		j.late++
		return
	}
	row.alertIDs = append(row.alertIDs, a.ID)
	j.links++
}

// Serialize report generation separately from ingestion. A dashboard reader
// never holds the journal lock while grouping, sorting or formatting rows.
type activityReport struct {
	next, links, conflicts uint64
	expires                time.Time
	status                 ActivityStatus
}

func (s ActivityStatus) clone() ActivityStatus {
	s.Files.Recent = slices.Clone(s.Files.Recent)
	s.Groups = slices.Clone(s.Groups)
	for i := range s.Groups {
		g := &s.Groups[i]
		g.Kinds = slices.Clone(g.Kinds)
		g.Sequences = slices.Clone(g.Sequences)
		g.AlertIDs = slices.Clone(g.AlertIDs)
	}
	return s
}

func (j *activityJournal) snapshot() ActivityStatus {
	j.reportMu.Lock()
	defer j.reportMu.Unlock()
	j.mu.Lock()
	now := j.now()
	cache := &j.cached
	s := cache.status
	s.Missing, s.Evicted, s.Late, s.Duplicates = j.missing, j.evicted, j.late, j.duplicates
	s.RelationshipConflicts = j.conflicts
	if s.Groups != nil && cache.next == j.next && cache.links == j.links && cache.conflicts == j.conflicts && (cache.expires.IsZero() || now.Before(cache.expires)) {
		j.mu.Unlock()
		return s.clone()
	}
	next, links, conflicts := j.next, j.links, j.conflicts
	s.RetainedRelationshipConflicts = 0
	rows := make([]activityRow, 0, min(next, activityLimit))
	for n := next; n > 0 && next-n < activityLimit; n-- {
		r := j.rows[(n-1)%activityLimit]
		if now.Sub(r.at) >= activityWindow {
			break
		}
		if r.relationshipConflict {
			s.RetainedRelationshipConflicts++
		}
		// Keys and the existing prefix of alertIDs are immutable after publication.
		rows = append(rows, r)
	}
	j.mu.Unlock()
	*cache = activityReport{next: next, links: links, conflicts: conflicts}
	if len(rows) > 0 {
		cache.expires = rows[len(rows)-1].at.Add(activityWindow)
	}
	s.Retained = len(rows)
	s.Files = summarizeFiles(rows)
	s.Total, s.Groups = relatedGroups(rows)
	cache.status = s
	return s.clone()
}

// Count all qualifying groups, but collect evidence only for the 32 that
// can be displayed. Keep the most recent first within each priority.
func relatedGroups(rows []activityRow) (int, []ActivityGroup) {
	type group struct {
		key              *activityKey
		kind, provenance string
		count            int
		mixed, alert     bool
	}
	index := make(map[activityKey]int, len(rows))
	ordered := make([]group, 0, len(rows))
	for _, r := range rows {
		if r.relationshipConflict {
			continue
		}
		for k := 1; k < len(r.keys); k++ {
			key := &r.keys[k]
			i, ok := index[*key]
			if !ok {
				i = len(ordered)
				index[*key] = i
				ordered = append(ordered, group{key: key, kind: r.kind, provenance: r.provenance})
			}
			g := &ordered[i]
			g.count++
			g.mixed = g.mixed || g.kind != r.kind
			g.alert = g.alert || len(r.alertIDs) > 0
		}
	}
	total := 0
	shown := make([]ActivityGroup, 0, min(32, len(ordered)))
	selected := make(map[activityKey]int, cap(shown))
	for _, linked := range []bool{true, false} {
		for _, g := range ordered {
			if g.alert != linked || g.count < 2 || (!g.mixed && !linked && g.key.relationship != "file") {
				continue
			}
			total++
			if len(shown) == 32 {
				continue
			}
			selected[*g.key] = len(shown)
			shown = append(shown, ActivityGroup{Relationship: g.key.relationship, Provenance: g.provenance, Samples: g.count, Sequences: make([]uint64, 0, min(g.count, 8))})
		}
	}
	if total != 0 {
		for _, r := range rows {
			if r.relationshipConflict {
				continue
			}
			for _, k := range r.keys[1:] {
				i, ok := selected[k]
				if !ok {
					continue
				}
				g := &shown[i]
				if len(g.Sequences) == 0 {
					g.Last = r.at.UTC()
				}
				g.First = r.at.UTC()
				if len(g.Sequences) < 8 {
					g.Sequences = append(g.Sequences, r.ref.seq)
				}
				if !slices.Contains(g.Kinds, r.kind) {
					g.Kinds = append(g.Kinds, r.kind)
				}
				g.AlertIDs = append(g.AlertIDs, r.alertIDs[:min(len(r.alertIDs), 8-len(g.AlertIDs))]...)
			}
		}
	}
	return total, shown
}
