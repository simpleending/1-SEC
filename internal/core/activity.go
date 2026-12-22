package core

import (
	"crypto/sha256"
	"encoding/json"
	"sort"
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
	file     *fileFact
	at       time.Time
	ref      activityRef
	kind     string
	keys     []activityKey
	alertIDs []string
}
type activityJournal struct {
	links                                    uint64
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

// Activity groups overlap. They are explanations of shared reported context,
// never incident counts or proof of compromise. Names and paths stay private.
type ActivityGroup struct {
	Sequences    []uint64  `json:"recent_sequences"`
	Relationship string    `json:"relationship"`
	Samples      int       `json:"samples"`
	Kinds        []string  `json:"kinds"`
	First        time.Time `json:"first_receipt"`
	Last         time.Time `json:"last_receipt"`
	AlertIDs     []string  `json:"alert_ids,omitempty"`
}
type ActivityStatus struct {
	Files      FileActivity    `json:"files"`
	Retained   int             `json:"retained"`
	Missing    uint64          `json:"missing_scope"`
	Evicted    uint64          `json:"evicted"`
	Late       uint64          `json:"unlinked_alerts"`
	Duplicates uint64          `json:"duplicate_ids"`
	Total      int             `json:"total_groups"`
	Groups     []ActivityGroup `json:"groups"`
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
		if e.sensorAuthority == nil || e.Sensor.HostID != host || !validActivityText(e.Sensor.SensorID, 192) {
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
	*slot = activityRow{at: now, ref: e.activity, kind: k, keys: keys, file: fact}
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

func (j *activityJournal) snapshot() ActivityStatus {
	j.mu.Lock()
	now := j.now()
	s := ActivityStatus{Groups: []ActivityGroup{}, Missing: j.missing, Evicted: j.evicted, Late: j.late, Duplicates: j.duplicates}
	rows := make([]activityRow, 0, min(j.next, activityLimit))
	for n := j.next; n > 0 && j.next-n < activityLimit; n-- {
		r := j.rows[(n-1)%activityLimit]
		if now.Sub(r.at) >= activityWindow {
			break
		}
		// Keys and the existing prefix of alertIDs are immutable after publication.
		rows = append(rows, r)
	}
	j.mu.Unlock()
	s.Retained = len(rows)
	s.Files = summarizeFiles(rows)
	type aggregate struct {
		ActivityGroup
		kinds map[string]bool
	}
	groups := make(map[activityKey]*aggregate)
	var ordered []*aggregate
	for _, r := range rows {
		for _, key := range r.keys[1:] {
			g := groups[key]
			if g == nil {
				g = &aggregate{ActivityGroup: ActivityGroup{Relationship: key.relationship, Last: r.at.UTC()}, kinds: map[string]bool{}}
				groups[key] = g
				ordered = append(ordered, g)
			}
			g.First = r.at.UTC()
			g.Samples++
			if len(g.Sequences) < 8 {
				g.Sequences = append(g.Sequences, r.ref.seq)
			}
			if !g.kinds[r.kind] {
				g.Kinds = append(g.Kinds, r.kind)
				g.kinds[r.kind] = true
			}
			for _, id := range r.alertIDs {
				if len(g.AlertIDs) < 8 {
					g.AlertIDs = append(g.AlertIDs, id)
				}
			}
		}
	}
	for _, g := range ordered {
		if g.Samples >= 2 && (len(g.Kinds) >= 2 || len(g.AlertIDs) > 0 || g.Relationship == "file") {
			s.Groups = append(s.Groups, g.ActivityGroup)
		}
	}
	sort.SliceStable(s.Groups, func(i, k int) bool { return len(s.Groups[i].AlertIDs) > 0 && len(s.Groups[k].AlertIDs) == 0 })
	s.Total = len(s.Groups)
	if s.Total > 32 {
		s.Groups = s.Groups[:32]
	}
	return s
}
