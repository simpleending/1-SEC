package identity

// Opt-in account lifecycle. It follows disable, offboard, delete, enable,
// rename and create reports by a stable subject ID that is distinct from the
// account name. Off until account_lifecycle.enabled is true.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	defaultLifecycleAccounts = 10000
	maxLifecycleAccounts     = 50000
	maxLifecycleLabel        = 128 // bytes, for one ID or name
	maxPreviousNames         = 4
	maxLifecycleStateBytes   = 96 << 20 // above the largest file 50000 full records can produce
	lifecycleStateVersion    = 1
	lifecycleSaveInterval    = 2 * time.Second
	lifecycleSaveDates       = 10 * time.Minute
	lifecycleRepeatAlert     = 24 * time.Hour
	lifecycleClockSkew       = 5 * time.Minute
	lifecycleKeepDeleted     = 180 * 24 * time.Hour
)

type accountStatus string

const (
	accountActive   accountStatus = "active"
	accountDisabled accountStatus = "disabled"
	accountDeleted  accountStatus = "deleted"
)

type lifecycleAccount struct {
	Scope    string        `json:"scope"` // hash of tenant, sensor and evidence lane
	ID       string        `json:"id"`
	Name     string        `json:"name,omitempty"`
	Previous []string      `json:"previous,omitempty"`
	Status   accountStatus `json:"status"`
	StatusAt time.Time     `json:"status_at,omitzero"`
	LastSeen time.Time     `json:"last_seen"`
	LastUse  time.Time     `json:"last_use,omitzero"` // exact to a day
	Admin    bool          `json:"admin,omitempty"`
	Alerted  time.Time     `json:"alerted,omitzero"`
}

func (a *lifecycleAccount) hasUsed(name string) bool {
	return a.Name == name || slices.Contains(a.Previous, name)
}

type lifecycleFile struct {
	Version  int                 `json:"version"`
	Accounts []*lifecycleAccount `json:"accounts"`
	Sources  []*accountSource    `json:"sources,omitempty"`
}

type lifecycleKey struct{ scope, value string }

type accountLifecycle struct {
	mu                     sync.Mutex
	saveMu                 sync.Mutex
	stateFile              string
	capacity               int
	accounts               map[lifecycleKey]*lifecycleAccount
	names                  map[lifecycleKey]string // name to the subject ID that last held it
	sources                map[string]*accountSource
	admins                 map[string]bool
	dormant                time.Duration // 0 is off
	dirty                  bool
	stale                  bool // only dates changed, which can wait
	saved                  time.Time
	fullUntil, fullAlerted time.Time
	status                 LifecycleStatus
	done                   chan struct{}
	warn                   func(msg string, err error)
}

// LifecycleStatus is what the module currently knows. Unidentified counts
// reports without one clear subject ID: they never change or join a history.
// Refused counts accounts that could not be tracked because every slot holds an
// offboarded account.
type LifecycleStatus struct {
	Enabled      bool
	Capacity     int
	Tracked      int
	Offboarded   int
	Unidentified int64
	Evicted      int64
	Refused      int64
	SaveFailures int64
	StateError   string // the state file could not be used; tracking is in memory only
}

func (m *Monitor) LifecycleStatus() LifecycleStatus {
	l := m.lifecycle
	if l == nil {
		return LifecycleStatus{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.status
	s.Enabled, s.Capacity, s.Tracked = true, l.capacity, len(l.accounts)
	for _, a := range l.accounts {
		if a.Status != accountActive {
			s.Offboarded++
		}
	}
	return s
}

func newAccountLifecycle(settings map[string]interface{}) (*accountLifecycle, error) {
	raw, set := settings["account_lifecycle"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("account_lifecycle must be a settings block")
	}
	enabled, ok := block["enabled"].(bool)
	if !ok {
		return nil, errors.New("account_lifecycle.enabled must be true or false")
	}
	if !enabled {
		return nil, nil
	}
	l := &accountLifecycle{
		capacity: defaultLifecycleAccounts,
		accounts: map[lifecycleKey]*lifecycleAccount{},
		names:    map[lifecycleKey]string{},
		sources:  map[string]*accountSource{},
	}
	var err error
	if l.dormant, err = dormantDays(block); err != nil {
		return nil, err
	}
	if raw, set := block["max_accounts"]; set {
		value, ok := raw.(int)
		if !ok || value < 1 || value > maxLifecycleAccounts {
			return nil, fmt.Errorf("account_lifecycle.max_accounts must be a whole number from 1 to %d", maxLifecycleAccounts)
		}
		l.capacity = value
	}
	if raw, set := block["state_file"]; set {
		value, ok := raw.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return nil, errors.New("account_lifecycle.state_file must be a file path")
		}
		l.stateFile = filepath.Clean(value)
	}
	if err := l.load(); err != nil {
		if !errors.Is(err, errLifecycleDamaged) {
			return nil, err
		}
		// Detection must not depend on this file. It stays untouched for repair.
		l.status.StateError = err.Error()
		l.stateFile = ""
		clear(l.accounts)
		clear(l.names)
		clear(l.sources)
	}
	return l, nil
}

var errLifecycleDamaged = errors.New("account lifecycle state is damaged")

func (l *accountLifecycle) load() error {
	if l.stateFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.stateFile), 0o700); err != nil {
		return fmt.Errorf("create account lifecycle folder: %w", err)
	}
	f, err := os.Open(l.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return l.write(nil, nil) // prove now that later saves can work
	}
	if err != nil {
		return fmt.Errorf("open account lifecycle state: %w", err)
	}
	defer f.Close()
	data, err := core.ReadBoundedResponse(f, maxLifecycleStateBytes)
	if err != nil {
		return fmt.Errorf("read account lifecycle state: %w", err)
	}
	damaged := func(why string) error {
		return fmt.Errorf("%w: %s (%s); keep a copy before removing it, because removing it forgets every offboarded account", errLifecycleDamaged, l.stateFile, why)
	}
	var stored lifecycleFile
	if err := json.Unmarshal(data, &stored); err != nil {
		return damaged("not valid JSON")
	}
	if stored.Version != lifecycleStateVersion {
		return damaged("unsupported version")
	}
	if len(stored.Accounts) > l.capacity {
		return fmt.Errorf("account lifecycle state holds %d accounts, more than max_accounts %d", len(stored.Accounts), l.capacity)
	}
	// Oldest first, so the most recent holder of a reused name wins the index.
	for _, a := range stored.Accounts {
		if a == nil {
			return damaged("empty record")
		}
	}
	slices.SortStableFunc(stored.Accounts, func(a, b *lifecycleAccount) int { return a.LastSeen.Compare(b.LastSeen) })
	for _, a := range stored.Accounts {
		key := lifecycleKey{a.Scope, a.ID}
		if a.Scope == "" || cleanLabel(a.ID) == "" || len(a.Previous) > maxPreviousNames || l.accounts[key] != nil ||
			(a.Status != accountActive && a.Status != accountDisabled && a.Status != accountDeleted) {
			return damaged("invalid record")
		}
		l.accounts[key] = a
		for _, name := range a.Previous {
			nameKey := lifecycleKey{a.Scope, name}
			if _, held := l.names[nameKey]; !held {
				l.names[nameKey] = a.ID
			}
		}
	}
	if len(stored.Sources) > maxSources {
		return damaged("too many sources")
	}
	for _, s := range stored.Sources {
		if s == nil || s.Scope == "" || len(s.Gaps) > maxSourceGaps {
			return damaged("invalid source")
		}
		l.sources[s.Scope] = s
	}
	for _, a := range stored.Accounts { // current names take priority over past ones
		if a.Name != "" {
			l.names[lifecycleKey{a.Scope, a.Name}] = a.ID
		}
	}
	return nil
}

func (l *accountLifecycle) write(accounts []lifecycleAccount, sources []*accountSource) error {
	stored := lifecycleFile{Version: lifecycleStateVersion, Sources: sources, Accounts: make([]*lifecycleAccount, len(accounts))}
	for i := range accounts {
		stored.Accounts[i] = &accounts[i]
	}
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(stored); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(l.stateFile), ".account-lifecycle-*")
	if err != nil {
		return fmt.Errorf("write account lifecycle state: %w", err)
	}
	defer os.Remove(f.Name())
	err = core.RestrictPrivatePath(f.Name(), false)
	if err == nil {
		_, err = f.Write(data.Bytes())
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), l.stateFile)
	}
	if err != nil {
		return fmt.Errorf("write account lifecycle state: %w", err)
	}
	return nil
}

func (l *accountLifecycle) save(final bool) {
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	l.mu.Lock()
	if l.stateFile == "" || !l.dirty && (!l.stale || !final && time.Since(l.saved) < lifecycleSaveDates) {
		l.mu.Unlock()
		return
	}
	l.dirty, l.stale, l.saved = false, false, time.Now()
	accounts := make([]lifecycleAccount, 0, len(l.accounts))
	for _, a := range l.accounts {
		record := *a
		record.Previous = slices.Clone(a.Previous)
		accounts = append(accounts, record)
	}
	sources := make([]*accountSource, 0, len(l.sources))
	for _, s := range l.sources {
		copied := *s
		copied.Gaps = slices.Clone(s.Gaps)
		sources = append(sources, &copied)
	}
	l.mu.Unlock()
	if err := l.write(accounts, sources); err != nil {
		l.mu.Lock()
		l.dirty = true
		l.status.SaveFailures++
		l.mu.Unlock()
		l.warn("could not save account lifecycle state; offboarding may be forgotten after a restart", err)
	}
}

func (l *accountLifecycle) run(ctx context.Context) {
	defer close(l.done)
	ticker := time.NewTicker(lifecycleSaveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.save(false)
		}
	}
}

func (l *accountLifecycle) stop() {
	<-l.done
	l.save(true)
}

// hostAccountID starts the ID of an account that a Linux sign-in log names. Such
// a log has no other ID.
const hostAccountID = "host:"

// cleanLabel returns "" for a value that cannot identify anything. Values are
// never cut to fit: two long IDs could then look the same.
func cleanLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxLifecycleLabel || !utf8.ValidString(value) || strings.EqualFold(value, "unknown") ||
		strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return value
}

func accountName(event *core.SecurityEvent) string {
	for _, key := range []string{"new_username", "username"} {
		if name := core.AccountName(event, cleanLabel(getStringDetail(event, key))); name != "" && len(name) <= maxLifecycleLabel {
			return name
		}
	}
	return ""
}

// subjectID returns the stable ID, or "" when it is missing, is only the name
// again, or two fields disagree.
func subjectID(event *core.SecurityEvent) string {
	isName := func(id string) bool {
		for _, key := range []string{"username", "new_username", "old_username"} {
			if strings.EqualFold(id, strings.TrimSpace(getStringDetail(event, key))) {
				return true
			}
		}
		return false
	}
	user := cleanLabel(getStringDetail(event, "user_id"))
	if isName(user) {
		user = ""
	}
	if _, set := event.Details["subject_id"]; !set {
		return user
	}
	subject := cleanLabel(getStringDetail(event, "subject_id"))
	if subject == "" || isName(subject) || (user != "" && user != subject) {
		return ""
	}
	return subject
}

var changeNameTable = strings.NewReplacer("-", "_", " ", "_", ".", "_")

func lifecycleChange(event *core.SecurityEvent) accountStatus {
	switch event.Type {
	case "user_updated", "account_updated", "profile_updated":
	default:
		return ""
	}
	change := getStringDetail(event, "mutation_type")
	if change == "" {
		change = getStringDetail(event, "action")
	}
	change = changeNameTable.Replace(strings.ToLower(strings.TrimSpace(change)))
	for _, prefix := range []string{"account_", "user_"} {
		change = strings.TrimPrefix(change, prefix)
	}
	switch change {
	case "disable", "disabled", "deactivate", "deactivated", "suspend", "suspended", "offboard", "offboarded":
		return accountDisabled
	case "delete", "deleted":
		return accountDeleted
	case "enable", "enabled", "reenable", "reenabled", "re_enable", "re_enabled", "activate", "activated",
		"reactivate", "reactivated", "unsuspend", "unsuspended", "restore", "restored":
		return accountActive
	}
	return ""
}

func isAccountUse(eventType string) bool {
	switch eventType {
	case "auth_success", "login_success", "session_activity", "user_created", "identity_created", "account_created":
		return true
	}
	return false
}

// reportedTime keeps a delayed report of earlier activity from reading as use
// after offboarding. A future time falls back to receipt.
func reportedTime(event *core.SecurityEvent, now time.Time) (at time.Time, fromSource bool) {
	at, err := time.Parse(time.RFC3339, getStringDetail(event, "event_time"))
	if err != nil || at.After(now.Add(lifecycleClockSkew)) {
		return now, false
	}
	return at.UTC(), true
}

// happenedAfter orders a report against a stored change. Two equal source times
// have no known order. Two reports without one are in receipt order, even when
// the clock did not advance between them.
func happenedAfter(at time.Time, fromSource bool, change time.Time) bool {
	return at.After(change) || !fromSource && at.Equal(change)
}

type lifecycleFinding struct {
	severity                      core.Severity
	title, description, alertType string
	names                         []string // in the description, also those from earlier events
}

func (m *Monitor) trackLifecycle(event *core.SecurityEvent) {
	if m.lifecycle == nil {
		return
	}
	for _, f := range m.lifecycle.observe(event, time.Now().UTC()) {
		m.raiseAlert(event.WithNames("user", f.names...), f.severity, f.title, f.description, f.alertType)
	}
}

func (l *accountLifecycle) observe(event *core.SecurityEvent, now time.Time) []lifecycleFinding {
	change, use := lifecycleChange(event), isAccountUse(event.Type)
	mutation := event.Type == "user_updated" || event.Type == "account_updated" || event.Type == "profile_updated"
	role := event.Type == "role_change"
	if !use && !mutation && !role {
		return nil
	}
	_, scoped := core.AdvisoryScope(event)
	sum := sha256.Sum256([]byte(core.HistoryKey(event, "", "")))
	scope := hex.EncodeToString(sum[:16])
	id, name := subjectID(event), accountName(event)
	at, fromSource := reportedTime(event, now)
	onHost := id == "" && name != "" && len(hostAccountID+name) <= maxLifecycleLabel && getStringDetail(event, core.LogKind) == "auth"
	if onHost {
		id = hostAccountID + name // on one computer the name is the account
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if onHost && event.Type == "user_created" {
		delete(l.accounts, lifecycleKey{scope, id}) // another person may get an old name
	}
	source := l.heard(scope, at)
	if role && (!scoped || id == "") {
		return nil
	}
	if !scoped || id == "" {
		l.status.Unidentified++
		if !scoped || !use || name == "" {
			return nil
		}
		return l.unidentifiedUse(scope, name, at, fromSource, now)
	}

	key := lifecycleKey{scope, id}
	account := l.accounts[key]
	if account == nil {
		if !l.makeRoom(now) {
			l.status.Refused++
			if now.Sub(l.fullAlerted) < lifecycleRepeatAlert {
				return nil
			}
			l.fullAlerted = now
			return []lifecycleFinding{{core.SeverityMedium, "Account Lifecycle Tracking Is Full",
				fmt.Sprintf("All %d places hold accounts that were disabled or deleted recently, so newly disabled accounts are not tracked. Raise max_accounts.", l.capacity),
				"account_lifecycle_full", nil}}
		}
		account = &lifecycleAccount{Scope: scope, ID: id, Status: accountActive, LastUse: at}
		l.accounts[key] = account
		l.dirty = true
	}
	if role {
		if admin := core.EventAdminRole(event) > core.NoAdmin; admin != account.Admin && (admin || core.AdminRole(getStringDetail(event, "old_role")) > core.NoAdmin) {
			account.Admin, l.dirty = admin, true
		}
		if account.LastSeen.IsZero() {
			account.LastSeen = now
		}
		return nil
	}
	var woken *lifecycleFinding
	if use {
		woken = l.used(account, source, event, at)
	}
	account.LastSeen = now

	var found []lifecycleFinding
	if finding := l.claimName(account, name, event); finding != nil {
		found = append(found, *finding)
	}
	if change != "" {
		if at.Before(account.StatusAt) {
			return found // a late report cannot undo a newer one
		}
		// Clearing a disabled account's sessions or suspending it again must not
		// turn a deleted account back into a disabled one.
		if change != accountDisabled || account.Status != accountDeleted {
			account.Status = change
		}
		account.StatusAt, account.Alerted = at, time.Time{}
		l.dirty = true
		return found
	}
	if use && account.Status != accountActive && happenedAfter(at, fromSource, account.StatusAt) && now.Sub(account.Alerted) >= lifecycleRepeatAlert {
		account.Alerted = now
		l.dirty = true
		found = append(found, lifecycleFinding{core.SeverityCritical, "Offboarded Account Active Again",
			fmt.Sprintf("Account %q (ID %s) was reported %s at %s and is now active (%s), with no report that it was enabled again.%s",
				account.Name, account.ID, account.Status, account.StatusAt.Format(time.RFC3339), event.Type, formerNames(account)),
			"offboarded_account_active", append([]string{account.Name, account.ID}, account.Previous...)})
	} else if woken != nil && account.Status == accountActive {
		found = append(found, *woken)
	}
	return found
}

func formerNames(a *lifecycleAccount) string {
	if len(a.Previous) == 0 {
		return ""
	}
	return fmt.Sprintf(" Earlier names of this account: %q.", a.Previous)
}

// unidentifiedUse handles activity that carries a name but no stable ID. The
// name may have been reissued, so no history is joined.
func (l *accountLifecycle) unidentifiedUse(scope, name string, at time.Time, fromSource bool, now time.Time) []lifecycleFinding {
	holder := l.accounts[lifecycleKey{scope, l.names[lifecycleKey{scope, name}]}]
	if holder == nil || holder.Name != name || holder.Status == accountActive || !happenedAfter(at, fromSource, holder.StatusAt) ||
		now.Sub(holder.Alerted) < lifecycleRepeatAlert {
		return nil
	}
	holder.Alerted = now
	l.dirty = true
	return []lifecycleFinding{{core.SeverityMedium, "Activity Under an Offboarded Account Name",
		fmt.Sprintf("Activity was reported for the name %q, which last belonged to an account reported %s at %s. "+
			"The report has no stable account ID, so it is not known whether this is the same account or a new one with that name.",
			name, holder.Status, holder.StatusAt.Format(time.RFC3339)),
		"offboarded_name_active", []string{name}}}
}

// claimName records the name now used by an account. A different name for the
// same subject ID is a rename and keeps one joined history.
func (l *accountLifecycle) claimName(account *lifecycleAccount, name string, event *core.SecurityEvent) *lifecycleFinding {
	if account.Name == "" && len(account.Previous) == 0 {
		// A first sighting may be the rename itself; keep the old name with it.
		if old := core.AccountName(event, cleanLabel(getStringDetail(event, "old_username"))); old != "" && old != name {
			if _, held := l.names[lifecycleKey{account.Scope, old}]; !held {
				account.Previous = append(account.Previous, old)
				l.names[lifecycleKey{account.Scope, old}] = account.ID
				l.dirty = true
			}
		}
	}
	if name == "" || account.Name == name {
		return nil
	}
	nameKey := lifecycleKey{account.Scope, name}
	holder := l.accounts[lifecycleKey{account.Scope, l.names[nameKey]}]
	known := account.hasUsed(name)
	if account.Name != "" {
		account.Previous = slices.DeleteFunc(account.Previous, func(s string) bool { return s == name || s == account.Name })
		account.Previous = append(account.Previous, account.Name)
		if len(account.Previous) > maxPreviousNames {
			dropped := lifecycleKey{account.Scope, account.Previous[0]}
			if l.names[dropped] == account.ID {
				delete(l.names, dropped)
			}
			account.Previous = slices.Delete(account.Previous, 0, 1)
		}
	}
	account.Name = name
	l.names[nameKey] = account.ID
	l.dirty = true
	if known || holder == nil || holder.ID == account.ID {
		return nil
	}
	state := "is still in use under that name"
	switch {
	case holder.Status != accountActive:
		state = fmt.Sprintf("was reported %s at %s", holder.Status, holder.StatusAt.Format(time.RFC3339))
	case holder.Name != name:
		state = fmt.Sprintf("is now named %q", holder.Name)
	}
	return &lifecycleFinding{core.SeverityHigh, "Account Name Reused by a Different Account",
		fmt.Sprintf("The name %q now belongs to account ID %s. It earlier belonged to account ID %s, which %s. "+
			"Permissions granted by name may now apply to the wrong person. The two histories are kept apart.",
			name, account.ID, holder.ID, state),
		"account_name_reused", []string{name, account.ID, holder.ID, holder.Name}}
}

// makeRoom drops the least recently seen active accounts, a batch at a time.
// When none is left, accounts deleted long ago go next. Other offboarded
// accounts are never dropped, so a flood cannot erase them.
func (l *accountLifecycle) makeRoom(now time.Time) bool {
	if len(l.accounts) < l.capacity {
		return true
	}
	if now.Before(l.fullUntil) {
		return false // the last scan of the whole table found nothing to drop
	}
	var active, old []*lifecycleAccount
	for _, a := range l.accounts {
		if a.Status == accountActive {
			active = append(active, a)
		} else if a.Status == accountDeleted && now.Sub(a.StatusAt) > lifecycleKeepDeleted && now.Sub(a.LastSeen) > lifecycleKeepDeleted {
			old = append(old, a)
		}
	}
	if len(active) == 0 {
		active = old
	}
	if len(active) == 0 {
		l.fullUntil = now.Add(time.Minute)
		return false
	}
	slices.SortFunc(active, func(a, b *lifecycleAccount) int {
		return cmp.Or(a.LastSeen.Compare(b.LastSeen), cmp.Compare(a.ID, b.ID))
	})
	for _, a := range active[:min(len(active), max(1, l.capacity/10))] {
		delete(l.accounts, lifecycleKey{a.Scope, a.ID})
		for _, name := range append(a.Previous, a.Name) {
			key := lifecycleKey{a.Scope, name}
			if l.names[key] == a.ID {
				delete(l.names, key)
			}
		}
		l.status.Evicted++
	}
	l.dirty = true
	return true
}
