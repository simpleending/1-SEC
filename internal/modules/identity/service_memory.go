package identity

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// serviceMemory keeps what is known about service accounts over a restart. Off
// until service_account_memory.enabled is true.
//
// What stands in the file decides that an action or address is ordinary. So it
// has a seal, and a file without the right seal is not used.

const (
	serviceAccounts     = 10000
	maxServiceAccounts  = 50000
	serviceKeepDays     = 90
	shortServiceMemory  = 7 * 24 * time.Hour // without a file, or when all places are taken
	serviceSave         = 10 * time.Minute
	serviceVersion      = 1
	maxServiceBytes     = 256 << 20
	maxServiceNames     = 1000 // actions, addresses and new things of one account
	longestServiceLabel = 256
)

type serviceMemory struct {
	file   string
	key    []byte
	saved  map[string]*svcAccountProfile // from the file, by the hash of the account, until it is seen
	status ServiceAccountMemoryStatus
	lost   string // why the accounts must be learned again
	done   chan struct{}
}

// ServiceAccountMemoryStatus is what the module can say about its own work.
type ServiceAccountMemoryStatus struct {
	Enabled      bool
	Accounts     int
	Learning     int   // seen for less than a day
	Refused      int64 // events of accounts that found no place
	SaveFailures int64
	StateError   string
}

type savedServiceFile struct {
	Version  int                            `json:"version"`
	Saved    int64                          `json:"saved"`
	Accounts map[string]*savedServiceRecord `json:"accounts"`
}

// savedServiceRecord holds no name of the account: its key is a hash.
type savedServiceRecord struct {
	Since     int64               `json:"since"`
	Seen      int64               `json:"seen"`
	Actions   []string            `json:"actions,omitempty"`
	Addresses []string            `json:"addresses,omitempty"`
	News      map[string][2]int64 `json:"news,omitempty"` // first and last alert
}

func (sm *ServiceAccountMonitor) configure(settings map[string]any) error {
	raw, set := settings["service_account_memory"]
	if !set {
		return nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return errors.New("service_account_memory must be a settings block")
	}
	enabled, file, limit, days := false, "", serviceAccounts, serviceKeepDays
	for key, value := range block {
		ok := false
		switch key {
		case "enabled":
			if enabled, ok = value.(bool); !ok {
				return errors.New("service_account_memory.enabled must be true or false")
			}
		case "state_file":
			if file, ok = value.(string); !ok || strings.TrimSpace(file) == "" {
				return errors.New("service_account_memory.state_file must be a file path")
			}
		case "max_accounts":
			if limit, ok = value.(int); !ok || limit < 1 || limit > maxServiceAccounts {
				return fmt.Errorf("service_account_memory.max_accounts must be a whole number from 1 to %d", maxServiceAccounts)
			}
		case "keep_days":
			if days, ok = value.(int); !ok || days < 7 || days > 365 {
				return errors.New("service_account_memory.keep_days must be a whole number from 7 to 365")
			}
		default:
			return fmt.Errorf("service_account_memory has no setting %q", key)
		}
	}
	if !enabled {
		return nil
	}
	if file == "" {
		return errors.New("service_account_memory needs state_file")
	}
	sm.limit, sm.keep = limit, time.Duration(days)*24*time.Hour
	sm.memory = &serviceMemory{file: filepath.Clean(file), saved: map[string]*svcAccountProfile{}, done: make(chan struct{})}
	sm.memory.status.Enabled = true
	return sm.load(time.Now())
}

func (s *serviceMemory) hash(text string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(text))
	return hex.EncodeToString(mac.Sum(nil))
}

// load reads the file. A file that somebody removed or changed is a problem in
// the status, and the accounts are learned again.
func (sm *ServiceAccountMonitor) load(now time.Time) error {
	s := sm.memory
	if err := os.MkdirAll(filepath.Dir(s.file), 0o700); err != nil {
		return fmt.Errorf("create the folder of service_account_memory.state_file: %w", err)
	}
	keyText, keyErr := readPrivateFile(s.file+".key", 1024)
	if keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist) {
		return fmt.Errorf("read the key of service_account_memory.state_file: %w", keyErr)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(keyText)))
	hasKey := keyErr == nil && err == nil && len(key) == sha256.Size
	data, err := readPrivateFile(s.file, maxServiceBytes)
	missing := errors.Is(err, fs.ErrNotExist)
	if pathErr := (*fs.PathError)(nil); errors.As(err, &pathErr) && !missing {
		return fmt.Errorf("read service_account_memory.state_file: %w", err)
	}
	if hasKey {
		s.key = key
	} else {
		s.key = make([]byte, sha256.Size)
		if _, err := rand.Read(s.key); err != nil {
			return err
		}
	}
	if missing {
		if keyErr == nil {
			s.lost = s.file + " was removed by something other than 1-SEC"
		}
		if !hasKey {
			if err := core.WritePrivateFile(s.file+".key", []byte(hex.EncodeToString(s.key))); err != nil {
				return fmt.Errorf("write the key of service_account_memory.state_file: %w", err)
			}
		}
		return sm.write() // prove now that later saves can work
	}
	seal, body, _ := bytes.Cut(data, []byte("\n"))
	var stored savedServiceFile
	switch {
	case err != nil || !hasKey || !hmac.Equal(seal, []byte(s.hash(string(body)))):
		s.status.StateError = s.file + " or its .key file is damaged, or something other than 1-SEC changed it"
	case json.Unmarshal(body, &stored) != nil || stored.Version != serviceVersion:
		s.status.StateError = s.file + " is from another version of 1-SEC"
	}
	if s.status.StateError != "" {
		// Detection goes on without it. The file stays for a look at it.
		s.status.StateError += "; move both files away to start again"
		s.lost = s.status.StateError
		s.file = ""
		return nil
	}
	sm.restore(stored, now)
	return nil
}

func readPrivateFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return core.ReadBoundedResponse(f, limit)
}

func (sm *ServiceAccountMonitor) restore(stored savedServiceFile, now time.Time) {
	hashes := slices.DeleteFunc(slices.Collect(maps.Keys(stored.Accounts)), func(hash string) bool {
		r := stored.Accounts[hash]
		return r == nil || now.Sub(time.Unix(r.Seen, 0)) > sm.keep
	})
	slices.SortFunc(hashes, func(a, b string) int { return cmp.Compare(stored.Accounts[b].Seen, stored.Accounts[a].Seen) })
	saved := time.Unix(stored.Saved, 0)
	for _, hash := range hashes[:min(len(hashes), sm.limit)] {
		r := stored.Accounts[hash]
		p := &svcAccountProfile{BaselineStart: time.Unix(r.Since, 0), LastSeen: time.Unix(r.Seen, 0), CountWindow: now,
			KnownActions: map[string]bool{}, KnownIPs: map[string]bool{}, news: map[string]*novelty{}}
		// The time without the engine does not count as the first day.
		if away := now.Sub(saved); away > 0 && saved.Sub(p.BaselineStart) <= serviceLearn {
			p.BaselineStart = p.BaselineStart.Add(away)
		}
		// A clock that was wrong must not keep an account in its first day.
		if p.BaselineStart.After(now) {
			p.BaselineStart = now
		}
		if p.LastSeen.After(now) {
			p.LastSeen = now
		}
		for _, action := range r.Actions {
			p.KnownActions[action] = true
		}
		for _, address := range r.Addresses {
			p.KnownIPs[address] = true
		}
		for what, at := range r.News {
			n := &novelty{first: time.Unix(at[0], 0), told: time.Unix(at[1], 0)}
			if n.told.After(now) {
				n.told = time.Time{}
			}
			p.news[what] = n
		}
		sm.memory.saved[hash] = p
	}
}

// take returns what the file said about an account.
func (s *serviceMemory) take(account string) *svcAccountProfile {
	if s == nil || len(s.saved) == 0 {
		return nil
	}
	hash := s.hash(account)
	p := s.saved[hash]
	delete(s.saved, hash)
	return p
}

func (sm *ServiceAccountMonitor) write() error {
	s := sm.memory
	sm.mu.Lock()
	stored := savedServiceFile{serviceVersion, time.Now().Unix(), make(map[string]*savedServiceRecord, len(sm.accounts)+len(s.saved))}
	for hash, p := range s.saved {
		stored.Accounts[hash] = p.record()
	}
	for account, p := range sm.accounts {
		stored.Accounts[s.hash(account)] = p.record()
	}
	sm.dirty = false
	sm.mu.Unlock()
	body, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	if len(body)+2*sha256.Size+1 > maxServiceBytes {
		return fmt.Errorf("the record would be larger than %d MiB; lower max_accounts", maxServiceBytes>>20)
	}
	return core.WritePrivateFile(s.file, append([]byte(s.hash(string(body))+"\n"), body...))
}

func (p *svcAccountProfile) record() *savedServiceRecord {
	r := &savedServiceRecord{Since: p.BaselineStart.Unix(), Seen: p.LastSeen.Unix(), News: make(map[string][2]int64, len(p.news)),
		Actions: slices.Sorted(maps.Keys(p.KnownActions)), Addresses: slices.Sorted(maps.Keys(p.KnownIPs))}
	for what, n := range p.news {
		r.News[what] = [2]int64{n.first.Unix(), n.told.Unix()}
	}
	return r
}

func (sm *ServiceAccountMonitor) save(warn func(error)) {
	sm.mu.Lock()
	needed := sm.dirty && sm.memory.file != ""
	sm.mu.Unlock()
	if !needed {
		return
	}
	if err := sm.write(); err != nil {
		sm.mu.Lock()
		sm.dirty = true
		sm.memory.status.SaveFailures++
		sm.mu.Unlock()
		warn(err)
	}
}

func (sm *ServiceAccountMonitor) saveLoop(ctx context.Context, warn func(error)) {
	defer close(sm.memory.done)
	ticker := time.NewTicker(serviceSave)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sm.save(warn)
			return
		case <-ticker.C:
			sm.save(warn)
		}
	}
}

func (m *Monitor) startServiceMemory(settings map[string]any) error {
	sm := m.svcAcctMon
	if err := sm.configure(settings); err != nil {
		sm.memory = nil
		return err
	}
	if sm.memory == nil {
		return nil
	}
	if problem := sm.memory.lost; problem != "" {
		text := "What 1-SEC knew about service accounts is not used, so it learns their actions and addresses again during one day. Somebody may want to hide a change. Look at what your service accounts did since the last start. Reason: " + problem + ". MITRE ATT&CK T1685."
		event := core.NewSecurityEvent(ModuleName, "service_account_memory_state", core.SeverityHigh, "Service account memory lost")
		event.ObservationOnly = true
		m.raiseAlert(event, core.SeverityHigh, "Service Account Memory Lost", text, "service_account_memory_state")
	}
	go sm.saveLoop(m.ctx, func(err error) {
		m.logger.Warn().Err(err).Msg("could not save what is known about service accounts; it may be forgotten after a restart")
	})
	return nil
}

func (m *Monitor) ServiceAccountMemoryStatus() ServiceAccountMemoryStatus {
	sm := m.svcAcctMon
	if sm == nil || sm.memory == nil {
		return ServiceAccountMemoryStatus{}
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s := sm.memory.status
	s.Accounts, s.Refused = len(sm.accounts)+len(sm.memory.saved), sm.refused
	for _, accounts := range []map[string]*svcAccountProfile{sm.accounts, sm.memory.saved} {
		for _, p := range accounts {
			if time.Since(p.BaselineStart) <= serviceLearn {
				s.Learning++
			}
		}
	}
	return s
}

// shortLabel keeps a long value apart from others without storing all of it.
func shortLabel(text string) string {
	if len(text) <= longestServiceLabel {
		return text
	}
	sum := sha256.Sum256([]byte(text))
	return strings.ToValidUTF8(text[:100], "") + " " + hex.EncodeToString(sum[:16])
}
