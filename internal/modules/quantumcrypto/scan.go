package quantumcrypto

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
)

// The scheduled check of the user's own servers and folders. It is off by
// default and connects only to the servers in the settings.

const (
	scanEventType  = "crypto_scan_finding"
	maxScanTargets = 100
	maxFileAlerts  = 10 // new alerts of one check on files in one run
	maxScanState   = 8 << 20
	usualFolders   = "usual"
	scansAtOnce    = 8 // servers that are looked at side by side
)

type cryptoScan struct {
	interval time.Duration
	expiring int
	tls, ssh []cryptoscan.Target
	files    []string
	roots    *x509.CertPool
	caFile   string
	state    string // file with what was reported before
	done     chan struct{}

	// Replaced in tests.
	run func(ctx context.Context, kind string, target cryptoscan.Target) cryptoscan.Report

	mu     sync.Mutex
	status CryptoScanStatus
}

// CryptoScanStatus is the last complete run.
type CryptoScanStatus struct {
	Configured  bool
	LastRun     time.Time
	Servers     int
	Unreachable []string // servers that gave no answer, at most 20 names
	Pass        int
	Fail        int
	Unknown     int
	Problem     string
}

// scanState is kept across restarts, so that a finding raises one alert.
type scanState struct {
	Failing map[string]string `json:"failing"` // target, check and object to severity
	Hybrid  map[string]bool   `json:"hybrid"`  // servers that had a hybrid key exchange
}

func newCryptoScan(settings map[string]any, dataDir string) (*cryptoScan, error) {
	raw, set := settings["scan"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("scan must be a settings block")
	}
	s := &cryptoScan{interval: 24 * time.Hour, expiring: 30, state: filepath.Join(dataDir, "crypto-scan.json"), done: make(chan struct{})}
	s.run = s.look
	for key, value := range block {
		switch key {
		case "interval_hours", "expiring_days":
			limit := map[string]int{"interval_hours": 720, "expiring_days": 365}[key]
			n, ok := value.(int)
			if f, isFloat := value.(float64); isFloat && f == float64(int(f)) {
				n, ok = int(f), true
			}
			if !ok || n < 1 || n > limit {
				return nil, fmt.Errorf("scan.%s must be a whole number from 1 to %d", key, limit)
			}
			if key == "expiring_days" {
				s.expiring = n
			} else {
				s.interval = time.Duration(n) * time.Hour
			}
		case "ca_file":
			name, _ := value.(string)
			roots, err := cryptoscan.ReadRoots(name)
			if err != nil {
				return nil, fmt.Errorf("scan.ca_file: %w", err)
			}
			s.roots, s.caFile = roots, name
		case "tls", "ssh", "files":
			list, err := scanList(value)
			if err != nil {
				return nil, fmt.Errorf("scan.%s %w", key, err)
			}
			for _, text := range list {
				switch key {
				case "files":
					if text != usualFolders && !filepath.IsAbs(text) {
						return nil, fmt.Errorf("scan.files: %q must be a full path, or %q for the usual folders", text, usualFolders)
					}
					s.files = append(s.files, text)
					continue
				case "tls":
					t, err := cryptoscan.ParseTarget(text, 443)
					if err != nil || strings.HasPrefix(text, "ssh://") {
						return nil, fmt.Errorf("scan.tls: %q is not a server, as in www.example.com or smtp://mail.example.com", text)
					}
					s.tls = append(s.tls, t)
				case "ssh":
					t, err := cryptoscan.ParseTarget(text, 22)
					if err != nil || t.StartTLS != "" {
						return nil, fmt.Errorf("scan.ssh: %q is not a server, as in server1.example.com or 10.0.0.5:2222", text)
					}
					s.ssh = append(s.ssh, t)
				}
			}
		default:
			return nil, fmt.Errorf("scan has an unknown setting %q", key)
		}
	}
	if total := len(s.tls) + len(s.ssh) + len(s.files); total == 0 {
		return nil, errors.New("scan needs a list of servers or folders under tls, ssh or files")
	} else if total > maxScanTargets {
		return nil, fmt.Errorf("scan has %d entries; the limit is %d", total, maxScanTargets)
	}
	s.status = CryptoScanStatus{Configured: true, Servers: len(s.tls) + len(s.ssh)}
	return s, nil
}

func scanList(value any) (out []string, err error) {
	list, ok := value.([]any)
	if texts, isText := value.([]string); isText {
		return texts, nil
	}
	if !ok {
		return nil, errors.New("must be a list")
	}
	for _, v := range list {
		text, ok := v.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, errors.New("must be a list of texts")
		}
		out = append(out, strings.TrimSpace(text))
	}
	return out, nil
}

func (s *cryptoScan) look(ctx context.Context, kind string, target cryptoscan.Target) cryptoscan.Report {
	switch kind {
	case "tls":
		return cryptoscan.ScanTLS(ctx, target, cryptoscan.TLSOptions{Roots: s.roots, RootsFrom: s.caFile, ExpiringDays: s.expiring})
	case "ssh":
		return cryptoscan.ScanSSH(ctx, target)
	}
	var paths []string
	for _, p := range s.files {
		if p == usualFolders {
			paths = append(paths, cryptoscan.DefaultPaths()...)
		} else {
			paths = append(paths, p)
		}
	}
	return cryptoscan.ScanFiles(ctx, paths, cryptoscan.FileLimits{ExpiringDays: s.expiring})
}

func (m *Monitor) watchScan(ctx context.Context) {
	defer close(m.scan.done)
	ticker := time.NewTicker(m.scan.interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		m.scanOnce(ctx)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (m *Monitor) scanOnce(ctx context.Context) {
	s := m.scan
	now := CryptoScanStatus{Configured: true, Servers: len(s.tls) + len(s.ssh)}
	before, err := s.readState()
	if err != nil {
		now.Problem = "the last state could not be read, so known findings are reported again"
		m.logger.Warn().Err(err).Msg("crypto scan: " + now.Problem)
	}
	reports := s.servers(ctx)
	if len(s.files) > 0 {
		reports = append(reports, s.run(ctx, "files", cryptoscan.Target{}))
	}
	if ctx.Err() != nil {
		return // a stopped run says nothing
	}
	for _, r := range reports {
		pass, fail, unknown := r.Count()
		now.Pass, now.Fail, now.Unknown = now.Pass+pass, now.Fail+fail, now.Unknown+unknown
		if r.Kind != "files" && !r.Reached() && len(now.Unreachable) < 20 {
			now.Unreachable = append(now.Unreachable, r.Kind+" "+r.Target)
		}
		for _, f := range before.news(r) {
			m.publishFinding(r, f)
		}
	}
	now.LastRun = time.Now()
	data, err := json.Marshal(before)
	if err == nil {
		err = core.WritePrivateFile(s.state, data)
	}
	if err != nil {
		now.Problem = "the state could not be saved, so known findings are reported again after a restart"
		m.logger.Warn().Err(err).Msg("crypto scan: " + now.Problem)
	}
	s.mu.Lock()
	s.status = now
	s.mu.Unlock()
}

// servers looks at several servers side by side, so that one that never answers
// does not hold up the others. The reports keep the order of the settings.
func (s *cryptoScan) servers(ctx context.Context) []cryptoscan.Report {
	reports := make([]cryptoscan.Report, len(s.tls)+len(s.ssh))
	var wait sync.WaitGroup
	places := make(chan struct{}, scansAtOnce)
	for i, t := range slices.Concat(s.tls, s.ssh) {
		kind := "tls"
		if i >= len(s.tls) {
			kind = "ssh"
		}
		places <- struct{}{}
		wait.Go(func() {
			defer func() { <-places }()
			reports[i] = s.run(ctx, kind, t)
		})
	}
	wait.Wait()
	return reports
}

func (s *cryptoScan) readState() (scanState, error) {
	empty := scanState{Failing: map[string]string{}, Hybrid: map[string]bool{}}
	info, err := os.Stat(s.state)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err == nil && info.Size() > maxScanState {
		err = errors.New("the file is too large")
	}
	if err != nil {
		return empty, err
	}
	data, err := os.ReadFile(s.state)
	if err != nil {
		return empty, err
	}
	var state scanState
	if err := json.Unmarshal(data, &state); err != nil {
		return empty, err
	}
	if state.Failing == nil {
		state.Failing = empty.Failing
	}
	if state.Hybrid == nil {
		state.Hybrid = empty.Hybrid
	}
	return state, nil
}

// scanNews is a finding that is new or got worse.
type scanNews struct {
	cryptoscan.Finding
	lost bool // the server had a hybrid key exchange before
	more int  // others of the same check that are not reported one by one
}

var weights = []string{"", cryptoscan.Low, cryptoscan.Medium, cryptoscan.High, cryptoscan.Critical}

// news compares a report with the state and brings the state up to date. An
// unknown result changes nothing: it is no proof of a repair.
func (s scanState) news(r cryptoscan.Report) (out []scanNews) {
	target := r.Kind + "\x00" + r.Target + "\x00"
	failing, known := map[string]bool{}, map[string]bool{}
	perCheck := map[string]int{} // place in out of the last finding that is told
	count := map[string]int{}
	for _, f := range r.Findings {
		if f.Status == cryptoscan.NotKnown {
			continue
		}
		known[f.ID] = true
		hybrid := f.ID == "tls-hybrid-exchange" || f.ID == "ssh-hybrid-exchange"
		if f.Status == cryptoscan.Pass {
			if hybrid {
				s.Hybrid[target] = true
			}
			continue
		}
		n := scanNews{Finding: f}
		if hybrid && s.Hybrid[target] {
			n.lost, n.Severity = true, cryptoscan.Medium
			delete(s.Hybrid, target)
		}
		key := target + f.ID + "\x00" + f.Object
		failing[key] = true
		if slices.Index(weights, n.Severity) <= slices.Index(weights, s.Failing[key]) {
			continue
		}
		s.Failing[key] = n.Severity
		if count[f.ID]++; r.Kind == "files" && count[f.ID] > maxFileAlerts {
			out[perCheck[f.ID]].more++
			continue
		}
		perCheck[f.ID] = len(out)
		out = append(out, n)
	}
	for key := range s.Failing {
		rest, mine := strings.CutPrefix(key, target)
		id, _, _ := strings.Cut(rest, "\x00")
		// A check on files says nothing when no such file is left.
		gone := known[id] || r.Kind == "files" && !r.Stopped
		if mine && gone && !failing[key] {
			delete(s.Failing, key)
		}
	}
	return out
}

func (m *Monitor) publishFinding(r cryptoscan.Report, n scanNews) {
	severity := map[string]core.Severity{cryptoscan.Low: core.SeverityLow, cryptoscan.Medium: core.SeverityMedium, cryptoscan.High: core.SeverityHigh, cryptoscan.Critical: core.SeverityCritical}[n.Severity]
	event := core.NewSecurityEvent(ModuleName, scanEventType, severity, r.Target+": "+n.Title)
	event.ObservationOnly = true // a weak setting of an own server is no target for a response
	event.Details = map[string]any{"kind": r.Kind, "target": r.Target, "check": n.ID, "title": n.Title, "detail": n.Detail, "fix": n.Fix, "lost": n.lost}
	if n.Object != "" {
		event.Details["object"] = n.Object
	}
	if n.more > 0 {
		event.Details["more"] = n.more
	}
	if m.bus != nil {
		_ = m.bus.PublishEvent(event) // for rules and the archive; the engine never sends it back here
	}
	m.handleScanFinding(event)
}

var checkID = regexp.MustCompile(`^[a-z][a-z0-9-]{2,40}$`)

// handleScanFinding makes one alert from one finding. The scan sends a finding
// only when it is new or got worse.
func (m *Monitor) handleScanFinding(event *core.SecurityEvent) {
	target, check, detail, fix := getStringDetail(event, "target"), getStringDetail(event, "check"), getStringDetail(event, "detail"), getStringDetail(event, "fix")
	if target == "" || !checkID.MatchString(check) {
		return
	}
	if !m.told.Add(core.HistoryKey(event, fmt.Sprint("scan ", target, " ", check, " ", getStringDetail(event, "object"), " ", event.Severity), ""), "x") {
		return
	}
	title, alertType := "Weak Cryptography Setting", strings.ReplaceAll(check, "-", "_")
	switch {
	case event.Details["lost"] == true:
		title, alertType = "Server Lost Its Quantum-Safe Key Exchange", "hybrid_exchange_lost"
		detail = "it offered one at the last check and does not now: " + detail
	case check == "cert-dates":
		title = "Certificate Runs Out"
	case check == "cert-key" || check == "key-size":
		title = "Weak Key"
	case strings.HasPrefix(check, "cert-"):
		title = "Certificate Problem"
	case check == "key-rights":
		title = "Private Key Can Be Read by Others"
	}
	description := fmt.Sprintf("Check of %s: %s.", target, strings.TrimSuffix(detail, "."))
	if more := getIntDetail(event, "more"); more > 0 {
		description += fmt.Sprintf(" %d more files have the same problem. Run 1sec check crypto for the list.", more)
	}
	event.ObservationOnly = true
	var steps []string
	if fix != "" {
		steps = []string{fix}
	}
	m.raiseAlert(event, event.Severity, title, description, alertType, steps)
}

// CryptoScanStatus returns the last complete run.
func (m *Monitor) CryptoScanStatus() CryptoScanStatus {
	if m.scan == nil {
		return CryptoScanStatus{}
	}
	m.scan.mu.Lock()
	defer m.scan.mu.Unlock()
	return m.scan.status
}
