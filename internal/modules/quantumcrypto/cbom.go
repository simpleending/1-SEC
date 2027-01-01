package quantumcrypto

// Opt-in import of a CycloneDX cryptography bill of materials (CBOM), JSON
// format, specification 1.6 or a later 1.x. The file is a producer's statement;
// importing it does not check any running system.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
)

const (
	maxCBOMBytes  = 32 << 20
	maxCBOMAssets = 100000
	maxCBOMDepth  = 16
)

type cbomComponent struct {
	Type       string            `json:"type"`
	Name       string            `json:"name"`
	Crypto     json.RawMessage   `json:"cryptoProperties"`
	Components []json.RawMessage `json:"components"`
}

// Only the fields used here are decoded. In particular the "value" of related
// crypto material, which can hold a key, is never read.
type cryptoProperties struct {
	AssetType string `json:"assetType"`
	Algorithm *struct {
		ParameterSet  string `json:"parameterSetIdentifier"`
		Curve         string `json:"curve"`         // 1.6
		EllipticCurve string `json:"ellipticCurve"` // 1.7
		QuantumLevel  *int   `json:"nistQuantumSecurityLevel"`
	} `json:"algorithmProperties"`
	Certificate *struct {
		NotBefore string `json:"notValidBefore"`
		NotAfter  string `json:"notValidAfter"`
	} `json:"certificateProperties"`
}

type cbomDocument struct {
	hash        [sha256.Size]byte
	specVersion string
	created     time.Time // zero when missing
	assets      map[string]int
	unsupported int

	vulnerable, safe, safeByClaim, unknown, conflicts int

	certDates   []certDates
	certUndated int
}

type certDates struct{ start, end time.Time } // start is zero when missing

type cbomMonitor struct {
	path         string
	interval     time.Duration
	expiringSoon time.Duration
	staleAfter   time.Duration

	mu        sync.Mutex
	doc       *cbomDocument
	fileTime  time.Time
	size      int64
	loadedAt  time.Time
	lastError string

	reportedExpired, reportedDue int // what the last alert said
}

// CBOMStatus describes the imported document. Counts cover only what the
// document lists; anything it leaves out is not known to this module.
type CBOMStatus struct {
	Configured   bool
	File         string
	SpecVersion  string
	LoadedAt     time.Time
	AgeKnown     bool
	Age          time.Duration // since the document's own timestamp
	Stale        bool          // older than the limit, or age unknown
	AssetsByType map[string]int
	Unsupported  int // crypto assets this importer could not interpret

	QuantumVulnerable  int
	QuantumSafe        int
	SafeByDocumentOnly int // part of QuantumSafe: rests only on the document's stated security level
	QuantumUnknown     int
	Conflicting        int // stated security level disagrees with the algorithm name

	CertificatesExpired  int
	CertificatesExpiring int
	CertificatesUndated  int

	LastError string // set while the last good copy is in use after a failed reload
}

func newCBOMMonitor(settings map[string]interface{}) (*cbomMonitor, error) {
	raw, set := settings["cbom"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("cbom must be a settings block")
	}
	m := &cbomMonitor{}
	numbers := map[string]int{"check_seconds": 60, "certificate_expiring_days": 30, "stale_after_days": 90}
	for key, value := range block {
		if key == "file" {
			m.path, _ = value.(string)
			continue
		}
		if _, known := numbers[key]; !known {
			return nil, fmt.Errorf("cbom has an unknown setting %q", key)
		}
		number, ok := value.(int)
		if f, isFloat := value.(float64); isFloat && f >= 1 && f <= 86400 && f == float64(int(f)) {
			number, ok = int(f), true
		}
		if !ok || number < 1 || number > 86400 {
			return nil, fmt.Errorf("cbom.%s must be a whole number from 1 to 86400", key)
		}
		numbers[key] = number
	}
	if strings.TrimSpace(m.path) == "" {
		return nil, errors.New("cbom.file must be a file path")
	}
	m.interval = time.Duration(numbers["check_seconds"]) * time.Second
	m.expiringSoon = time.Duration(numbers["certificate_expiring_days"]) * 24 * time.Hour
	m.staleAfter = time.Duration(numbers["stale_after_days"]) * 24 * time.Hour
	if _, err := m.load(); err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	return m, nil
}

// load reads the file and reports whether its content is new.
func (c *cbomMonitor) load() (bool, error) {
	info, err := os.Stat(c.path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", c.path)
	}
	f, err := os.Open(c.path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCBOMBytes+1))
	if err != nil {
		return false, err
	}
	if len(data) > maxCBOMBytes {
		return false, fmt.Errorf("%s is larger than %d MiB", c.path, maxCBOMBytes>>20)
	}
	doc, err := parseCBOM(data)
	if err != nil {
		return false, fmt.Errorf("%s: %w", c.path, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := c.doc == nil || c.doc.hash != doc.hash
	c.doc, c.fileTime, c.size, c.loadedAt, c.lastError = doc, info.ModTime(), info.Size(), time.Now(), ""
	return changed, nil
}

func parseCBOM(data []byte) (*cbomDocument, error) {
	doc := &cbomDocument{hash: sha256.Sum256(data), assets: map[string]int{}}
	var file struct {
		Format      string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Timestamp string `json:"timestamp"`
		} `json:"metadata"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &file); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX JSON: %w", err)
	}
	minor, isOne := strings.CutPrefix(file.SpecVersion, "1.")
	number, err := strconv.Atoi(minor)
	if file.Format != "CycloneDX" || !isOne || err != nil || number < 6 {
		return nil, errors.New("not a CycloneDX JSON document of version 1.6 or a later 1.x")
	}
	doc.specVersion = "1." + strconv.Itoa(number)
	if file.Metadata.Timestamp != "" {
		if doc.created, err = time.Parse(time.RFC3339, file.Metadata.Timestamp); err != nil {
			return nil, errors.New("metadata.timestamp is not a valid time")
		}
	}
	if err := doc.addComponents(file.Components, 0); err != nil {
		return nil, err
	}
	return doc, nil
}

func (d *cbomDocument) addComponents(list []json.RawMessage, depth int) error {
	if depth >= maxCBOMDepth && len(list) > 0 {
		return fmt.Errorf("components are nested more than %d levels deep", maxCBOMDepth)
	}
	for _, raw := range list {
		var c cbomComponent
		if err := json.Unmarshal(raw, &c); err != nil {
			return fmt.Errorf("invalid component: %w", err)
		}
		if c.Type == "cryptographic-asset" {
			if d.total() >= maxCBOMAssets {
				return fmt.Errorf("more than %d cryptographic assets", maxCBOMAssets)
			}
			d.addAsset(c)
		}
		if err := d.addComponents(c.Components, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (d *cbomDocument) total() int {
	total := d.unsupported
	for _, n := range d.assets {
		total += n
	}
	return total
}

func (d *cbomDocument) addAsset(c cbomComponent) {
	var p cryptoProperties
	if len(c.Crypto) == 0 || json.Unmarshal(c.Crypto, &p) != nil {
		d.unsupported++
		return
	}
	switch p.AssetType {
	case "algorithm":
		d.addAlgorithm(c.Name, p)
	case "certificate":
		expiry, err := time.Time{}, error(nil)
		if p.Certificate != nil {
			expiry, err = time.Parse(time.RFC3339, p.Certificate.NotAfter)
		}
		if err != nil || expiry.IsZero() {
			d.certUndated++
		} else {
			start, _ := time.Parse(time.RFC3339, p.Certificate.NotBefore)
			d.certDates = append(d.certDates, certDates{start, expiry})
		}
	case "protocol", "related-crypto-material":
	default:
		d.unsupported++
		return
	}
	d.assets[p.AssetType]++
}

// addAlgorithm lets the module's own name classification decide first. The
// document's nistQuantumSecurityLevel (1 to 6, or 0 for "meets no category")
// only fills gaps, and a disagreement never improves the result.
func (d *cbomDocument) addAlgorithm(name string, p cryptoProperties) {
	keySize, curve := 0, ""
	var level *int
	if a := p.Algorithm; a != nil {
		keySize, _ = strconv.Atoi(a.ParameterSet)
		curve, level = a.EllipticCurve, a.QuantumLevel
		if curve == "" {
			curve = a.Curve
		}
		if level != nil && (*level < 0 || *level > 6) {
			level = nil
		}
	}
	result := classifyQuantumVulnerability(name, keySize, "")
	if !result.Vulnerable && !result.KnownPQ && !result.Resistant && curve != "" {
		// Names in 1.7 carry a family prefix, such as "nist/P-256".
		result = classifyQuantumVulnerability(curve[strings.LastIndex(curve, "/")+1:], 0, "")
	}
	switch {
	case result.Vulnerable:
		d.vulnerable++
		if level != nil && *level > 0 {
			d.conflicts++
		}
	case result.KnownPQ || result.Resistant:
		if level != nil && *level == 0 {
			d.conflicts++
			d.unknown++
		} else {
			d.safe++
		}
	case level == nil:
		d.unknown++
	case *level == 0:
		d.vulnerable++
	default:
		d.safe++
		d.safeByClaim++
	}
}

func (m *Monitor) CBOMStatus() CBOMStatus {
	if m.cbom == nil {
		return CBOMStatus{}
	}
	return m.cbom.status(time.Now())
}

func (c *cbomMonitor) status(now time.Time) CBOMStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.doc
	out := CBOMStatus{Configured: true, File: c.path, SpecVersion: d.specVersion, LoadedAt: c.loadedAt, Stale: true,
		AssetsByType: make(map[string]int, len(d.assets)), Unsupported: d.unsupported,
		QuantumVulnerable: d.vulnerable, QuantumSafe: d.safe, SafeByDocumentOnly: d.safeByClaim, QuantumUnknown: d.unknown, Conflicting: d.conflicts,
		CertificatesUndated: d.certUndated, LastError: c.lastError}
	for kind, n := range d.assets {
		out.AssetsByType[kind] = n
	}
	if !d.created.IsZero() && !d.created.After(now) {
		out.AgeKnown, out.Age = true, now.Sub(d.created)
		out.Stale = out.Age > c.staleAfter
	}
	for _, dates := range d.certDates {
		if !dates.end.After(now) {
			out.CertificatesExpired++
		} else if cryptoscan.Due(dates.start, dates.end, now, c.expiringSoon) != "" {
			out.CertificatesExpiring++
		}
	}
	return out
}

func (m *Monitor) watchCBOM(ctx context.Context) {
	ticker := time.NewTicker(m.cbom.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkCBOM()
		}
	}
}

func (m *Monitor) checkCBOM() {
	c := m.cbom
	c.mu.Lock()
	previousError := c.lastError
	fileTime, size := c.fileTime, c.size
	c.mu.Unlock()
	if info, err := os.Stat(c.path); err == nil && previousError == "" && info.Size() == size && info.ModTime().Equal(fileTime) {
		m.reportCBOMExpiry()
		return
	}
	changed, err := c.load()
	if err == nil {
		if changed {
			m.reportCBOM()
		} else {
			m.reportCBOMExpiry()
		}
		return
	}
	m.reportCBOMExpiry() // the copy in use still gets older
	message := err.Error()
	if message == previousError {
		return
	}
	c.mu.Lock()
	c.lastError = message
	c.mu.Unlock()
	m.logger.Warn().Err(err).Msg("CBOM reload failed; the last good copy stays in use")
	m.raiseCBOMAlert(core.SeverityLow, "CBOM Reload Failed",
		fmt.Sprintf("%s could not be reloaded. The last good copy stays in use. Reason: %s", filepath.Base(c.path), message),
		"cbom_reload_failed", []string{"Fix or replace the file; write the new copy beside it and rename it into place"})
}

// noteExpiry remembers what was reported and says whether it became worse.
func (c *cbomMonitor) noteExpiry(s CBOMStatus) (worse bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	due := s.CertificatesExpired + s.CertificatesExpiring
	worse = s.CertificatesExpired > c.reportedExpired || due > c.reportedDue
	c.reportedExpired, c.reportedDue = s.CertificatesExpired, due
	return worse
}

// reportCBOMExpiry covers certificates that come close to their end date while
// the document itself stays the same.
func (m *Monitor) reportCBOMExpiry() {
	s := m.CBOMStatus()
	if !m.cbom.noteExpiry(s) {
		return
	}
	m.raiseCBOMAlert(core.SeverityMedium, "Certificates Expired or Close to Expiry",
		fmt.Sprintf("CBOM %s now lists %d expired certificates and %d that expire soon.", filepath.Base(s.File), s.CertificatesExpired, s.CertificatesExpiring),
		"cbom_certificates_expiring", []string{"Renew certificates that are expired or close to expiry"})
}

// reportCBOM raises one summary for a new document, whatever its size.
func (m *Monitor) reportCBOM() {
	s := m.CBOMStatus()
	m.cbom.noteExpiry(s)
	severity := core.SeverityInfo
	if s.QuantumVulnerable > 0 || s.CertificatesExpired > 0 || s.CertificatesExpiring > 0 {
		severity = core.SeverityMedium
	}
	age := "age unknown"
	if s.AgeKnown {
		age = fmt.Sprintf("%d days old", int(s.Age/(24*time.Hour)))
		if s.Stale {
			age += ", past the configured limit"
		}
	}
	description := fmt.Sprintf("CBOM %s (CycloneDX %s, %s) lists %d algorithms, %d certificates, %d protocols and %d related items; %d entries were not understood. "+
		"Algorithms: %d quantum-vulnerable, %d quantum-safe (%d only by the document's own statement), %d unknown, %d with conflicting information. "+
		"Certificates: %d expired, %d expiring soon, %d without a usable end date. The document may not list everything in use.",
		filepath.Base(s.File), s.SpecVersion, age,
		s.AssetsByType["algorithm"], s.AssetsByType["certificate"], s.AssetsByType["protocol"], s.AssetsByType["related-crypto-material"], s.Unsupported,
		s.QuantumVulnerable, s.QuantumSafe, s.SafeByDocumentOnly, s.QuantumUnknown, s.Conflicting,
		s.CertificatesExpired, s.CertificatesExpiring, s.CertificatesUndated)
	m.raiseCBOMAlert(severity, "Cryptography Bill of Materials Imported", description, "cbom_summary", []string{
		"Plan migration of the quantum-vulnerable algorithms, starting with key exchange and long-lived confidential data",
		"Renew certificates that are expired or close to expiry",
		"Review unknown, conflicting and unsupported entries with the document's producer",
	})
}

func (m *Monitor) raiseCBOMAlert(severity core.Severity, title, description, alertType string, mitigations []string) {
	event := core.NewSecurityEvent(ModuleName, alertType, severity, title)
	event.ObservationOnly = true // a document describes migration work, never a response target
	m.raiseAlert(event, severity, title, description, alertType, mitigations)
}
