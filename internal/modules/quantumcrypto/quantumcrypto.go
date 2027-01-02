package quantumcrypto

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
	"github.com/rs/zerolog"
)

const ModuleName = "quantum_crypto"

// Monitor is the Quantum-Ready Crypto module providing cryptographic inventory scanning,
// PQC migration tooling, crypto-agility assessment, TLS configuration auditing,
// and harvest-now-decrypt-later (HNDL) traffic pattern detection.
type Monitor struct {
	core.InputMonitor
	logger     zerolog.Logger
	bus        *core.EventBus
	pipeline   *core.AlertPipeline
	cfg        *core.Config
	ctx        context.Context
	cancel     context.CancelFunc
	inventory  *CryptoInventory
	tlsAuditor *TLSAuditor
	toldTLS    *core.ManyWatch // what was said about a server today
	toldOld    *core.ManyWatch // old algorithms, once a day for each component
	hndlDet    *HNDLDetector
	leaving    *leaving
	told       *core.ManyWatch // reports once an hour for the same source and target
	victims    *core.ManyWatch // computers shown the same swapped certificate
	handSigned *core.ManyWatch // files that a person had signed

	largePayouts, newPayouts *core.ManyWatch // new addresses that a signer pays
	cbom                     *cbomMonitor    // nil unless cbom_file is configured
	scan                     *cryptoScan     // nil unless scan is configured
}

func New() *Monitor { return &Monitor{} }

func (m *Monitor) Name() string { return ModuleName }
func (m *Monitor) EventTypes() []string {
	return []string{
		"tls_handshake", "tls_connection", "ssl_connection",
		"crypto_usage", "encryption_operation", "key_generation",
		"certificate_event", "cert_expiry", "cert_issued",
		"crypto_scan", "crypto_inventory",
		"traffic_capture", "bulk_data_transfer", "bulk_transfer", "encrypted_exfiltration",
		scanEventType,
	}
}
func (m *Monitor) Description() string {
	return "Cryptographic inventory, post-quantum migration assessment, TLS configuration auditing, and capture telemetry risk indicators; does not migrate encryption or prove interception intent"
}

func (m *Monitor) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	cbom, err := newCBOMMonitor(cfg.GetModuleSettings(ModuleName))
	if err != nil {
		return err
	}
	scan, err := newCryptoScan(cfg.GetModuleSettings(ModuleName), cfg.Bus.DataDir)
	if err != nil {
		return err
	}
	m.cbom, m.scan = cbom, scan
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.bus = bus
	m.pipeline = pipeline
	m.cfg = cfg
	m.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	m.inventory = NewCryptoInventory()
	m.tlsAuditor = NewTLSAuditor()
	m.toldTLS = core.NewManyWatch(1, 24*time.Hour, false)
	m.toldOld = core.NewManyWatch(1, 24*time.Hour, false)
	m.hndlDet = NewHNDLDetector()
	m.leaving = newLeaving()
	m.told = core.NewManyWatch(1, time.Hour, false)
	m.victims = core.NewManyWatch(manyVictims, time.Hour, false)
	m.handSigned = core.NewManyWatch(manyHandSigned, 10*time.Minute, false)
	m.largePayouts = core.NewManyWatch(manyLargePayouts, 10*time.Minute, false)
	m.newPayouts = core.NewManyWatch(manyNewPayouts, 10*time.Minute, false)

	go m.hndlDet.CleanupLoop(m.ctx)
	if m.cbom != nil {
		m.reportCBOM()
		go m.watchCBOM(m.ctx)
	}
	if m.scan != nil {
		go m.watchScan(m.ctx)
	}

	m.logger.Info().Msg("quantum-ready crypto monitor started")
	return nil
}

func (m *Monitor) Stop() error {
	if m.cancel != nil {
		m.cancel()
		if m.scan != nil {
			<-m.scan.done
		}
	}
	return nil
}

// HandleEvent routes events — fix #9: "bulk_transfer" now handled.
func (m *Monitor) HandleEvent(event *core.SecurityEvent) error {
	switch event.Type {
	case "tls_handshake", "tls_connection", "ssl_connection":
		m.handleTLSEvent(event)
	case "crypto_usage", "encryption_operation", "key_generation":
		m.handleCryptoUsage(event)
	case "certificate_event", "cert_expiry", "cert_issued":
		m.handleCertEvent(event)
	case "crypto_scan", "crypto_inventory":
		m.handleInventoryScan(event)
	case "traffic_capture", "bulk_data_transfer", "bulk_transfer", "encrypted_exfiltration":
		m.handleHNDLEvent(event)
	case scanEventType:
		m.handleScanFinding(event)
	}
	return nil
}

func (m *Monitor) handleTLSEvent(event *core.SecurityEvent) {
	version := getStringDetail(event, "tls_version")
	cipherSuite := getStringDetail(event, "cipher_suite")
	keyExchange := getStringDetail(event, "key_exchange")
	serverName := getStringDetail(event, "server_name")

	findings := m.tlsAuditor.Audit(version, cipherSuite, keyExchange)

	old := oldInside(event, version)
	for _, f := range findings {
		severity := f.Severity
		// Old equipment talking inside the own network is work for the next
		// change, not an alarm. Broken ciphers and SSL stay loud.
		if old && (f.AlertType == "weak_tls_version" || f.AlertType == "deprecated_cipher_cbc") {
			severity = core.SeverityLow
		}
		// The setting of a server is one finding, not one for each visitor.
		server := cmp.Or(serverName, event.DestIP)
		if server != "" && !m.toldTLS.Add(core.HistoryKey(event, fmt.Sprint(server, " ", f.AlertType, " ", severity, " ", version, " ", cipherSuite), ""), "x") {
			continue
		}
		m.raiseAlert(event, severity,
			f.Title,
			fmt.Sprintf("TLS connection to %s: %s (version: %s, cipher: %s, key exchange: %s)",
				serverName, f.Description, version, cipherSuite, keyExchange),
			f.AlertType,
			f.Mitigations)
	}

	// HNDL defense: flag TLS handshakes proposing only classical curves without PQ combinations.
	// Ref: "Harvest Now, Decrypt Later" — identifying infrastructure that is not crypto-agile.
	m.checkWeakExchange(event, serverName, keyExchange)
	m.checkAttackTool(event)
	m.checkMining(event)
	m.checkSwappedCertificate(event)
	proposedCurves := core.DetailList(event, "supported_groups", ",")
	if proposedCurves == "" {
		proposedCurves = core.DetailList(event, "proposed_curves", ",")
	}
	if proposedCurves != "" {
		hasPQ, hasClassical := false, false
		for _, group := range strings.FieldsFunc(proposedCurves, func(r rune) bool {
			return r == ',' || r == ':' || r == ';' || r == ' ' || r == '[' || r == ']' || r == '"'
		}) {
			group = strings.ToLower(group)
			hasPQ = hasPQ || isPQKeyExchange(group)
			hasClassical = hasClassical || isClassicalKeyExchange(group)
		}
		if hasClassical && !hasPQ {
			m.raiseAlert(event, core.SeverityInfo,
				"TLS Handshake Without PQ Curves",
				fmt.Sprintf("TLS handshake to %s proposes only classical curves (%s) without any post-quantum "+
					"recognized hybrid groups. This describes offered capabilities, not the negotiated exchange. "+
					"Consider adding X25519MLKEM768 to supported groups.",
					serverName, proposedCurves),
				"no_pq_curves",
				[]string{
					"Add post-quantum hybrid curves (e.g., X25519MLKEM768) to the TLS supported_groups extension",
					"Classical-only TLS is vulnerable to future quantum decryption of captured traffic",
				})
		}
	}

	// Track crypto usage in inventory
	if cipherSuite != "" {
		m.inventory.RecordUsage("tls_cipher", cipherSuite, serverName)
	}
	if keyExchange != "" {
		m.inventory.RecordUsage("key_exchange", keyExchange, serverName)
	}
}

func (m *Monitor) handleCryptoUsage(event *core.SecurityEvent) {
	algorithm := getStringDetail(event, "algorithm")
	keySize := getIntDetail(event, "key_size")
	purpose := getStringDetail(event, "purpose")
	component := getStringDetail(event, "component")
	m.checkKeyExport(event)
	m.checkPayoutBurst(event)
	m.checkCodeSigning(event)

	if algorithm == "" {
		return
	}

	m.inventory.RecordUsage(purpose, algorithm, component)

	// Check for quantum-vulnerable algorithms — fix #6: severity varies by purpose
	vuln := classifyQuantumVulnerability(algorithm, keySize, purpose)
	if old := m.checkOldAlgorithm(event, algorithm, purpose, component); !old && vuln.Vulnerable {
		// Nobody can use a recorded signature later, unlike recorded secrets. So
		// keys that only sign or sign in can wait for the next planned change.
		if a := cryptoscan.Read(algorithm); vuln.Severity == core.SeverityMedium && a.Signs && !a.Exchange && a.Family != "RSA" && a.Family != "DSA" {
			vuln.Severity = core.SeverityLow
		}
		if use := purpose + " " + component; signsOnly.MatchString(use) && !keepsSecrets.MatchString(use) && !isWeakKeySize(algorithm, keySize) {
			vuln.Severity = core.SeverityLow // a move to plan, like every signing key today
			vuln.Recommendation += " This is planned migration work, not an attack."
		}
		m.raiseAlert(event, vuln.Severity,
			"Quantum-Vulnerable Cryptography Detected",
			fmt.Sprintf("Component %s uses %s (%d-bit) for %s. %s",
				component, algorithm, keySize, purpose, vuln.Recommendation),
			"quantum_vulnerable_crypto",
			[]string{vuln.Recommendation})
	}

	// Check for weak key sizes
	if isWeakKeySize(algorithm, keySize) {
		m.raiseAlert(event, core.SeverityHigh,
			"Weak Cryptographic Key Size",
			fmt.Sprintf("Component %s uses %s with %d-bit key for %s. This is below recommended minimum.",
				component, algorithm, keySize, purpose),
			"weak_key_size",
			[]string{
				fmt.Sprintf("Increase %s key size to meet current minimum requirements", algorithm),
				"For RSA use at least 2048-bit, for ECC at least 256-bit, for AES at least 128-bit",
			})
	}
}

var interceptionTool = regexp.MustCompile(`(?i)\b(portswigger|mitmproxy|do_not_trust_fiddlerroot|fiddler|charles proxy|owasp (zed attack proxy|root ca)|superfish|sslsplit|bettercap|evilginx|proxyman|http toolkit)\b`)

// expirySeverity says how urgent the end of a certificate is. One that lives for
// days or weeks is renewed late by habit, so its life counts when it is known.
func expirySeverity(days, life float64) (severity core.Severity, due bool) {
	switch {
	case days > 30, life > 0 && life <= 2: // whole days say nothing about a life of a day
		return 0, false
	case life > 0 && days > life/4:
		return 0, false
	case days <= 7 && (life <= 0 || days <= life/12):
		if days <= 1 && (life <= 0 || life > 90) {
			return core.SeverityCritical, true
		}
		return core.SeverityHigh, true
	case days <= 14:
		return core.SeverityMedium, true
	}
	return core.SeverityLow, true // the usual time to renew
}

// handleCertEvent — fix #8: now also checks signature algorithm.
func (m *Monitor) handleCertEvent(event *core.SecurityEvent) {
	certDomain := getStringDetail(event, "domain")
	expiryDays := getIntDetail(event, "days_until_expiry")
	keyAlgo := getStringDetail(event, "key_algorithm")
	keySize := getIntDetail(event, "key_size")
	issuer := getStringDetail(event, "issuer")
	sigAlgo := getStringDetail(event, "signature_algorithm")

	if days, known := daysLeft(event); known && days < 0 {
		m.raiseAlert(event, core.SeverityCritical,
			"Certificate Expired",
			fmt.Sprintf("Certificate for %s ran out (issuer: %s). Visitors and programs refuse it, or were told to ignore it.", certDomain, issuer),
			"cert_expiry",
			[]string{
				fmt.Sprintf("Renew certificate for %s immediately", certDomain),
				"Consider automating certificate renewal with ACME/Let's Encrypt",
			})
	}
	days, known := daysLeft(event)
	if severity, due := expirySeverity(days, float64(getIntDetail(event, "lifetime_days"))); known && days >= 0 && due {
		m.raiseAlert(event, severity,
			"Certificate Expiring Soon",
			fmt.Sprintf("Certificate for %s expires in %d days (issuer: %s)", certDomain, expiryDays, issuer),
			"cert_expiry",
			[]string{
				fmt.Sprintf("Renew certificate for %s immediately", certDomain),
				"Consider automating certificate renewal with ACME/Let's Encrypt",
			})
	}

	if early := getIntDetail(event, "days_until_valid"); early > 0 {
		m.raiseAlert(event, core.SeverityMedium,
			"Certificate Is Not Valid Yet",
			fmt.Sprintf("The certificate that %s shows becomes valid only in %d day(s) (issuer: %s). Until then, visitors and programs refuse it. The clock of the computer that made it may be wrong.", certDomain, early, issuer),
			"cert_not_yet_valid",
			[]string{"Put the last certificate back until the new one is valid", "Check the clock of the computer that makes your certificates"})
	}
	if getStringDetail(event, "chain_status") != "" {
		m.raiseAlert(event, core.SeverityLow,
			"Certificate From An Unknown Authority",
			fmt.Sprintf("%s went on with %s, although no known authority vouches for its certificate. This can be a private service, a server that leaves out a part of its proof, or somebody who reads the traffic. Ask who uses it and for what.", event.SourceIP, certDomain),
			"cert_unknown_authority",
			[]string{"Ask the user of this computer whether they know the service", "Look whether the program checks certificates at all"})
	}

	m.checkOtherName(event)
	m.checkUnknownIssuer(event)
	m.checkAttackTool(event)
	m.checkSwappedCertificate(event)
	if tool := interceptionTool.FindString(issuer); tool != "" {
		m.raiseAlert(event, core.SeverityHigh,
			"Encrypted Traffic Is Being Read",
			fmt.Sprintf("The certificate for %s was made by %q, a program that sits in the middle and reads encrypted traffic. Developers and testers use it on their own computers. Anywhere else, someone may see passwords. MITRE ATT&CK T1557.", certDomain, tool),
			"tls_interception",
			[]string{
				"Ask the user of this computer whether they run this tool",
				"Remove its certificate from the trusted list",
				"Change passwords that were typed since then",
			})
	}

	if keyAlgo != "" {
		vuln := classifyQuantumVulnerability(keyAlgo, keySize, "certificate")
		if vuln.Vulnerable {
			severity := core.SeverityLow // true of nearly every certificate today, so it is a plan, not an alarm
			if isWeakKeySize(keyAlgo, keySize) {
				severity = core.SeverityHigh // breakable without a quantum computer
			}
			m.raiseAlert(event, severity,
				"Certificate Uses Quantum-Vulnerable Key Algorithm",
				fmt.Sprintf("Certificate for %s uses %s (%d-bit) key. %s", certDomain, keyAlgo, keySize, vuln.Recommendation),
				"cert_quantum_vulnerable",
				[]string{vuln.Recommendation})
		}
	}

	// Fix #8: check signature algorithm on the certificate
	if sigAlgo != "" {
		sigLower := strings.ToLower(sigAlgo)
		if strings.Contains(sigLower, "sha1") || strings.Contains(sigLower, "md5") {
			m.raiseAlert(event, core.SeverityHigh,
				"Certificate Uses Weak Signature Algorithm",
				fmt.Sprintf("Certificate for %s is signed with %s which is cryptographically broken.", certDomain, sigAlgo),
				"cert_weak_signature",
				[]string{
					"Reissue the certificate with SHA-256 or stronger signature algorithm",
					"SHA-1 and MD5 signatures are vulnerable to collision attacks",
				})
		}
		sigVuln := classifyQuantumVulnerability(sigAlgo, 0, "signature")
		if sigVuln.Vulnerable {
			m.raiseAlert(event, core.SeverityLow,
				"Certificate Uses Quantum-Vulnerable Signature Algorithm",
				fmt.Sprintf("Certificate for %s is signed with %s. %s", certDomain, sigAlgo, sigVuln.Recommendation),
				"cert_sig_quantum_vulnerable",
				[]string{sigVuln.Recommendation})
		}
	}
}

// Inventory counts arrive as JSON numbers or native integers. Missing is
// distinct from zero. Reject fractional or out-of-range values before conversion.
func inventoryCount(event *core.SecurityEvent, key string) (int, bool) {
	switch n := event.Details[key].(type) {
	case int:
		return n, n >= 0
	case float64:
		if n >= 0 && n < float64(uint64(math.MaxInt)+1) && n <= (1<<53)-1 && math.Trunc(n) == n {
			return int(n), true
		}
	}
	return 0, false
}

func (m *Monitor) handleInventoryScan(event *core.SecurityEvent) {
	totalAlgorithms, totalOK := inventoryCount(event, "total_algorithms")
	vulnerableCount, vulnerableOK := inventoryCount(event, "vulnerable_count")
	pqcReadyCount, readyOK := inventoryCount(event, "pqc_ready_count")

	consistent := totalOK && totalAlgorithms > 0 && vulnerableOK && readyOK &&
		vulnerableCount <= totalAlgorithms && pqcReadyCount <= totalAlgorithms-vulnerableCount
	state := core.ReportedFields(event, "asset_id", "owner_id")
	if !totalOK || !vulnerableOK || !readyOK {
		state = core.InputMissing
	} else if !consistent {
		state = core.InputInconsistent
	} else if pqcReadyCount != totalAlgorithms-vulnerableCount {
		state = core.InputUnavailable
	} else if state == core.InputReported {
		state = core.ReportAge(event, "observed_at", time.Now(), 24*time.Hour)
	}
	m.RecordInput(state)
	if !consistent || (vulnerableCount == 0 && pqcReadyCount < totalAlgorithms) {
		m.raiseAlert(event, core.SeverityInfo, "Crypto Inventory Coverage Incomplete",
			"Migration coverage is unknown. Reconcile the total, migration and ready counts for one inventory scope. Unclassified entries need review.",
			"crypto_inventory_incomplete", []string{"Verify collection scope and timing, then submit non-overlapping counts for one inventory."})
	}
	// Preserve a reported migration finding even when the denominator is unknown.
	if !vulnerableOK {
		return
	}

	if vulnerableCount > 0 {
		severity := core.SeverityMedium
		if vulnerableCount > 10 {
			severity = core.SeverityHigh
		}
		summary := fmt.Sprintf("Inventory source reported %d algorithms requiring migration. Coverage is unknown. Reconcile counts before estimating readiness.", vulnerableCount)
		if consistent {
			summary = fmt.Sprintf("Inventory source reported %d/%d algorithms (%.1f%%) requiring migration, %d ready and %d unclassified. Verify the source assessment before planning migration.",
				vulnerableCount, totalAlgorithms, float64(vulnerableCount)/float64(totalAlgorithms)*100, pqcReadyCount, totalAlgorithms-vulnerableCount-pqcReadyCount)
		}
		m.raiseAlert(event, severity,
			"Quantum-Vulnerable Crypto Inventory Report",
			summary,
			"crypto_inventory_report",
			[]string{
				"Inventory all cryptographic algorithm usage across your infrastructure",
				"Prioritize migration of key exchange and long-term confidentiality to PQC algorithms",
				"Adopt NIST-approved post-quantum standards: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)",
				"Implement crypto-agility to enable algorithm swaps without code changes",
				"Consider hybrid PQ/classical key exchange (e.g., X25519MLKEM768) as a transition step",
			})
	}
}

// raiseAlert — fix #11: mitigations are now per-alert-type instead of hardcoded.
func (m *Monitor) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string, mitigations []string) {
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	if alertType == "crypto_inventory_incomplete" || alertType == "crypto_inventory_report" {
		// Inventory reports describe migration work, never a live response target.
		newEvent.ObservationOnly = true
	}
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID

	if m.bus != nil {
		_ = m.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent, title, description)
	if len(mitigations) > 0 {
		alert.Mitigations = mitigations
	} else {
		alert.Mitigations = []string{
			"Review and remediate the detected cryptographic issue",
			"Consult NIST PQC migration guidance for your use case",
		}
	}
	if m.pipeline != nil {
		m.pipeline.Process(alert)
	}
}

// ---------------------------------------------------------------------------
// CryptoInventory — fix #10: added Summary() for querying inventory state.
// ---------------------------------------------------------------------------

// CryptoInventory tracks all cryptographic algorithm usage.
type CryptoInventory struct {
	mu      sync.RWMutex
	entries map[string]*cryptoEntry
}

type cryptoEntry struct {
	Purpose    string
	Algorithm  string
	Components map[string]bool
	FirstSeen  time.Time
	LastSeen   time.Time
	UsageCount int
}

// InventorySummary is a snapshot of a single crypto inventory entry.
type InventorySummary struct {
	Purpose        string
	Algorithm      string
	Components     []string
	FirstSeen      time.Time
	LastSeen       time.Time
	UsageCount     int
	QuantumSafe    bool
	Assessment     string // recognized_pqc, symmetric, classical, unknown; not a security certification
	Recommendation string
}

func NewCryptoInventory() *CryptoInventory {
	return &CryptoInventory{entries: make(map[string]*cryptoEntry)}
}

func (ci *CryptoInventory) RecordUsage(purpose, algorithm, component string) {
	ci.mu.Lock()
	defer ci.mu.Unlock()

	key := purpose + ":" + algorithm
	entry, exists := ci.entries[key]
	if !exists {
		entry = &cryptoEntry{
			Purpose:    purpose,
			Algorithm:  algorithm,
			Components: make(map[string]bool),
			FirstSeen:  time.Now(),
		}
		ci.entries[key] = entry
	}
	if component != "" {
		entry.Components[component] = true
	}
	entry.LastSeen = time.Now()
	entry.UsageCount++
}

// Summary returns a read-only snapshot of the entire inventory with quantum
// vulnerability classification for each entry.
func (ci *CryptoInventory) Summary() []InventorySummary {
	ci.mu.RLock()
	defer ci.mu.RUnlock()

	out := make([]InventorySummary, 0, len(ci.entries))
	for _, e := range ci.entries {
		comps := make([]string, 0, len(e.Components))
		for c := range e.Components {
			comps = append(comps, c)
		}
		vuln := classifyQuantumVulnerability(e.Algorithm, 0, e.Purpose)
		assessment := "unknown"
		if vuln.KnownPQ {
			assessment = "recognized_pqc"
		} else if vuln.Resistant {
			assessment = "symmetric"
		} else if vuln.Vulnerable {
			assessment = "classical"
		}
		out = append(out, InventorySummary{
			Purpose:        e.Purpose,
			Algorithm:      e.Algorithm,
			Components:     comps,
			FirstSeen:      e.FirstSeen,
			LastSeen:       e.LastSeen,
			UsageCount:     e.UsageCount,
			QuantumSafe:    vuln.KnownPQ || vuln.Resistant,
			Assessment:     assessment,
			Recommendation: vuln.Recommendation,
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// TLSAuditor — fix #1: CBC separated at lower severity; fix #2: hybrid key
// exchange awareness; fix #4: TLS 1.2 flagged as legacy.
// ---------------------------------------------------------------------------

// TLSAuditor checks TLS configurations for security issues.
type TLSAuditor struct {
	insecureCiphers   *regexp.Regexp // truly broken: RC4, DES, NULL, EXPORT, anon, MD5
	deprecatedCiphers *regexp.Regexp // weaker but not broken: CBC mode
	weakVersions      map[string]bool
	legacyVersions    map[string]bool // TLS 1.2 — not weak but legacy
	weakKeyExchange   map[string]bool
}

type TLSFinding struct {
	Title       string
	Description string
	Severity    core.Severity
	AlertType   string
	Mitigations []string
}

var fresh = regexp.MustCompile(`(?i)(EC)?DHE_`)

func NewTLSAuditor() *TLSAuditor {
	return &TLSAuditor{
		// Fix #1: truly insecure ciphers (high severity)
		insecureCiphers: regexp.MustCompile(`(?i)(RC4|DES\b|3DES|NULL|EXPORT|anon|MD5)`),
		// Fix #1: deprecated ciphers (medium severity) — CBC padding oracle risk
		deprecatedCiphers: regexp.MustCompile(`(?i)_CBC_`),
		weakVersions: map[string]bool{
			"ssl2": true, "ssl3": true, "tls1.0": true, "tls1.1": true,
		},
		// Fix #4: TLS 1.2 is legacy — not insecure but should migrate to 1.3
		legacyVersions: map[string]bool{
			"tls1.2": true,
		},
		weakKeyExchange: map[string]bool{
			"RSA": true, "DHE-1024": true, "DH-1024": true,
		},
	}
}

var versionNames = strings.NewReplacer(" ", "", "_", ".", "-", "", "v", "")

// tlsName brings "TLSv1.1", "TLS 1.1", "TLS_1_1" and "1.1" into one form.
func tlsName(version string) string {
	name := versionNames.Replace(strings.ToLower(strings.TrimSpace(version)))
	name = strings.Replace(name, "tls.", "tls", 1)
	switch name {
	case "0x0300", "ssl3.0":
		return "ssl3"
	case "ssl2.0":
		return "ssl2"
	case "0x0301", "tls1":
		return "tls1.0"
	case "0x0302":
		return "tls1.1"
	case "0x0303":
		return "tls1.2"
	case "1.0", "1.1", "1.2", "1.3", "1":
		return tlsName("tls" + name)
	}
	return name
}

func (ta *TLSAuditor) Audit(version, cipherSuite, keyExchange string) []TLSFinding {
	var findings []TLSFinding
	name := tlsName(version)

	// Deprecated TLS versions (SSLv2, SSLv3, TLS 1.0, 1.1)
	if ta.weakVersions[name] {
		findings = append(findings, TLSFinding{
			Title:       "Deprecated TLS Version",
			Description: fmt.Sprintf("TLS version %s is deprecated and insecure", version),
			Severity:    core.SeverityHigh,
			AlertType:   "weak_tls_version",
			Mitigations: []string{
				"Upgrade to TLS 1.3 which provides stronger security and PQ hybrid key exchange support",
				fmt.Sprintf("Disable %s on all endpoints immediately", version),
			},
		})
	}

	// Fix #4: TLS 1.2 flagged as legacy
	if ta.legacyVersions[name] {
		findings = append(findings, TLSFinding{
			Title:       "Legacy TLS Version",
			Description: fmt.Sprintf("TLS version %s is functional but lacks post-quantum hybrid key exchange support", version),
			Severity:    core.SeverityLow,
			AlertType:   "legacy_tls_version",
			Mitigations: []string{
				"Migrate to TLS 1.3 to enable post-quantum hybrid key exchange (e.g., X25519MLKEM768)",
				"TLS 1.2 cannot negotiate PQ-safe key exchange, leaving traffic vulnerable to harvest-now-decrypt-later",
			},
		})
	}

	// Fix #1: separate insecure ciphers (high) from deprecated CBC (medium)
	if cipherSuite != "" {
		if ta.insecureCiphers.MatchString(cipherSuite) {
			findings = append(findings, TLSFinding{
				Title:       "Insecure Cipher Suite",
				Description: fmt.Sprintf("Cipher suite %s uses broken cryptographic algorithms", cipherSuite),
				Severity:    core.SeverityHigh,
				AlertType:   "weak_cipher",
				Mitigations: []string{
					"Remove this cipher suite from your TLS configuration immediately",
					"Use only AEAD cipher suites: AES-GCM or ChaCha20-Poly1305",
				},
			})
		} else if ta.deprecatedCiphers.MatchString(cipherSuite) {
			severity := core.SeverityMedium
			if name == "tls1.2" && fresh.MatchString(cipherSuite) {
				severity = core.SeverityLow // allowed, and patched programs are safe
			}
			findings = append(findings, TLSFinding{
				Title:       "Deprecated Cipher Mode (CBC)",
				Description: fmt.Sprintf("Cipher suite %s uses CBC mode which is vulnerable to padding oracle attacks", cipherSuite),
				Severity:    severity,
				AlertType:   "deprecated_cipher_cbc",
				Mitigations: []string{
					"Replace CBC cipher suites with AEAD alternatives (AES-GCM, ChaCha20-Poly1305)",
					"CBC mode in TLS is susceptible to Lucky13 and similar padding oracle attacks",
				},
			})
		}
	}

	// Weak key exchange
	if ta.weakKeyExchange[keyExchange] {
		findings = append(findings, TLSFinding{
			Title:       "Weak Key Exchange",
			Description: fmt.Sprintf("Key exchange %s is vulnerable to quantum attacks and lacks forward secrecy", keyExchange),
			Severity:    core.SeverityMedium,
			AlertType:   "weak_key_exchange",
			Mitigations: []string{
				"Use ephemeral key exchange with forward secrecy (ECDHE)",
				"For quantum resistance, adopt hybrid PQ key exchange such as X25519MLKEM768",
			},
		})
	}

	// Fix #2: recommend hybrid PQ key exchange when not already using one
	if isClassicalKeyExchange(keyExchange) && !ta.weakKeyExchange[keyExchange] {
		// Using a classical ephemeral exchange (e.g., X25519, ECDHE) — good but not PQ-safe
		findings = append(findings, TLSFinding{
			Title:       "No Post-Quantum Key Exchange",
			Description: fmt.Sprintf("Key exchange %s provides forward secrecy but is not quantum-resistant", keyExchange),
			Severity:    core.SeverityLow,
			AlertType:   "no_pq_key_exchange",
			Mitigations: []string{
				"Upgrade to a hybrid PQ/classical key exchange such as X25519MLKEM768",
				"Hybrid key exchange protects against harvest-now-decrypt-later while maintaining classical security",
			},
		})
	}
	if keyExchange != "" && !isClassicalKeyExchange(keyExchange) && !isPQKeyExchange(keyExchange) {
		findings = append(findings, TLSFinding{
			Title:       "Unrecognized Key Exchange",
			Description: fmt.Sprintf("Key exchange %s is not in the recognized algorithm set; quantum resistance has not been assessed", keyExchange),
			Severity:    core.SeverityInfo,
			AlertType:   "unknown_key_exchange",
			Mitigations: []string{"Report the exact negotiated group name and review its specification and implementation"},
		})
	}

	return findings
}

// ---------------------------------------------------------------------------
// Quantum vulnerability classification — fix #3: accurate PQC safe list;
// fix #5: exact matching instead of substring; fix #6: purpose-aware severity.
// ---------------------------------------------------------------------------

type quantumVuln struct {
	Vulnerable     bool
	KnownPQ        bool
	Resistant      bool
	Severity       core.Severity
	Recommendation string
}

// classifyQuantumVulnerability says what a large quantum computer would do to
// an algorithm. Severity varies by purpose: recorded secrets can be read later,
// recorded signatures cannot be forged later. A name does not prove actual use,
// or the strength of a certificate, connection or component.
func classifyQuantumVulnerability(algorithm string, keySize int, purpose string) quantumVuln {
	a := cryptoscan.Read(algorithm)
	switch a.Class {
	case cryptoscan.PostQuantum, cryptoscan.Hybrid:
		return quantumVuln{KnownPQ: true}
	case cryptoscan.OtherPQ:
		return quantumVuln{Recommendation: "This exchange resists a quantum computer according to its makers, but it is no NIST standard. Prefer one with ML-KEM."}
	case cryptoscan.Draft:
		return quantumVuln{Recommendation: "Review the exact algorithm revision and parameter set; this name is not in the recognized finalized PQC set."}
	case cryptoscan.Classical:
		return quantumVuln{
			Vulnerable:     true,
			Severity:       quantumSeverityForPurpose(purpose),
			Recommendation: fmt.Sprintf("Migrate from %s to a NIST-approved PQC algorithm (ML-KEM for key exchange, ML-DSA for signatures).", algorithm),
		}
	case cryptoscan.Symmetric:
		// NIST does not classify AES-128 as broken by practical Grover attacks.
		if keySize == 0 || a.Bits == 0 && keySize == 256 || keySize == a.Bits {
			return quantumVuln{Resistant: true}
		}
	}
	if a.Family == "AES" && a.Bits == 0 && (keySize == 128 || keySize == 192 || keySize == 256) {
		return quantumVuln{Resistant: true}
	}
	return quantumVuln{}
}

var algorithmNameTable = strings.NewReplacer("_", " ", "-", " ", "+", " ", "/", " ", "with", " ")

// splitAlgorithmName breaks a compound algorithm string into its component parts.
func splitAlgorithmName(algo string) []string {
	// Replace common delimiters with a single separator
	r := algorithmNameTable
	normalized := r.Replace(algo)
	parts := strings.Fields(normalized)
	return parts
}

// quantumSeverityForPurpose returns higher severity for key exchange and
// long-term confidentiality (directly exploitable by HNDL) vs lower severity
// for ephemeral signatures.
func quantumSeverityForPurpose(purpose string) core.Severity {
	p := strings.ToLower(purpose)
	switch {
	case strings.Contains(p, "key_exchange"), strings.Contains(p, "key exchange"),
		strings.Contains(p, "encryption"), strings.Contains(p, "confidentiality"),
		strings.Contains(p, "kem"), strings.Contains(p, "wrap"):
		return core.SeverityHigh
	case strings.Contains(p, "certificate"), strings.Contains(p, "signing"),
		strings.Contains(p, "signature"):
		return core.SeverityMedium
	default:
		return core.SeverityMedium
	}
}

func isWeakKeySize(algorithm string, keySize int) bool {
	return cryptoscan.Read(algorithm).WeakSize(keySize)
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

func getIntDetail(event *core.SecurityEvent, key string) int {
	return core.DetailInt(event, key)
}

// handleHNDLEvent detects harvest-now-decrypt-later patterns: bulk encrypted
// traffic capture targeting quantum-vulnerable encryption.
func (m *Monitor) handleHNDLEvent(event *core.SecurityEvent) {
	sourceIP := event.SourceIP
	destIP := event.DestIP
	bytesTransferred := getIntDetail(event, "bytes_transferred")
	protocol := getStringDetail(event, "protocol")
	cipherSuite := getStringDetail(event, "cipher_suite")
	keyExchange := getStringDetail(event, "key_exchange")
	captureType := getStringDetail(event, "capture_type")
	m.checkLeaving(event)

	result := m.hndlDet.Analyze(sourceIP, destIP, bytesTransferred, protocol, cipherSuite, keyExchange, captureType)

	if result.HNDLSuspected {
		m.raiseAlert(event, core.SeverityHigh,
			"Harvest-Now-Decrypt-Later Attack Suspected",
			fmt.Sprintf("Bulk encrypted traffic capture detected from %s to %s. "+
				"Volume: %s in %s. Cipher: %s (key exchange: %s). "+
				"Reported capture includes classical key establishment at scale. "+
				"This is an investigation signal; telemetry cannot establish authorization, adversary intent, or future decryption. "+
				"Indicators: %s.",
				sourceIP, destIP, result.VolumeStr, result.TimeWindow,
				cipherSuite, keyExchange, strings.Join(result.Indicators, ", ")),
			"hndl_attack",
			[]string{
				"Immediately investigate the source of bulk traffic capture",
				"Migrate affected connections to PQ hybrid key exchange (X25519MLKEM768)",
				"Enable TLS 1.3 with post-quantum key exchange to protect against future decryption",
				"Review network for unauthorized taps, mirrors, or SPAN ports",
				"Classify captured data by sensitivity and retention requirements",
			})
	}

	if result.BulkCapture {
		m.raiseAlert(event, core.SeverityHigh,
			"Bulk Encrypted Traffic Capture Detected",
			fmt.Sprintf("Unusual bulk traffic capture from %s: %s transferred in %s. "+
				"Capture type: %s. This may indicate passive interception for future decryption.",
				sourceIP, result.VolumeStr, result.TimeWindow, captureType),
			"bulk_traffic_capture",
			[]string{
				"Investigate the source and purpose of bulk traffic capture",
				"Verify all network capture points are authorized",
				"Ensure captured traffic uses quantum-resistant encryption",
			})
	}
}

// ---------------------------------------------------------------------------
// HNDLDetector — fix #7: extended window from 1h to 24h, cleanup from 2h to 72h.
// ---------------------------------------------------------------------------

type HNDLDetector struct {
	mu       sync.Mutex
	captures map[string]*hndlProfile // key: sourceIP
}

type hndlProfile struct {
	destinations          map[string]int64 // destIP -> bytes
	totalBytes            int64
	classicalCaptureBytes int64
	eventCount            int
	windowStart           time.Time
	lastSeen              time.Time
}

type HNDLResult struct {
	HNDLSuspected bool
	BulkCapture   bool
	VolumeStr     string
	TimeWindow    string
	Indicators    []string
}

func NewHNDLDetector() *HNDLDetector {
	return &HNDLDetector{captures: make(map[string]*hndlProfile)}
}

func (h *HNDLDetector) Analyze(sourceIP, destIP string, bytes int, protocol, cipher, keyExchange, captureType string) HNDLResult {
	h.mu.Lock()
	defer h.mu.Unlock()

	result := HNDLResult{}
	if sourceIP == "" || bytes <= 0 || !isPassiveCapture(captureType) {
		return result
	}
	now := time.Now()

	profile, exists := h.captures[sourceIP]
	// Fix #7: extended aggregation window from 1 hour to 24 hours
	if !exists || now.Sub(profile.windowStart) > 24*time.Hour {
		profile = &hndlProfile{
			destinations: make(map[string]int64),
			windowStart:  now,
		}
		h.captures[sourceIP] = profile
	}

	profile.lastSeen = now
	profile.totalBytes += int64(bytes)
	// Count classical capture bytes from the same observation. TLS 1.3 cipher
	// suites do not identify key establishment (RFC 8446 section 4.1.2).
	classical := isClassicalKeyExchange(keyExchange)
	if keyExchange == "" {
		for _, part := range splitAlgorithmName(strings.ToLower(cipher)) {
			if part == "rsa" || part == "ecdhe" || part == "ecdh" || part == "dhe" || part == "dh" {
				classical = true
			}
		}
	}
	if classical {
		profile.classicalCaptureBytes += int64(bytes)
	}
	profile.eventCount++
	if destIP != "" {
		profile.destinations[destIP] += int64(bytes)
	}

	result.VolumeStr = formatBytes(profile.totalBytes)
	result.TimeWindow = now.Sub(profile.windowStart).Round(time.Second).String()

	var indicators []string

	// High volume capture
	if profile.totalBytes > 1<<30 { // > 1 GB
		indicators = append(indicators, fmt.Sprintf("high volume (%s)", formatBytes(profile.totalBytes)))
	}

	// Many destinations (broad interception)
	if len(profile.destinations) > 20 {
		indicators = append(indicators, fmt.Sprintf("broad targeting (%d destinations)", len(profile.destinations)))
	}

	// Quantum-vulnerable ciphers being captured
	if profile.classicalCaptureBytes > 0 {
		indicators = append(indicators, fmt.Sprintf("reported classical key-establishment capture (%s)", formatBytes(profile.classicalCaptureBytes)))
	}

	indicators = append(indicators, "passive network capture reported")

	// This is a capture-risk signal, not proof of an attacker's intent.
	if profile.classicalCaptureBytes > 100<<20 { // > 100 MB of matching capture evidence
		result.HNDLSuspected = true
	}
	result.Indicators = indicators

	// Bulk capture: any large-scale capture
	if profile.totalBytes > 500<<20 && profile.eventCount > 100 { // > 500 MB, 100+ events
		result.BulkCapture = true
	}

	return result
}

func isPassiveCapture(captureType string) bool {
	words := strings.FieldsFunc(strings.ToLower(captureType), func(r rune) bool { return !unicode.IsLetter(r) })
	return slices.ContainsFunc(words, func(w string) bool {
		return w == "mirror" || w == "mirrored" || w == "tap" || w == "pcap" || w == "span" || w == "packet"
	})
}

func isPQKeyExchange(name string) bool {
	a := cryptoscan.Read(name)
	return a.Exchange && (a.Class == cryptoscan.PostQuantum || a.Class == cryptoscan.Hybrid || a.Class == cryptoscan.OtherPQ)
}

func isClassicalKeyExchange(name string) bool {
	a := cryptoscan.Read(name)
	return a.Exchange && a.Class == cryptoscan.Classical
}

// CleanupLoop — fix #7: extended cleanup cutoff from 2 hours to 72 hours.
func (h *HNDLDetector) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.mu.Lock()
			cutoff := time.Now().Add(-72 * time.Hour)
			for ip, p := range h.captures {
				if p.lastSeen.Before(cutoff) {
					delete(h.captures, ip)
				}
			}
			h.mu.Unlock()
		}
	}
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
