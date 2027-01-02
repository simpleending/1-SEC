package supplychain

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const ModuleName = "supply_chain"

// Sentinel checks supplied SBOM findings, package hashes, and CI/CD content.
// It does not generate SBOMs. Signed provenance is verified only when
// provenance_verification is configured.
type Sentinel struct {
	core.InputMonitor
	logger                zerolog.Logger
	bus                   *core.EventBus
	pipeline              *core.AlertPipeline
	cfg                   *core.Config
	ctx                   context.Context
	cancel                context.CancelFunc
	pkgTracker            *PackageTracker
	cicdMonitor           *CICDMonitor
	typosquatDet          *TyposquatDetector
	codeScanner           *DangerousDefaultScanner
	proven                *lru.Cache[string, bool] // hashes that came with their origin
	published, tags, seen *core.ManyWatch
	unprotected           *lru.Cache[string, time.Time] // until when a branch counts as open
	parts                 *lru.Cache[string, newPart]   // what a suspect release newly brought
	provenance            *provenanceVerifier           // nil unless configured
	trustedActions        []string                      // owners whose build actions may move
	reviewed              *lru.Cache[string, bool]      // build files and their weak places, once each
}

func New() *Sentinel { return &Sentinel{} }

func (s *Sentinel) Name() string { return ModuleName }
func (s *Sentinel) Description() string {
	return "Supplied SBOM finding analysis, reported package hash comparison, typosquatting/dependency-confusion indicators, CI/CD content checks, and missing signature/provenance metadata alerts"
}
func (s *Sentinel) EventTypes() []string {
	return []string{
		"package_install", "dependency_add", "package_update",
		"build_artifact", "artifact_deploy",
		"cicd_event", "pipeline_run", "pipeline_config_change",
		"sbom_scan",
	}
}

func (s *Sentinel) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	if err := s.ConfigureInventory(cfg.GetModuleSettings(ModuleName), "build_expectations", "artifact_digest", "source_revision", "workflow_id", "issuer"); err != nil {
		return err
	}
	provenance, err := newProvenanceVerifier(cfg.GetModuleSettings(ModuleName))
	if err != nil {
		return err
	}
	users, err := core.TextListSetting(cfg.GetModuleSettings(ModuleName), "pipeline_users")
	if err != nil {
		return err
	}
	trusted, err := core.TextListSetting(cfg.GetModuleSettings(ModuleName), "trusted_action_owners")
	if err != nil {
		return err
	}
	for _, owner := range trusted {
		if !actionOwner.MatchString(owner) {
			return fmt.Errorf("trusted_action_owners: %q is not a GitHub owner name", truncate(owner, 60))
		}
	}
	s.trustedActions = trusted
	s.provenance = provenance
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.bus = bus
	s.pipeline = pipeline
	s.cfg = cfg
	s.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	s.pkgTracker = NewPackageTracker()
	s.cicdMonitor = NewCICDMonitor()
	for _, user := range users {
		s.cicdMonitor.authorizedUsers[user] = true
	}
	s.typosquatDet = NewTyposquatDetector()
	s.codeScanner = NewDangerousDefaultScanner()
	s.proven, _ = lru.New[string, bool](20000)
	s.published = core.NewManyWatch(manyReleases, 10*time.Minute, true)
	s.tags = core.NewManyWatch(manyReleases, 10*time.Minute, false)
	s.seen = core.NewManyWatch(1, time.Hour, false)
	s.unprotected, _ = lru.New[string, time.Time](4096)
	s.parts, _ = lru.New[string, newPart](4096)
	s.reviewed, _ = lru.New[string, bool](4096)

	s.logger.Info().Msg("supply chain sentinel started")
	return nil
}

func (s *Sentinel) Stop() error {
	if s.cancel != nil {
		s.cancel()
	}
	return nil
}

func (s *Sentinel) HandleEvent(event *core.SecurityEvent) error {
	switch event.Type {
	case "package_install", "dependency_add", "package_update":
		s.handlePackageEvent(event)
	case "build_artifact", "artifact_deploy":
		state := core.ReportedFields(event, "artifact_name", "signature", "provenance", "artifact_digest", "source_revision", "workflow_id", "issuer")
		switch policyResult(event) {
		case "passed":
		case "failed":
			state = core.InputUnavailable
		case "":
			state = core.InputMissing
		default:
			state = core.InputUnavailable
		}
		if s.provenance != nil && !s.verifyProvenance(event) {
			state = core.InputUnavailable // a reported pass cannot replace the local check
		}
		if s.RecordInventory(event, "artifact_name", state) {
			observed := *event
			observed.ObservationOnly = true
			s.raiseAlert(&observed, core.SeverityHigh, "Reported Build Differs From Release Policy", "Compare the artifact digest, source revision, workflow and issuer with the approved release. Verify provenance independently before rollout.", "build_inventory_difference")
		}
		s.handleArtifactEvent(event)
	case "cicd_event", "pipeline_run", "pipeline_config_change":
		s.handleCICDEvent(event)
	case "sbom_scan":
		s.handleSBOMEvent(event)
	}
	return nil
}

func (s *Sentinel) handlePackageEvent(event *core.SecurityEvent) {
	pkgName := getStringDetail(event, "package_name")
	pkgVersion := getStringDetail(event, "version")
	registry := getStringDetail(event, "registry")
	hash := getStringDetail(event, "hash")
	expectedHash := getStringDetail(event, "expected_hash")

	if pkgName == "" {
		return
	}

	// Typosquatting detection
	if suspect := s.typosquatDet.Check(pkgName, registry); suspect != "" {
		s.raiseAlert(event, core.SeverityHigh,
			"Typosquatting Suspected",
			fmt.Sprintf("Package %q in %s looks like a typosquat of popular package %q. Verify before installing.",
				pkgName, registry, suspect),
			"typosquat")
	}

	// Package integrity check
	if hash != "" && expectedHash != "" && hash != expectedHash {
		s.raiseAlert(event, core.SeverityCritical,
			"Package Integrity Violation",
			fmt.Sprintf("Package %s@%s hash mismatch. Expected: %s, Got: %s. Possible supply chain compromise.",
				pkgName, pkgVersion, truncate(expectedHash, 16), truncate(hash, 16)),
			"integrity_violation")
	}

	// Dependency confusion: private package name appearing in public registry
	if scope := getStringDetail(event, "scope"); ownScope.MatchString(scope) && publicRegistry.MatchString(registry) {
		s.raiseAlert(event, core.SeverityCritical,
			"Dependency Confusion Attack",
			fmt.Sprintf("Private package %q resolved from public registry %s. This is a dependency confusion attack vector.",
				pkgName, registry),
			"dependency_confusion")
	}

	if !s.checkRelease(event, pkgName, pkgVersion, registry) && !s.checkSendingRelease(event, pkgName, pkgVersion, registry) && inflated(pkgVersion) && publicRegistry.MatchString(registry) && !ownScope.MatchString(getStringDetail(event, "scope")) {
		s.raiseAlert(event, core.SeverityMedium,
			"Package With An Inflated Version",
			fmt.Sprintf("Package %q came from %s in version %s. Nobody counts that far. Attackers use such numbers so that their public package is chosen before your own of the same name. Check where it should come from. MITRE ATT&CK T1195.001.", pkgName, registry, pkgVersion),
			"dependency_confusion")
	}
	s.checkPublishing(event)
	s.checkNewParts(event, pkgName, pkgVersion, registry)
	s.checkStartupHook(event, pkgName+"@"+pkgVersion)

	// Track the package
	s.pkgTracker.Record(pkgName, pkgVersion, registry, hash)

	// A release advisory is not a package-wide verdict or proof the code ran.
	if release, advisory := reportedReleaseAdvisory(event.Details); advisory != "" {
		s.raiseAlert(event, core.SeverityHigh, "Reported Package Release Matches Malware Advisory",
			fmt.Sprintf("The %s event reports %s@%s (%s), listed in %s. Confirm installation and where this artifact was used.", event.Type, release.name, release.version, release.registry, advisory),
			"malicious_package_release")
	}

	// Check for known malicious packages
	if s.pkgTracker.IsKnownMalicious(pkgName) {
		s.raiseAlert(event, core.SeverityCritical,
			"Known Malicious Package",
			fmt.Sprintf("Package %s@%s is flagged as malicious. Remove immediately.", pkgName, pkgVersion),
			"malicious_package")
	}

	buildLog := getStringDetail(event, "build_log")
	packageContext := strings.Join([]string{
		"postinstall: " + getStringDetail(event, "install_script"),
		"preinstall: " + getStringDetail(event, "preinstall_script"),
		"postinstall: " + getStringDetail(event, "postinstall_script"),
		getStringDetail(event, "package_json"),
		addedLines(getStringDetail(event, "diff")),
		event.Summary,
	}, "\n")
	// The build log is left out: it shows how the project publishes itself.
	code := packageContext + "\n" + strings.Join([]string{
		getStringDetail(event, "code_snippet"),
		getStringDetail(event, "artifact_content"),
		getStringDetail(event, "artifact_preview"),
	}, "\n")
	packageContext += "\n" + buildLog
	for _, sign := range packageSigns {
		if sign.pattern.MatchString(code) && (sign.and == nil || sign.and.MatchString(code)) {
			s.raiseAlert(event, core.SeverityCritical,
				"Package Contains Hostile Code",
				fmt.Sprintf("Package %s@%s %s. Remove it, replace every key this computer could read, and use an older version. MITRE ATT&CK T1195.002.", pkgName, pkgVersion, sign.meaning),
				"hostile_package_code")
			break
		}
	}
	if walletHook.MatchString(code) || walletSwap.MatchString(code) {
		s.raiseAlert(event, core.SeverityCritical,
			"Package Changes Crypto Payments",
			fmt.Sprintf("Package %s@%s replaces the function that web pages use to talk to a crypto wallet. Taken-over packages do this to change where the money goes. Go back to the last good version. MITRE ATT&CK T1195.002.", pkgName, pkgVersion),
			"malicious_package_release")
	}
	if result := s.cicdMonitor.AnalyzeContent(packageContext); result.MaliciousInstallHook {
		s.raiseAlert(event, core.SeverityCritical,
			"Malicious Install Hook Detected",
			fmt.Sprintf("Package %s@%s contains a suspicious preinstall/postinstall script or build log pattern that can fetch and execute remote payloads.",
				pkgName, pkgVersion),
			"malicious_build_artifact")
	}
}

func (s *Sentinel) handleArtifactEvent(event *core.SecurityEvent) {
	artifactName := getStringDetail(event, "artifact_name")
	signature := getStringDetail(event, "signature")
	provenance := getStringDetail(event, "provenance")

	if artifactName == "" {
		return
	}

	// A trusted verifier can report that an attestation failed its build-identity
	// policy even when signature and provenance metadata are both present.
	// Missing, unknown and unevaluated results are not verification failures.
	if policyResult(event) == "failed" {
		s.raiseAlert(event, core.SeverityHigh, "Reported Artifact Provenance Policy Failure",
			fmt.Sprintf("The event source reported that artifact %s failed its provenance policy. Inspect the verifier result and expected build identity.", artifactName),
			"artifact_provenance_policy_failed")
	}
	s.checkHash(event, "Artifact "+artifactName)
	s.checkStartupHook(event, artifactName)
	// Check for unsigned artifacts
	if signature == "" || badSign.MatchString(signature) {
		s.raiseAlert(event, core.SeverityHigh,
			"Artifact Signature Evidence Missing",
			fmt.Sprintf("No signature was reported for artifact %s. Verify the build record and expected signer before rollout.", artifactName),
			"unsigned_artifact")
	}

	// Check for missing provenance
	hash := strings.ToLower(getStringDetail(event, "hash"))
	if provenance != "" && hash != "" {
		s.proven.Add(hash, true)
	}
	// The same file may have come with its origin when it was built.
	if provenance == "" && !s.proven.Contains(hash) {
		severity := core.SeverityMedium
		expected := strings.ToLower(getStringDetail(event, "expected_hash"))
		if policyResult(event) == "passed" {
			severity = core.SeverityLow // somebody checked it, but not here
		}
		// A good signature and the very file that was expected, as in a rollback.
		if validSign.MatchString(signature) && expected != "" && strings.TrimPrefix(hash, "sha256:") == strings.TrimPrefix(expected, "sha256:") {
			severity = core.SeverityLow
		}
		s.raiseAlert(event, severity,
			"Missing Artifact Provenance",
			fmt.Sprintf("No provenance was reported for artifact %s. Verify its origin independently.", artifactName),
			"missing_provenance")
	}

	for _, finding := range s.codeScanner.Scan(strings.Join([]string{
		getStringDetail(event, "artifact_preview"),
		getStringDetail(event, "artifact_content"),
		getStringDetail(event, "code_snippet"),
		getStringDetail(event, "build_log"),
		event.Summary,
	}, "\n")) {
		s.raiseAlert(event, finding.Severity, finding.Title,
			fmt.Sprintf("Artifact %s contains insecure implementation guidance: %s", artifactName, finding.Description),
			finding.AlertType)
	}
}

func (s *Sentinel) handleCICDEvent(event *core.SecurityEvent) {
	action := getStringDetail(event, "action")
	pipelineName := getStringDetail(event, "pipeline_name")
	user := getStringDetail(event, "user")
	pipelineContext := strings.Join([]string{
		action,
		getStringDetail(event, "pipeline_config"),
		getStringDetail(event, "script"),
		getStringDetail(event, "diff"),
		getStringDetail(event, "build_log"),
		event.Summary,
	}, "\n")

	carried := []string{getStringDetail(event, "pipeline_config"), getStringDetail(event, "script"), addedLines(getStringDetail(event, "diff"))}
	if runnerAdded.MatchString(strings.ReplaceAll(action, "_", " ")) {
		carried = append(carried, getStringDetail(event, "build_log")) // the name of the new runner
	}
	s.checkCarriers(event, pipelineName, strings.Join(carried, "\n"))
	s.checkProtection(event, pipelineName, action)
	s.checkBuildLog(event, pipelineName, action)
	if action == "" && strings.TrimSpace(pipelineContext) == "" {
		return
	}

	if config := getStringDetail(event, "pipeline_config"); config != "" {
		s.checkWorkflow(event, pipelineName, config)
		s.checkWorkflowRights(event, pipelineName, config)
	} else {
		s.checkWorkflow(event, pipelineName, plainLines(getStringDetail(event, "diff")))
	}
	s.checkTags(event)
	s.checkHash(event, "Build step "+cmp.Or(action, pipelineName))
	result := s.cicdMonitor.Analyze(action, pipelineName, user, event.SourceIP)
	contentResult := s.cicdMonitor.AnalyzeContent(pipelineContext)

	if result.UnauthorizedChange {
		s.raiseAlert(event, core.SeverityCritical,
			"Unauthorized CI/CD Pipeline Change",
			fmt.Sprintf("User %s started or changed pipeline %q from IP %s and is not in pipeline_users.",
				user, pipelineName, event.SourceIP),
			"unauthorized_cicd_change")
	}

	if contentResult.MaliciousInstallHook {
		s.raiseAlert(event, core.SeverityCritical,
			"Malicious CI/CD Install Hook Detected",
			fmt.Sprintf("Pipeline %q contains an obfuscated preinstall/postinstall execution chain capable of downloading and running remote code.",
				pipelineName),
			"malicious_build_artifact")
	} else if result.SuspiciousStep || contentResult.SuspiciousStep {
		s.raiseAlert(event, core.SeverityHigh,
			"Suspicious CI/CD Step Detected",
			fmt.Sprintf("Pipeline %q contains suspicious step: %s", pipelineName, action),
			"suspicious_cicd_step")
	}

	if result.SecretExposure || contentResult.SecretExposure || hiddenSecrets.MatchString(pipelineContext) || secretInLog.MatchString(getStringDetail(event, "build_log")) || twiceEncoded(getStringDetail(event, "build_log")) {
		s.raiseAlert(event, core.SeverityCritical,
			"Secret Exposure in CI/CD",
			fmt.Sprintf("Pipeline %q may be exposing secrets in logs or artifacts.", pipelineName),
			"cicd_secret_exposure")
	}

	for _, finding := range s.codeScanner.Scan(pipelineContext) {
		s.raiseAlert(event, finding.Severity, finding.Title,
			fmt.Sprintf("Pipeline %q contains insecure code or config defaults: %s", pipelineName, finding.Description),
			finding.AlertType)
	}
}

func (s *Sentinel) handleSBOMEvent(event *core.SecurityEvent) {
	criticalCount := getIntDetail(event, "critical_count")
	highCount := getIntDetail(event, "high_count")

	if criticalCount > 0 {
		severity, why := core.SeverityMedium, " Medium: the report does not say that any of them is being exploited or that this software runs. Plan the updates, and check where it is used."
		switch {
		case knownExploited(event):
			severity, why = core.SeverityCritical, " At least one is reported as exploited now. Update at once."
		case beingRun(event):
			severity, why = core.SeverityHigh, " The report says that this software runs or is being deployed."
		}
		s.raiseAlert(event, severity,
			"Critical Vulnerabilities in Dependencies",
			sbomCountDescription(event)+why,
			"sbom_critical_vulns")
	} else if highCount > 0 {
		severity := core.SeverityHigh
		report := getStringDetail(event, "build_log") + "\n" + event.Summary
		critical, known := core.InputCount(event, "critical_count")
		few := known && critical == 0 && highCount <= 5 && !exploited.MatchString(report+"\n"+getStringDetail(event, "findings"))
		if few || noneExploited.MatchString(report) {
			severity = core.SeverityLow // a plan for the next weeks, not an alarm
		}
		s.raiseAlert(event, severity,
			"High Vulnerabilities in Dependencies",
			sbomCountDescription(event),
			"sbom_high_vulns")
	}
}

// sbomCountDescription describes supplied counts only. An absent or invalid
// count is unknown, not zero; a contradictory report is not repaired locally.
func sbomCountDescription(event *core.SecurityEvent) string {
	critical, cOK := core.InputCount(event, "critical_count")
	high, hOK := core.InputCount(event, "high_count")
	total, tOK := core.InputCount(event, "vulnerability_count")
	label := func(value int64, ok bool) string {
		if !ok {
			return "unknown"
		}
		return strconv.FormatInt(value, 10)
	}
	msg := fmt.Sprintf("Supplied SBOM counts: critical %s; high %s; total %s.", label(critical, cOK), label(high, hOK), label(total, tOK))
	if tOK && ((cOK && critical > total) || (hOK && high > total)) {
		msg += " A severity count exceeds the reported total."
	}
	return msg
}

func (s *Sentinel) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	// A reported verdict or package coordinate is not an enforcement grant.
	// Mark the derived event before both publication and alert construction.
	switch alertType {
	case "artifact_provenance_policy_failed", "malicious_package_release", "unsigned_artifact", "missing_provenance",
		"provenance_signature_invalid", "provenance_policy_mismatch", "provenance_unverifiable":
		newEvent.ObservationOnly = true
	}
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID

	if s.bus != nil {
		_ = s.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent, title, description)
	alert.Mitigations = getSupplyChainMitigations(alertType)
	if s.pipeline != nil {
		s.pipeline.Process(alert)
	}
}

// PackageTracker tracks installed packages and known malicious ones.
type PackageTracker struct {
	mu        sync.RWMutex
	packages  map[string]*PackageRecord
	malicious map[string]bool
}

type DangerousDefaultScanner struct {
	patterns []DangerousDefaultPattern
}

type DangerousDefaultPattern struct {
	Title       string
	Description string
	Severity    core.Severity
	AlertType   string
	Regex       *regexp.Regexp
}

func NewDangerousDefaultScanner() *DangerousDefaultScanner {
	return &DangerousDefaultScanner{
		patterns: []DangerousDefaultPattern{
			{
				Title:       "TLS Verification Disabled in Generated Code",
				Description: "code disables certificate validation or hostname verification, which turns HTTPS into plaintext-with-extra-steps",
				Severity:    core.SeverityCritical,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)(insecureskipverify\s*:\s*true|verify\s*=\s*false|rejectunauthorized\s*:\s*false|curl\s+-k\b|ssl\._create_unverified_context)`),
			},
			{
				Title:       "Hardcoded Default Credential in Artifact",
				Description: "artifact includes a static password, token, or bootstrap secret that AI assistants frequently emit as a placeholder and teams forget to rotate",
				Severity:    core.SeverityHigh,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)((password|passwd|token|api[_-]?key|secret)\s*[:=]\s*["'](?:admin|changeme|password|secret|test123|default|root)["'])`),
			},
			{
				Title:       "Weak Cryptographic Default in Artifact",
				Description: "artifact relies on legacy or collision-prone cryptography that should never be used as a default implementation",
				Severity:    core.SeverityHigh,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)(hashlib\.md5|md5\s*\(|sha1\s*\(|createHash\(["']md5["']\)|createHash\(["']sha1["']\)|cipher\.getinstance\(["'](?:des|rc4)["'])`),
			},
			{
				Title:       "Legacy TLS Version Default in Artifact",
				Description: "artifact pins TLSv1.0/TLSv1.1 or similarly deprecated protocol defaults that modern deployments should reject",
				Severity:    core.SeverityHigh,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)(tlsv1[\._](?:0|1)|sslcontext\.getinstance\(["']tlsv1\.[01]["']\)|securityprotocoltype\.(?:tls|tls11)\b)`),
			},
			{
				Title:       "Zeroed Key Material Placeholder",
				Description: "artifact includes all-zero or trivially initialized key bytes that often originate from generated placeholder crypto examples",
				Severity:    core.SeverityHigh,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)(new\s+byte\s*\[\s*\]\s*\{\s*0\s*(?:,\s*0\s*){7,}\}|bytes?\(\s*\[\s*0\s*(?:,\s*0\s*){7,}\])`),
			},
			{
				Title:       "Permissive CORS With Credentials",
				Description: "artifact combines wildcard origins with credentialed requests, a common insecure default in generated backend examples",
				Severity:    core.SeverityHigh,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?is)(access-control-allow-origin\s*[:=]\s*["']\*["'].*access-control-allow-credentials\s*[:=]\s*["']?true|allowcredentials\s*[:=]\s*true.*alloworigin[s]?\s*[:=]\s*["']\*["'])`),
			},
			{
				Title:       "Live Token Embedded in Artifact",
				Description: "artifact contains a real-looking provider token, suggesting generated sample code leaked production-style credentials directly into source or build output",
				Severity:    core.SeverityCritical,
				AlertType:   "dangerous_code_default",
				Regex:       regexp.MustCompile(`(?i)(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{40,}|xox[baprs]-[0-9A-Za-z-]{20,})`),
			},
		},
	}
}

func (s *DangerousDefaultScanner) Scan(content string) []DangerousDefaultPattern {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	var findings []DangerousDefaultPattern
	content, _ = core.ScanText(content, core.LongText)
	text := core.NewRuleText(content)
	for _, pattern := range s.patterns {
		if text.Match(pattern.Regex) {
			findings = append(findings, pattern)
		}
	}
	return findings
}

type PackageRecord struct {
	Name      string
	Version   string
	Registry  string
	Hash      string
	FirstSeen time.Time
}

func NewPackageTracker() *PackageTracker {
	pt := &PackageTracker{
		packages:  make(map[string]*PackageRecord),
		malicious: make(map[string]bool),
	}
	// Seed with known malicious package patterns
	knownMalicious := []string{
		"event-stream-malicious", "flatmap-stream",
		"ua-parser-js-malicious", "coa-malicious",
		"colors-malicious", "faker-malicious",
		"peacenotwar", "node-ipc-malicious",
	}
	for _, pkg := range knownMalicious {
		pt.malicious[pkg] = true
	}
	return pt
}

func (pt *PackageTracker) Record(name, version, registry, hash string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	key := registry + ":" + name
	pt.packages[key] = &PackageRecord{
		Name: name, Version: version, Registry: registry,
		Hash: hash, FirstSeen: time.Now(),
	}
}

// Coordinates are exact affected releases, not names to blacklist in all registries.
type releaseCoordinate struct{ registry, name, version string }

var reportedReleaseAdvisories = map[releaseCoordinate]string{
	{"npm", "skillguard-scan", "0.1.0"}:                "GHSA-2xc7-2gwg-3vc8",
	{"npm", "skillguard-scan", "0.1.1"}:                "GHSA-2xc7-2gwg-3vc8",
	{"npm", "@qamarlynx/agent-skill-scanner", "0.1.0"}: "GHSA-5vr5-g5c4-fjhx",
	{"npm", "@qamarlynx/agent-skill-scanner", "0.1.1"}: "GHSA-5vr5-g5c4-fjhx",
	{"pypi", "agent-framework", "1.26.1"}:              "PYSEC-2026-4388",
	{"pypi", "agent-framework", "1.26.2"}:              "PYSEC-2026-4388",
	// Exact PyPI releases confirmed in LiteLLM's 2026-03-24 disclosure.
	{"pypi", "litellm", "1.82.7"}: "GHSA-92x9-889m-jgmw",
	{"pypi", "litellm", "1.82.8"}: "GHSA-92x9-889m-jgmw",
}

// ReportedMaliciousRelease gives the advisory of a hostile release that this
// program knows without any fetched data. ecosystem is "npm" or "pypi".
func ReportedMaliciousRelease(ecosystem, name, version string) string {
	_, advisory := reportedReleaseAdvisory(map[string]any{"registry": ecosystem, "package_name": name, "version": version})
	return advisory
}

var pypiNameSeparators = regexp.MustCompile(`[-_.]+`)

func reportedReleaseAdvisory(details map[string]any) (releaseCoordinate, string) {
	// Array joining is useful for scripts, not for package identity.
	registry, _ := details["registry"].(string)
	name, _ := details["package_name"].(string)
	version, _ := details["version"].(string)
	if name == "" || version == "" || len(registry) > 256 || len(name) > 256 || len(version) > 128 {
		return releaseCoordinate{}, ""
	}
	registry = strings.TrimSuffix(registry, "/")
	switch {
	case strings.EqualFold(registry, "npm"), registry == "https://registry.npmjs.org":
		registry = "npm"
	case strings.EqualFold(registry, "pypi"), registry == "https://pypi.org/simple":
		registry = "pypi"
		// PyPA name normalization is ASCII-only, not Unicode case folding.
		if strings.ContainsFunc(name, func(r rune) bool { return r > 127 }) {
			return releaseCoordinate{}, ""
		}
		name = pypiNameSeparators.ReplaceAllString(strings.ToLower(name), "-")
	default:
		return releaseCoordinate{}, "" // A private registry or "public" is not a known ecosystem.
	}
	release := releaseCoordinate{registry, name, version}
	return release, reportedReleaseAdvisories[release]
}

func (pt *PackageTracker) IsKnownMalicious(name string) bool {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return pt.malicious[strings.ToLower(name)]
}

// CICDMonitor analyzes CI/CD pipeline events for security issues.
type CICDMonitor struct {
	mu              sync.RWMutex
	authorizedUsers map[string]bool
	installHookRX   *regexp.Regexp
	suspiciousSteps *regexp.Regexp
	secretPatterns  *regexp.Regexp
}

type CICDResult struct {
	UnauthorizedChange   bool
	MaliciousInstallHook bool
	SuspiciousStep       bool
	SecretExposure       bool
}

func NewCICDMonitor() *CICDMonitor {
	return &CICDMonitor{
		authorizedUsers: make(map[string]bool),
		installHookRX:   regexp.MustCompile(`(?i)(preinstall|postinstall).*?(curl|wget|base64|eval).*?(\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(ba|da|z|k)?sh|\.sh)`),
		suspiciousSteps: regexp.MustCompile(`(?i)((curl|wget)\s+.*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(ba|da|z|k)?sh\b|eval\s*\(|base64\s+-d|nc\s+-[elp]|reverse.?shell|crypto.?min)`),
		secretPatterns:  regexp.MustCompile(`(?i)(echo\s+\$\{?[A-Z_]*SECRET|echo\s+\$\{?[A-Z_]*TOKEN|echo\s+\$\{?[A-Z_]*PASSWORD|echo\s+\$\{?[A-Z_]*KEY|printenv|env\s*$|set\s*$|\benv\s*\|[^\n]*\b(curl|wget|nc|base64)\b|toJSON\(\s*secrets\s*\))`),
	}
}

func (cm *CICDMonitor) Analyze(action, pipeline, user, ip string) CICDResult {
	result := cm.analyzeContent(action)

	cm.mu.RLock()
	if user != "" && len(cm.authorizedUsers) > 0 && !cm.authorizedUsers[user] {
		result.UnauthorizedChange = true
	}
	cm.mu.RUnlock()

	return result
}

func (cm *CICDMonitor) AnalyzeContent(content string) CICDResult {
	return cm.analyzeContent(content)
}

func (cm *CICDMonitor) analyzeContent(content string) CICDResult {
	result := CICDResult{}
	text := core.NewRuleText(content) // build logs are long, so look for the words first
	if text.Match(cm.suspiciousSteps) || runsDownload(content) {
		result.SuspiciousStep = true
	}
	if text.Match(cm.installHookRX) {
		result.MaliciousInstallHook = true
	}
	if text.Match(cm.secretPatterns) {
		result.SecretExposure = true
	}
	return result
}

// TyposquatDetector detects potential typosquatting attacks on package names.
type TyposquatDetector struct {
	popularPackages map[string][]string // registry -> list of popular package names
}

func NewTyposquatDetector() *TyposquatDetector {
	return &TyposquatDetector{
		popularPackages: map[string][]string{
			"npm": {
				"lodash", "express", "react", "axios", "moment",
				"webpack", "typescript", "next", "vue", "angular",
				"jquery", "chalk", "commander", "debug", "request",
				"dotenv", "cors", "uuid", "jsonwebtoken", "bcrypt",
				"mongoose", "sequelize", "prisma", "socket.io",
				"react-dom", "tailwindcss", "vite", "eslint", "prettier",
				"jest", "zod", "rxjs", "dayjs", "date-fns",
				"nanoid", "node-fetch", "undici", "esbuild", "tslib",
				"yaml", "cross-env", "rimraf", "postcss", "autoprefixer",
				"@types/node", "@types/react", "@types/react-dom", "pnpm", "npm",
				"react-router-dom", "redux", "zustand", "tanstack-query", "tanstack-table",
				"tanstack-router", "tanstack-virtual", "tanstack-form", "tanstack-ranger",
				"framer-motion", "styled-components", "emotion", "mui", "mantine",
				"shadcn-ui", "radix-ui", "headlessui", "heroicons", "lucide-react",
				"react-query", "swr", "apollo-client", "urql", "graphql",
				"graphql-request", "dataloader", "type-graphql", "nexus", "pothos",
				"trpc", "zodios", "ts-rest", "openapi-typescript", "swagger-ui",
				"express-validator", "joi", "yup", "superstruct", "runtypes",
				"io-ts", "class-validator", "class-transformer", "reflect-metadata", "tsyringe",
				"inversify", "awilix", "bottlejs", "di-lib", "type-di",
				"nodemon", "ts-node", "tsx", "vite-node", "esbuild-register",
				"babel-loader", "ts-loader", "swc-loader", "thread-loader", "cache-loader",
				"html-webpack-plugin", "mini-css-extract-plugin", "terser-webpack-plugin", "css-minimizer-webpack-plugin", "image-minimizer-webpack-plugin",
				"copy-webpack-plugin", "clean-webpack-plugin", "webpack-bundle-analyzer", "speed-measure-webpack-plugin", "webpackbar",
				"rollup", "rollup-plugin-dts", "rollup-plugin-esbuild", "rollup-plugin-typescript2", "rollup-plugin-postcss",
				"parcel", "turbo", "nx", "lerna", "changesets",
				"husky", "lint-staged", "commitlint", "semantic-release", "standard-version",
				"release-it", "np", "gh-pages", "netlify-cli", "vercel",
				"aws-sdk", "azure-sdk", "google-cloud", "firebase", "supabase",
				"prisma-client", "drizzle-orm", "kysely", "typeorm", "sequelize-typescript",
				"knex", "objection", "bookshelf", "waterline", "shelf",
				"mongodb", "mongoose", "monk", "mongojs", "connect-mongo",
				"ioredis", "redis", "bull", "bullmq", "bee-queue",
				"agenda", "node-cron", "cron", "node-schedule", "bree",
				"puppeteer", "playwright", "cypress", "selenium-webdriver", "webdriverio",
				"jest", "vitest", "mocha", "chai", "sinon",
				"ava", "tap", "tape", "qunit", "jasmine",
				"cucumber", "gherkin", "codeceptjs", "nightwatch", "testcafe",
				"nyc", "c8", "istanbul", "codecov", "coveralls",
				"husky", "lint-staged", "eslint", "prettier", "stylelint",
				"commitizen", "cz-conventional-changelog", "standard-version", "semantic-release", "release-it",
				"np", "gh-pages", "netlify-cli", "vercel", "serverless",
				"terraform-cdk", "cdktf", "pulumi", "aws-cdk", "cdk8s",
				"cdktf-cli", "serverless-offline", "serverless-webpack", "serverless-esbuild", "serverless-prune-plugin",
				"winston", "pino", "bunyan", "log4js", "consola",
				"debug", "ndb", "iron-node", "node-inspector", "clinic",
				"0x", "clinic-doctor", "clinic-flame", "clinic-bubbleprof", "autocannon",
				"artillery", "k6", "loadtest", "ab", "siege",
				"nodemailer", "sendgrid", "mailgun-js", "aws-ses", "postmark",
				"twilio", "stripe", "braintree", "paypal-rest-sdk", "square",
				"plaid", " Dwolla", "adyen", "checkout-sdk", "razorpay",
				"sharp", "imagemagick", "gm", "jimp", "canvas",
				"fabric", "konva", "pixi.js", "three", "babylonjs",
				"d3", "chart.js", "echarts", "recharts", "victory",
				"plotly.js", "apexcharts", "highcharts", "fusioncharts", "amcharts",
				"pdfkit", "puppeteer-pdf", "html-pdf", "wkhtmltopdf", "jsPDF",
				"xlsx", "csv-parse", "csv-stringify", "fast-csv", "papaparse",
				"multer", "formidable", "busboy", "express-fileupload", "connect-busboy",
				"sharp", "ffmpeg-static", "fluent-ffmpeg", "wavefile", "tone",
			},
			"pypi": {
				"requests", "numpy", "pandas", "flask", "django",
				"boto3", "tensorflow", "torch", "scikit-learn", "pillow",
				"matplotlib", "sqlalchemy", "celery", "fastapi", "pydantic",
				"cryptography", "paramiko", "beautifulsoup4", "selenium",
				"urllib3", "jinja2", "pyyaml", "pytest", "setuptools",
				"wheel", "pip", "click", "aiohttp", "starlette",
				"uvicorn", "redis", "psycopg2", "psycopg", "mysqlclient",
				"transformers", "openai", "anthropic", "httpx", "orjson",
				"django-rest-framework", "flask-restful", "fastapi-users", "tortoise-orm", "ormar",
				"peewee", "pony", "sqlmodel", "encode-databases", "asyncpg",
				"aiomysql", "aiosqlite", "trio", "anyio", "sniffio",
				"gevent", "eventlet", "greenlet", "twisted", "tornado",
				"sanic", "quart", "falcon", "hug", "apistar",
				"bottle", "cherrypy", "web2py", "pyramid", "zope",
				"plone", "django-cms", "wagtail", "mezzanine", "feincms",
				"graphene", "ariadne", "strawberry-graphql", "tartiflette", "graphql-core",
				"pydantic-settings", "python-dotenv", "dynaconf", "confuse", "configobj",
				"hydra-core", "omegaconf", "dacite", "marshmallow", "cerberus",
				"voluptuous", "schema", "traitlets", "attrs", "dataclasses",
				"pydantic-extra-types", "pydantic-ai", "langchain", "llama-index", "haystack",
				"chromadb", "weaviate-client", "qdrant-client", "pinecone-client", "milvus",
				"faiss-cpu", "annoy", "hnswlib", "scann", "nmslib",
				"sentence-transformers", "spacy", "nltk", "textblob", "gensim",
				"stanza", "transformers", "tokenizers", "datasets", "accelerate",
				"diffusers", "peft", "trl", "bitsandbytes", "auto-gptq",
				"vllm", "text-generation-inference", "mlflow", "wandb", "tensorboard",
				"optuna", "ray", "dask", "modin", "polars",
				"pyarrow", "duckdb", "sqlite3", "sqlalchemy", "alembic",
				"mypy", "black", "isort", "flake8", "pylint",
				"bandit", "safety", "pip-audit", "semgrep", "codeql",
				"pre-commit", "tox", "nox", "invoke", "fabric",
				"ansible", "salt", "puppet", "chef", "terraform-python",
				"pulumi-python", "cdk8s-python", "aws-cdk-lib", "cdktf-python", "serverless-python",
				"boto3", "botocore", "awscli", "azure-cli", "google-cloud-sdk",
				"kubernetes", "helm", "openshift", "docker", "podman",
				"fabric", "invoke", "paramiko", "pexpect", "ptyprocess",
				"scrapy", "splash", "playwright-python", "selenium-wire", "requests-html",
				"httpx", "aiohttp", "trio", "anyio", "asks",
				"urllib3", "chardet", "charset-normalizer", "idna", "certifi",
				"cryptography", "pyopenssl", "pynacl", "bcrypt", "argon2-cffi",
				"passlib", "hashlib", "hmac", "secrets", "uuid",
				"jsonschema", "cerberus", "voluptuous", "schema", "trafaret",
				"pydantic", "marshmallow", "dataclasses-json", "cattrs", "apispec",
				"flasgger", "drf-yasg", "fastapi-versioning", "starlette-context", "asgiref",
				"uvloop", "watchgod", "watchfiles", "python-multipart", "python-jose",
				"passlib", "python-jwt", "pyjwt", "authlib", "oauthlib",
				"requests-oauthlib", "flask-oauthlib", "django-oauth-toolkit", "fastapi-oauth2", "social-auth-core",
				"pillow", "opencv-python", "imageio", "scikit-image", "mahotas",
				"pytesseract", "easyocr", "keras-ocr", "paddleocr", "mmocr",
				"moviepy", "imageio-ffmpeg", "pydub", "librosa", "soundfile",
				"audioread", "resampy", "madmom", "essentia", "aubio",
				"pandas", "numpy", "scipy", "statsmodels", "sympy",
				"networkx", "igraph", "graph-tool", "pygraphistry", "snap",
				"plotly", "bokeh", "altair", "seaborn", "holoviews",
				"panel", "datashader", "geoviews", "cartopy", "geopandas",
				"shapely", "fiona", "rasterio", "xarray", "netcdf4",
				"h5py", "tables", "zarr", "dask", "modin",
				"ray", "polars", "pyarrow", "duckdb", "sqlalchemy",
			},
			"public": {
				"lodash", "express", "react", "requests", "numpy",
				"pandas", "flask", "django", "axios", "webpack",
				"fastapi", "typescript", "tailwindcss", "urllib3", "pydantic",
				"next", "vue", "angular", "jquery", "chalk",
				"commander", "debug", "dotenv", "cors", "uuid",
				"jsonwebtoken", "bcrypt", "mongoose", "sequelize", "prisma",
				"socket.io", "react-dom", "vite", "eslint", "prettier",
				"jest", "zod", "rxjs", "dayjs", "date-fns",
				"matplotlib", "sqlalchemy", "celery", "cryptography", "paramiko",
				"beautifulsoup4", "urllib3", "jinja2", "pyyaml", "pytest",
				"setuptools", "wheel", "pip", "click", "aiohttp",
				"starlette", "uvicorn", "redis", "psycopg2", "psycopg",
				"mysqlclient", "transformers", "openai", "anthropic", "httpx",
				"orjson", "langchain", "llama-index", "chromadb", "polars",
			},
		},
	}
}

// neighbours are real packages whose names resemble a more popular one.
// Most come from the 5,000 most used packages of PyPI and from lock files of large projects.
var neighbours = func() map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(`preact tslint djongo scapy boto attr torchx nuxt
		babylon commondir css-loader gaxios js-stringify lcov-parse load-esm pn react-dnd react-zdog ts-jest uvu
		anysqlite cchardet dataset django-csp django-cte django-ses djangorestframework dydantic google-cloud-sql grapheme graphemeu httpx2 ipy moocore niquests
		pathlib psycopg-c pyaml pyopengl python-sat tensorboardx tokenize-rt unicorn usort wand watchdog`) {
		out[name] = true
	}
	return out
}()

// ecosystem turns the address of a public registry into its short name.
func ecosystem(registry string) string {
	registry = strings.ToLower(registry)
	switch {
	case strings.Contains(registry, "registry.npmjs.org"), strings.Contains(registry, "registry.yarnpkg.com"):
		return "npm"
	case strings.Contains(registry, "//pypi.org"), strings.Contains(registry, "files.pythonhosted.org"):
		return "pypi"
	}
	return registry
}

// oneSlip reports two names that a typing mistake can turn into each other:
// one letter, two letters in the wrong order, or two letters in a long name.
func oneSlip(a, b string) bool {
	switch levenshtein(a, b) {
	case 1:
		return len(b) >= 5
	case 2:
		if len(b) >= 8 {
			return true
		}
		return swapped(a, b)
	}
	return false
}

// swapped reports two letters in the wrong order.
func swapped(a, b string) bool {
	for i := 0; len(a) == len(b) && i < len(a)-1; i++ {
		if a[i] != b[i] {
			return a[i] == b[i+1] && a[i+1] == b[i]
		}
	}
	return false
}

func (td *TyposquatDetector) Check(pkgName, registry string) string {
	popular, ok := td.popularPackages[ecosystem(registry)]
	if !ok {
		popular = td.popularPackages["public"]
	}

	if len(pkgName) > 214 { // longer than any registry allows
		return ""
	}
	nameLower := strings.ToLower(pkgName)
	if neighbours[nameLower] {
		return ""
	}

	// First pass: exact match — if the package is in our baseline, it's legitimate
	for _, pkg := range popular {
		if nameLower == pkg {
			return "" // exact match, not a typosquat
		}
	}

	// Second pass: typosquat heuristics
	for _, pkg := range popular {
		if oneSlip(nameLower, pkg) {
			return pkg
		}
		// Check for common typosquat patterns
		if strings.ReplaceAll(nameLower, "-", "") == strings.ReplaceAll(pkg, "-", "") && nameLower != pkg {
			return pkg
		}
		if strings.ReplaceAll(nameLower, "_", "-") == pkg || strings.ReplaceAll(nameLower, "-", "_") == pkg {
			return pkg
		}
	}
	return ""
}

// LookAlike gives the well-known package of npm or PyPI that this name can be
// mistaken for, or "". It is stricter than the check of package events: two other
// letters are not enough, because long names often differ by two.
func (td *TyposquatDetector) LookAlike(registry, name string) string {
	known := td.Check(name, registry)
	low := strings.ToLower(name)
	if known == "" || levenshtein(low, known) == 2 && len(low) == len(known) && !swapped(low, known) && strings.ReplaceAll(low, "_", "-") != known {
		return ""
	}
	return known
}

func levenshtein(a, b string) int {
	la, lb := len(a), len(b)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}

	matrix := make([][]int, la+1)
	for i := range matrix {
		matrix[i] = make([]int, lb+1)
		matrix[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		matrix[0][j] = j
	}

	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			matrix[i][j] = min(
				matrix[i-1][j]+1,
				min(matrix[i][j-1]+1, matrix[i-1][j-1]+cost),
			)
		}
	}
	return matrix[la][lb]
}

// HashBytes returns the SHA-256 hex digest of data.
func HashBytes(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	switch values := event.Details[key].(type) {
	case []string:
		return strings.Join(values, "\n")
	case []interface{}:
		var lines []string
		for _, value := range values {
			if text, ok := value.(string); ok {
				lines = append(lines, text)
			}
		}
		return strings.Join(lines, "\n")
	}
	return core.DetailText(event, key)
}

func getIntDetail(event *core.SecurityEvent, key string) int {
	return core.DetailInt(event, key)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}

// getSupplyChainMitigations returns context-specific mitigations based on alert type.
func getSupplyChainMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	switch alertType {
	case "package_worm":
		return []string{
			"Stop publishing: revoke the tokens of the account at the package registry",
			"Remove the new releases, and warn everybody who installed them",
			"Replace every key that the computer or the build could read, then look for new public repositories and build agents that you did not make",
			"Require a second factor for publishing, and publish only from the build system",
		}
	case "release_tags_moved":
		return []string{
			"Stop builds that use this action by its version name",
			"Use the full commit number instead of a version name",
			"Replace every secret that builds could read since the tags moved, and read the build logs for printed secrets",
		}
	case "typosquat":
		return []string{
			"Verify the package name against the official registry listing",
			"Check package download counts, author, and publication date",
			"Use lockfiles and hash pinning to prevent substitution",
			"Implement package name validation in CI/CD pipelines",
		}
	case "package_integrity_violation":
		return []string{
			"Do not install the package — hash mismatch indicates tampering",
			"Verify the package hash against the official registry",
			"Check if the registry has been compromised",
			"Use signed packages and verify signatures before installation",
		}
	case "dependency_confusion":
		return []string{
			"Configure package managers to prioritize private registries",
			"Use scoped packages or namespaces to prevent confusion",
			"Register placeholder packages on public registries for private package names",
			"Implement registry allowlisting in your package manager configuration",
		}
	case "malicious_package_release":
		return []string{
			"Confirm the reported version and registry using lockfiles, install logs and artifact inventory",
			"If installation is confirmed, follow the advisory's recovery and credential-rotation guidance from a clean system",
		}
	case "known_malicious_package", "malicious_package":
		return []string{
			"Remove the package immediately from all environments",
			"Audit systems where the package was installed for compromise indicators",
			"Rotate any credentials that may have been exposed",
			"Report the package to the registry maintainers",
		}
	case "malicious_build_artifact":
		return []string{
			"Block the build output and quarantine the artifact until the install hook is reviewed",
			"Remove preinstall/postinstall hooks that fetch or execute remote code",
			"Pin dependency versions and hashes so install-time drift is visible in CI/CD",
			"Treat obfuscated base64, eval, curl|sh, and wget|bash chains as high-risk by default",
		}
	case "artifact_provenance_policy_failed":
		return []string{
			"Review the trusted verifier's result for this artifact digest",
			"Compare the verified repository, workflow identity and source revision with the expected release policy",
		}
	case "provenance_signature_invalid", "provenance_policy_mismatch", "provenance_unverifiable":
		return []string{
			"Hold the rollout until the artifact has provenance signed by a configured builder key",
			"Compare the artifact's SHA-256, builder and source repository with the approved release",
			"If the builder or repository changed on purpose, update the provenance_verification policy",
		}
	case "unsigned_artifact":
		return []string{
			"Implement artifact signing in your build pipeline (e.g., Sigstore, cosign)",
			"Require signature verification before deployment",
			"Use SLSA framework for build provenance attestation",
		}
	case "missing_provenance":
		return []string{
			"Implement build provenance attestation (SLSA Level 2+)",
			"Use reproducible builds to enable independent verification",
			"Require provenance for all artifacts before deployment",
		}
	case "unauthorized_cicd_change":
		return []string{
			"Require code review and approval for all CI/CD pipeline changes",
			"Implement branch protection rules on pipeline configuration files",
			"Use infrastructure-as-code with version control for pipeline definitions",
			"Monitor and alert on pipeline configuration changes",
		}
	case "suspicious_cicd_step":
		return []string{
			"Review the suspicious pipeline step for malicious intent",
			"Implement allowlists for permitted CI/CD actions and commands",
			"Use hardened, minimal base images for CI/CD runners",
		}
	case "cicd_secret_exposure":
		return []string{
			"Rotate all secrets that may have been exposed",
			"Use secret management tools (Vault, AWS Secrets Manager) instead of env vars",
			"Implement secret scanning in CI/CD logs and artifacts",
			"Mask secrets in CI/CD output and disable debug logging in production",
		}
	case "sbom_critical_vulns", "sbom_high_vulns":
		return []string{
			"Prioritize patching critical and high vulnerabilities",
			"Implement automated dependency updates with security scanning",
			"Use SBOM scanning in CI/CD to block deployments with critical vulns",
			"Monitor vulnerability databases for new disclosures affecting your dependencies",
		}
	case "hostile_package_code":
		return []string{
			"Remove the package and every computer image built with it",
			"Replace all keys and tokens that the computer could read",
			"Pin the last version that you know is good",
		}
	default:
		return []string{
			"Verify package integrity using checksums and signatures",
			"Use a private registry mirror with allow-listing",
			"Implement SBOM scanning in your CI/CD pipeline",
		}
	}
}
