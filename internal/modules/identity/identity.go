package identity

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

const ModuleName = "identity_monitor"

// Monitor is the Identity Fabric Monitor module providing synthetic identity detection,
// privilege escalation monitoring, and service account behavior analysis.
type Monitor struct {
	core.InputMonitor
	logger       zerolog.Logger
	bus          *core.EventBus
	pipeline     *core.AlertPipeline
	cfg          *core.Config
	ctx          context.Context
	cancel       context.CancelFunc
	identityDB   *IdentityDatabase
	privMonitor  *PrivilegeMonitor
	svcAcctMon   *ServiceAccountMonitor
	mutations    *mutationHistory
	failedChecks *failedChecks
	keyboards    *lru.Cache[string, time.Time] // service accounts that a person used
	shared       *lru.Cache[string, time.Time] // alerts about shared mailboxes and files
	hosts        *hostAccounts
	lifecycle    *accountLifecycle // nil unless account_lifecycle is enabled
}

func New() *Monitor { return &Monitor{} }

func (m *Monitor) Name() string { return ModuleName }
func (m *Monitor) EventTypes() []string {
	return []string{
		"user_created", "identity_created", "account_created",
		"user_updated", "account_updated", "profile_updated",
		"email_changed", "account_email_changed",
		"password_changed", "password_reset", "account_recovery",
		"role_change", "privilege_change", "permission_grant",
		"service_account_activity", "api_key_usage",
		"identity_verification", "kyc_check",
		// Used only by the opt-in account tracking.
		"auth_success", "login_success", "session_activity",
	}
}
func (m *Monitor) Description() string {
	return "Synthetic identity detection, privilege escalation monitoring, service account behavior analysis, and identity lifecycle anomalies"
}

func (m *Monitor) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.bus = bus
	m.pipeline = pipeline
	m.cfg = cfg
	m.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	m.identityDB = NewIdentityDatabase()
	m.mutations = newMutationHistory()
	m.privMonitor = NewPrivilegeMonitor()
	m.svcAcctMon = NewServiceAccountMonitor()
	m.failedChecks = newFailedChecks()
	m.hosts = newHostAccounts()
	m.keyboards, _ = lru.New[string, time.Time](4096)
	m.shared, _ = lru.New[string, time.Time](4096)
	var err error
	if m.lifecycle, err = newAccountLifecycle(cfg.GetModuleSettings(ModuleName)); err != nil {
		m.cancel()
		return err
	}
	admins, err := core.AdminAccounts(cfg)
	if err != nil {
		m.cancel()
		return err
	}
	if err := m.startServiceMemory(cfg.GetModuleSettings(ModuleName)); err != nil {
		m.cancel()
		return err
	}
	if m.lifecycle != nil {
		m.lifecycle.admins = admins
		m.lifecycle.warn = func(msg string, err error) { m.logger.Warn().Err(err).Msg(msg) }
		m.lifecycle.done = make(chan struct{})
		if problem := m.lifecycle.status.StateError; problem != "" {
			event := core.NewSecurityEvent(ModuleName, "account_lifecycle_state", core.SeverityHigh, "Account lifecycle state not usable")
			event.ObservationOnly = true
			m.raiseAlert(event, core.SeverityHigh, "Account Lifecycle State Not Usable",
				"Accounts that were disabled earlier are not known, and tracking is in memory only until the file is repaired. Reason: "+problem,
				"account_lifecycle_state")
		}
		go m.lifecycle.run(m.ctx)
	}

	go m.identityDB.CleanupLoop(m.ctx)
	go m.svcAcctMon.CleanupLoop(m.ctx)

	m.logger.Info().Msg("identity fabric monitor started")
	return nil
}

func (m *Monitor) Stop() error {
	if m.cancel != nil {
		m.cancel()
	}
	if m.lifecycle != nil {
		m.lifecycle.stop()
	}
	if m.svcAcctMon != nil && m.svcAcctMon.memory != nil {
		<-m.svcAcctMon.memory.done
	}
	return nil
}

func (m *Monitor) HandleEvent(event *core.SecurityEvent) error {
	m.trackLifecycle(event)
	if getStringDetail(event, "account_kind") == "linux" {
		m.handleLinuxAccount(event)
		return nil
	}
	switch event.Type {
	case "user_created", "identity_created", "account_created":
		m.handleIdentityCreation(event)
	case "user_updated", "account_updated", "profile_updated",
		"email_changed", "account_email_changed",
		"password_changed", "password_reset", "account_recovery":
		m.checkMailboxRule(event)
		m.handleAccountMutation(event)
	case "privilege_change", "role_change", "permission_grant":
		if event.Type == "permission_grant" && m.checkSharing(event) {
			break
		}
		m.handlePrivilegeChange(event)
	case "service_account_activity", "api_key_usage":
		m.checkInteractive(event)
		state := core.ReportedFields(event, "tenant_id", "account_id", "principal_id", "action", "resource")
		if _, ok := core.AdvisoryScope(event); !ok {
			// Count the receipt, but never pool incomparable reports in history.
			// Preserve missing-field evidence when it is already known.
			if state == core.InputReported {
				state = core.InputUnavailable
			}
			m.RecordInput(state)
			break
		}
		m.RecordInput(state)
		m.handleServiceAccountActivity(event)
	case "identity_verification", "kyc_check":
		m.handleVerification(event)
	}
	return nil
}

func (m *Monitor) handleAccountMutation(event *core.SecurityEvent) {
	userID := getStringDetail(event, "user_id")
	if userID == "" {
		userID = getStringDetail(event, "account_id")
	}
	if userID == "" {
		userID = getStringDetail(event, "username")
	}

	mutation := classifyAccountMutation(event)
	if mutation == "" {
		return
	}

	newEmail := getStringDetail(event, "new_email")
	if newEmail == "" {
		newEmail = getStringDetail(event, "email")
	}

	severity, why := m.mutations.judge(userID, mutation, getStringDetail(event, "initiated_by"), isDisposableDomain(newEmail))
	old := getStringDetail(event, "old_email")
	if old == "" {
		old = getStringDetail(event, "email")
	}
	if severity == core.SeverityHigh && mutation == "email_change" && old != newEmail && sameOrganisation(old, newEmail) {
		severity, why = core.SeverityLow, "The new address belongs to the same organisation."
	}
	if severity == core.SeverityHigh && byAdministrator.MatchString(getStringDetail(event, "method")) && privateAddress(event.SourceIP) {
		severity, why = core.SeverityLow, "An administrator did it in the usual tool. "+why
	}
	if severity == core.SeverityHigh && addressMissing(event) {
		severity = core.SeverityMedium
	}
	if severity == core.SeverityHigh && inPerson.MatchString(getStringDetail(event, "method")) && privateAddress(event.SourceIP) {
		severity, why = core.SeverityLow, "The service desk saw the person. "+why
	}
	m.raiseAlert(event, severity,
		"Sensitive Identity Mutation Detected",
		fmt.Sprintf("Account change %q for user %s from %s. %s", mutation, userID, cmp.Or(event.SourceIP, "an address that was not recorded"), why),
		"account_mutation")
}

// inPerson matches a check at the desk. A caller on the phone can be anybody.
var inPerson = regexp.MustCompile(`(?i)\bin[\s_-]?person\b|\bbadge\b|\bwalk[\s_-]?in\b`)

// byAdministrator matches changes that nobody can ask for on the phone.
var byAdministrator = regexp.MustCompile(`(?i)\badmin[\s_-]?(console|center|portal)\b|\bbulk|\bonboarding\b|\bimport\b`)

// addressMissing is true for a change in the log of Windows by a session that
// began before the log was read. Most of them are administrators at work.
func addressMissing(event *core.SecurityEvent) bool {
	return event.SourceIP == "" && getStringDetail(event, "windows_event_id") != ""
}

func privateAddress(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsPrivate()
}

var publicMail = regexp.MustCompile(`^(gmail|googlemail|outlook|hotmail|live|msn|yahoo|icloud|me|aol|gmx|web|mail|proton|protonmail|yandex|qq|163)\.[a-z.]+$`)

func sameOrganisation(a, b string) bool {
	_, first, _ := strings.Cut(strings.ToLower(strings.TrimSpace(a)), "@")
	_, second, _ := strings.Cut(strings.ToLower(strings.TrimSpace(b)), "@")
	return first != "" && first == second && !publicMail.MatchString(first)
}

// mutationHistory remembers who changed the address of an account in the last
// day. Resetting the password after that is how accounts are taken over.
type mutationHistory struct {
	mu           sync.Mutex
	emailChanged *lru.Cache[string, time.Time]
}

func newMutationHistory() *mutationHistory {
	c, _ := lru.New[string, time.Time](50000)
	return &mutationHistory{emailChanged: c}
}

// judge grades one change. People change their own passwords every day.
func (h *mutationHistory) judge(userID, mutation, by string, disposable bool) (core.Severity, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	changed, seen := h.emailChanged.Get(userID)
	if mutation == "email_change" && userID != "" {
		h.emailChanged.Add(userID, time.Now())
	}
	by = strings.ToLower(strings.TrimSpace(by))
	switch {
	case disposable:
		return core.SeverityCritical, "The new address belongs to a throwaway mail service."
	case mutation != "email_change" && seen && time.Since(changed) < 24*time.Hour:
		return core.SeverityCritical, "The mail address was changed less than a day earlier. This order is typical for a takeover."
	case by != "" && by != "self" && by != "user" && by != "owner" && by != strings.ToLower(userID):
		return core.SeverityHigh, fmt.Sprintf("It was started by %q, not by the account owner. Check that the owner asked for it.", by)
	case mutation == "email_change":
		return core.SeverityMedium, "Later password resets go to the new address. Check that the owner asked for it."
	}
	return core.SeverityLow, "Nothing else about it stands out."
}

func (m *Monitor) handleIdentityCreation(event *core.SecurityEvent) {
	userID := getStringDetail(event, "user_id")
	if userID == "" {
		userID = getStringDetail(event, "account_id")
	}
	email := getStringDetail(event, "email")
	name := getStringDetail(event, "name")
	createdBy := getStringDetail(event, "created_by")

	if userID == "" {
		return
	}

	from := event.SourceIP
	if addressMissing(event) {
		from = "an unknown address by " + createdBy
	}
	score := m.identityDB.AnalyzeNewIdentity(email, name, from)

	if score.IsSynthetic && m.identityDB.tellSynthetic(from) {
		m.raiseAlert(event, core.SeverityCritical,
			"Synthetic Identity Detected",
			fmt.Sprintf("New identity %s (%s) has synthetic identity indicators (score: %.2f). Indicators: %s. Created by: %s",
				userID, email, score.Score, strings.Join(score.Indicators, ", "), createdBy),
			"synthetic_identity")
	}

	// Bulk creation detection
	if score.BulkCreation {
		severity := core.SeverityHigh
		if privateAddress(event.SourceIP) && createdBy != "" && score.RecentCount < 100 {
			severity = core.SeverityLow // new staff, added by a named account inside the network
		} else if addressMissing(event) && createdBy != "" && score.RecentCount < 100 {
			severity = core.SeverityMedium
		}
		if !m.identityDB.tellBulk(from, score.RecentCount, severity) {
			return
		}
		m.raiseAlert(event, severity,
			"Bulk Identity Creation",
			fmt.Sprintf("Rapid identity creation detected from %s: %d accounts in the last hour. Possible automated account creation.",
				from, score.RecentCount),
			"bulk_identity_creation")
	}
}

func (m *Monitor) handlePrivilegeChange(event *core.SecurityEvent) {
	userID := cmp.Or(getStringDetail(event, "user_id"), getStringDetail(event, "username"))
	oldRole := getStringDetail(event, "old_role")
	newRole := getStringDetail(event, "new_role")
	grantedBy := getStringDetail(event, "granted_by")
	permission := getStringDetail(event, "permission")

	result := m.privMonitor.analyze(userID, oldRole, newRole, permission, grantedBy, core.EventAdminRole(event))

	if result.IsEscalation {
		severity := core.SeverityHigh
		if result.Partial {
			severity = core.SeverityMedium
		}
		if name := getStringDetail(event, "username"); name != "" && name != userID {
			userID = fmt.Sprintf("%q (%s)", name, userID)
		}
		m.raiseAlert(event, severity,
			"Privilege Escalation Detected",
			fmt.Sprintf("User %s escalated from %q to %q by %s. %s",
				userID, oldRole, newRole, grantedBy, result.Reason),
			"privilege_escalation")
	}

	if result.SelfGrant {
		m.raiseAlert(event, core.SeverityCritical,
			"Self-Granted Privilege",
			fmt.Sprintf("User %s granted themselves elevated privileges: %s -> %s",
				userID, oldRole, newRole),
			"self_privilege_grant")
	}

	if result.SensitivePermission {
		m.raiseAlert(event, core.SeverityHigh,
			"Sensitive Permission Granted",
			fmt.Sprintf("Sensitive permission %q granted to %s by %s", permission, userID, grantedBy),
			"sensitive_permission")
	}
}

func (m *Monitor) handleServiceAccountActivity(event *core.SecurityEvent) {
	accountID := getStringDetail(event, "account_id")
	action := getStringDetail(event, "action")
	resource := getStringDetail(event, "resource")

	if accountID == "" {
		return
	}

	principal, _ := event.Details["principal_id"].(string)
	key := core.HistoryKey(event, accountID, principal)
	anomaly := m.svcAcctMon.RecordAndAnalyze(key, action, resource, event.SourceIP)

	if anomaly.ReportAction {
		m.raiseAlert(event, core.SeverityHigh,
			"Unusual Service Account Activity",
			fmt.Sprintf("Service account %s performed unusual action %q on %s from IP %s. This action hasn't been seen before.",
				accountID, action, resource, event.SourceIP),
			"unusual_svc_activity")
	}

	if anomaly.ReportIP {
		m.raiseAlert(event, core.SeverityHigh,
			"Service Account Used from New IP",
			fmt.Sprintf("Service account %s accessed from new IP %s. Known IPs: %s",
				accountID, event.SourceIP, strings.Join(anomaly.KnownIPs, ", ")),
			"svc_unusual_ip")
	}

	if anomaly.ReportVolume {
		m.raiseAlert(event, core.SeverityMedium,
			"High Volume Service Account Activity",
			fmt.Sprintf("Service account %s has %d actions in the last hour, exceeding normal baseline.",
				accountID, anomaly.ActionCount),
			"svc_high_volume")
	}
}

func (m *Monitor) handleVerification(event *core.SecurityEvent) {
	userID := getStringDetail(event, "user_id")
	result := getStringDetail(event, "result")
	method := getStringDetail(event, "method")

	if userID == "" {
		userID = getStringDetail(event, "subject_id")
	}
	result = strings.ToLower(result)
	if !strings.HasPrefix(result, "fail") && !strings.HasPrefix(result, "reject") {
		if passedCheck.MatchString(result) {
			m.failedChecks.passed(event.SourceIP, userID)
		}
		return
	}
	severity := core.SeverityLow // a blurred photo fails too
	if forgedProof.MatchString(result) {
		severity = core.SeverityHigh
	}
	m.raiseAlert(event, severity,
		"Identity Verification Failed",
		fmt.Sprintf("Identity verification failed for %s using method %s: %s.", userID, method, result),
		"verification_failed")
	if m.failedChecks.record(event.SourceIP, userID) {
		m.raiseAlert(event, core.SeverityHigh,
			"One Place Fails Checks For Many People",
			fmt.Sprintf("Within a day, identity checks for %d different people failed from %s. Someone is trying made-up or stolen identities until one passes.", manyFailedPeople, event.SourceIP),
			"verification_farm")
	}
}

var forgedProof = regexp.MustCompile(`replay|deep\s?-?fake|forg|tamper|spoof|synthetic|\bmask\b|injected|printed`)

var passedCheck = regexp.MustCompile(`^(pass|success|succeeded|verified|approved|accepted|ok|match|valid)`)

const manyFailedPeople = 5

// failedChecks counts people whose identity check failed from one address. In a
// bank branch many more people pass.
type failedChecks struct {
	mu     sync.Mutex
	places *lru.Cache[string, *failedPlace]
}

type failedPlace struct {
	since    time.Time
	failed   map[string]bool
	passed   map[string]bool
	reported bool
}

func newFailedChecks() *failedChecks {
	places, _ := lru.New[string, *failedPlace](10000)
	return &failedChecks{places: places}
}

func (c *failedChecks) place(ip string) *failedPlace {
	p, ok := c.places.Get(ip)
	if !ok || time.Since(p.since) > 24*time.Hour {
		p = &failedPlace{since: time.Now(), failed: map[string]bool{}, passed: map[string]bool{}}
		c.places.Add(ip, p)
	}
	return p
}

func (c *failedChecks) passed(ip, person string) {
	if ip == "" || person == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.place(ip); len(p.passed) < 1000 {
		p.passed[person] = true
	}
}

// record is true once a day.
func (c *failedChecks) record(ip, person string) bool {
	if ip == "" || person == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.place(ip)
	if len(p.failed) < 1000 {
		p.failed[person] = true
	}
	if p.reported || len(p.failed) < manyFailedPeople || len(p.passed) > len(p.failed) {
		return false
	}
	p.reported = true
	return true
}

var (
	byPerson  = regexp.MustCompile(`(^|[^a-z])(interactive|console[\s_-]?login|rdp|remote[\s_-]?desktop)([^a-z]|$)`)
	byProgram = regexp.MustCompile(`\bnon[\s_-]?interactive`)
)

// checkInteractive reports a person at the keyboard of an account that belongs
// to a program.
func (m *Monitor) checkInteractive(event *core.SecurityEvent) {
	action := strings.ToLower(getStringDetail(event, "action"))
	if event.Type != "service_account_activity" || byProgram.MatchString(action) || !byPerson.MatchString(action) {
		return
	}
	account := getStringDetail(event, "account_id")
	if account == "" {
		account = getStringDetail(event, "principal_id")
	}
	key := account + " " + event.SourceIP + " " + getStringDetail(event, "resource")
	if at, ok := m.keyboards.Get(key); ok && time.Since(at) < 24*time.Hour {
		return
	}
	m.keyboards.Add(key, time.Now())
	m.raiseAlert(event, core.SeverityMedium,
		"Person Signed In With A Service Account",
		fmt.Sprintf("Service account %s was used for %q on %s from %s. Programs do not sign in this way. MITRE ATT&CK T1078.", account, action, getStringDetail(event, "resource"), event.SourceIP),
		"service_account_interactive")
}

func (m *Monitor) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID
	for _, key := range []string{
		"user_id", "account_id", "session_id", "mutation_type",
		"email", "old_email", "new_email", "actor", "initiated_by",
	} {
		if val := getStringDetail(event, key); val != "" {
			newEvent.Details[key] = val
		}
	}
	if alertType == "account_mutation" {
		if mutation := classifyAccountMutation(event); mutation != "" {
			newEvent.Details["mutation_type"] = mutation
		}
	}

	if m.bus != nil {
		_ = m.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent, title, description)
	for _, key := range []string{"user_id", "account_id", "session_id", "mutation_type"} {
		if val, ok := newEvent.Details[key].(string); ok && val != "" {
			alert.Metadata[key] = val
		}
	}
	// The names in the text, so that they can be replaced before it leaves here.
	for key, from := range map[string][]string{"actor": {"initiated_by", "granted_by", "created_by"}, "account": {"user_id", "username"}} {
		for _, field := range from {
			if name := getStringDetail(event, field); name != "" {
				alert.Metadata[key] = name
				break
			}
		}
	}
	alert.Mitigations = getIdentityMitigations(alertType)
	if m.pipeline != nil {
		m.pipeline.Process(alert)
	}
}

// IdentityDatabase tracks identities and detects synthetic ones.
type IdentityDatabase struct {
	mu         sync.RWMutex
	ipCreation map[string]*creationTracker
}

type creationTracker struct {
	count  int
	window time.Time

	synthetic, toldSynthetic int

	toldCount    int // as of the last alert
	toldSeverity core.Severity
}

// tellBulk reports whether an alert says something new: the first one, a more
// serious one, or ten times as many accounts. An import must not fill the list.
func (db *IdentityDatabase) tellBulk(ip string, count int, severity core.Severity) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	t := db.ipCreation[ip]
	if t == nil || t.toldCount > 0 && severity <= t.toldSeverity && count < 10*t.toldCount {
		return false
	}
	t.toldCount, t.toldSeverity = count, severity
	return true
}

// tellSynthetic counts invented accounts from one address. The first ones are
// named one by one, and then a few of many: a script makes hundreds.
func (db *IdentityDatabase) tellSynthetic(ip string) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	t := db.ipCreation[ip]
	if t == nil {
		return true
	}
	t.synthetic++
	return core.WorthTelling(t.synthetic, &t.toldSynthetic) || t.synthetic <= 5
}

type SyntheticScore struct {
	Score        float64
	IsSynthetic  bool
	BulkCreation bool
	RecentCount  int
	Indicators   []string
}

func NewIdentityDatabase() *IdentityDatabase {
	return &IdentityDatabase{
		ipCreation: make(map[string]*creationTracker),
	}
}

func (db *IdentityDatabase) AnalyzeNewIdentity(email, name, ip string) SyntheticScore {
	db.mu.Lock()
	defer db.mu.Unlock()

	score := SyntheticScore{}
	now := time.Now()

	// Track creation rate per IP
	tracker, exists := db.ipCreation[ip]
	if !exists || now.Sub(tracker.window) > time.Hour {
		tracker = &creationTracker{window: now}
		db.ipCreation[ip] = tracker
	}
	tracker.count++
	score.RecentCount = tracker.count

	if tracker.count > 10 {
		score.BulkCreation = true
		local, domain, _ := strings.Cut(strings.ToLower(email), "@")
		if isDisposableDomain(email) || publicMail.MatchString(domain) && len(local) > 15 && hasHighEntropy(local) {
			score.Score += 0.3 // an import of real people has no throwaway or random addresses
		}
		score.Indicators = append(score.Indicators, fmt.Sprintf("bulk creation: %d accounts/hour from same IP", tracker.count))
	}

	// Check for patterns common in synthetic identities
	if email != "" {
		// Random-looking email addresses
		localPart := strings.Split(email, "@")[0]
		if len(localPart) > 15 && hasHighEntropy(localPart) {
			score.Score += 0.2
			score.Indicators = append(score.Indicators, "high-entropy email local part")
		}
		// Disposable email domains
		if isDisposableDomain(email) {
			score.Score += 0.2
			score.Indicators = append(score.Indicators, "disposable email domain")
		}
	}

	// Sequential or pattern-based names
	if name != "" && looksGenerated(name) {
		score.Score += 0.2
		score.Indicators = append(score.Indicators, "generated-looking name")
	}

	if score.Score >= 0.5 {
		score.IsSynthetic = true
	}

	return score
}

func (db *IdentityDatabase) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			db.mu.Lock()
			cutoff := time.Now().Add(-2 * time.Hour)
			for ip, tracker := range db.ipCreation {
				if tracker.window.Before(cutoff) {
					delete(db.ipCreation, ip)
				}
			}
			db.mu.Unlock()
		}
	}
}

// PrivilegeMonitor analyzes privilege changes.
type PrivilegeMonitor struct {
	sensitivePerms map[string]bool
}

type PrivilegeResult struct {
	IsEscalation        bool
	Partial             bool // the new role covers one area only
	SelfGrant           bool
	SensitivePermission bool
	Reason              string
}

func NewPrivilegeMonitor() *PrivilegeMonitor {
	return &PrivilegeMonitor{
		sensitivePerms: map[string]bool{
			"admin": true, "root": true, "superuser": true,
			"iam:*": true, "s3:*": true, "ec2:*": true,
			"delete:*": true, "write:*": true, "manage:*": true,
			"org:admin": true, "billing:admin": true,
		},
	}
}

func (pm *PrivilegeMonitor) Analyze(userID, oldRole, newRole, permission, grantedBy string) PrivilegeResult {
	return pm.analyze(userID, oldRole, newRole, permission, grantedBy, core.AdminRole(newRole))
}

// analyze takes the power of the new role from the caller, because a group of an
// operating system is not judged by its name alone.
func (pm *PrivilegeMonitor) analyze(userID, oldRole, newRole, permission, grantedBy string, power core.AdminPower) PrivilegeResult {
	result := PrivilegeResult{}

	before := core.AdminRole(oldRole)
	if power > before {
		result.IsEscalation, result.Partial = true, power == core.PartialAdmin
		result.Reason = fmt.Sprintf("Escalated to admin role %q from %q", newRole, oldRole)
	}

	givesUp := before > power
	if userID != "" && strings.EqualFold(userID, grantedBy) && newRole != "" && newRole != oldRole && !givesUp {
		result.SelfGrant = true
	}

	if permission != "" && pm.sensitivePerms[strings.ToLower(permission)] {
		result.SensitivePermission = true
	}

	return result
}

// ServiceAccountMonitor tracks service account behavior baselines.
type ServiceAccountMonitor struct {
	mu       sync.RWMutex
	accounts map[string]*svcAccountProfile
	limit    int
	keep     time.Duration // an account that is not seen for so long is forgotten
	refused  int64
	dirty    bool
	memory   *serviceMemory // nil unless service_account_memory is enabled
}

const serviceLearn = 24 * time.Hour

type svcAccountProfile struct {
	BaselineStart time.Time
	KnownActions  map[string]bool
	KnownIPs      map[string]bool
	ActionCount   int
	toldVolume    int
	CountWindow   time.Time
	LastSeen      time.Time
	news          map[string]*novelty
}

// novelty is an action or address that was not there during the first day.
type novelty struct{ first, told time.Time }

// unusual never learns in silence: something new is reported once a day, and
// after a week of such reports it counts as known.
func (p *svcAccountProfile) unusual(known map[string]bool, kind, value string) (unusual, report bool) {
	if known[value] {
		return false, false
	}
	key, now := kind+" "+value, time.Now()
	n := p.news[key]
	if n == nil {
		if len(p.news) >= maxServiceNames {
			return true, false // hundreds were reported already
		}
		if p.news == nil {
			p.news = map[string]*novelty{}
		}
		n = &novelty{first: now}
		p.news[key] = n
	}
	if now.Sub(n.told) >= 24*time.Hour {
		if now.Sub(n.first) >= 7*24*time.Hour {
			known[value] = true
			delete(p.news, key)
			return false, false
		}
		n.told = now
		report = true
	}
	return true, report
}

type SvcAnomaly struct {
	UnusualAction bool
	UnusualIP     bool
	ReportAction  bool // an unusual action that was not reported today
	ReportIP      bool
	HighVolume    bool
	ReportVolume  bool
	ActionCount   int
	KnownIPs      []string
}

func NewServiceAccountMonitor() *ServiceAccountMonitor {
	return &ServiceAccountMonitor{accounts: make(map[string]*svcAccountProfile), limit: serviceAccounts, keep: shortServiceMemory}
}

func (sm *ServiceAccountMonitor) RecordAndAnalyze(accountID, action, resource, ip string) SvcAnomaly {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	anomaly := SvcAnomaly{}
	now := time.Now()
	action, ip = shortLabel(action), shortLabel(ip)
	sm.dirty = true

	profile, exists := sm.accounts[accountID]
	if !exists {
		if profile = sm.memory.take(accountID); profile != nil {
			sm.accounts[accountID], exists = profile, true
		}
	}
	if !exists {
		// A new account never takes the place of one that is known: a flood of
		// made-up names would make 1-SEC learn again.
		if sm.places() >= sm.limit {
			sm.refused++
			return anomaly
		}
		sm.accounts[accountID] = &svcAccountProfile{
			BaselineStart: now,
			KnownActions:  map[string]bool{action: true},
			KnownIPs:      map[string]bool{ip: true},
			ActionCount:   1,
			CountWindow:   now,
			LastSeen:      now,
		}
		return anomaly
	}

	// Check for unusual action (only after baseline period)
	baselineComplete := now.Sub(profile.BaselineStart) > serviceLearn
	if baselineComplete {
		anomaly.UnusualAction, anomaly.ReportAction = profile.unusual(profile.KnownActions, "action", action)
		// A cloud function has a new address each time, which means nothing.
		if ip != "" && len(profile.KnownIPs) < 20 {
			anomaly.UnusualIP, anomaly.ReportIP = profile.unusual(profile.KnownIPs, "address", ip)
		}
		if anomaly.ReportIP {
			for knownIP := range profile.KnownIPs {
				anomaly.KnownIPs = append(anomaly.KnownIPs, knownIP)
			}
		}
	}

	// Track action volume
	if now.Sub(profile.CountWindow) > time.Hour {
		profile.ActionCount, profile.toldVolume = 0, 0
		profile.CountWindow = now
	}
	profile.ActionCount++
	anomaly.ActionCount = profile.ActionCount

	if profile.ActionCount > 1000 {
		anomaly.HighVolume = true
		anomaly.ReportVolume = core.WorthTelling(profile.ActionCount, &profile.toldVolume)
	}

	if !baselineComplete {
		if len(profile.KnownActions) < maxServiceNames {
			profile.KnownActions[action] = true
		}
		if ip != "" && len(profile.KnownIPs) < maxServiceNames {
			profile.KnownIPs[ip] = true
		}
	}
	profile.LastSeen = now

	return anomaly
}

func (sm *ServiceAccountMonitor) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sm.forget(time.Now())
		}
	}
}

func (sm *ServiceAccountMonitor) places() int {
	if sm.memory == nil {
		return len(sm.accounts)
	}
	return len(sm.accounts) + len(sm.memory.saved)
}

func (sm *ServiceAccountMonitor) forget(now time.Time) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	keep := sm.keep
	if sm.places() >= sm.limit {
		keep = min(keep, shortServiceMemory)
	}
	old := func(_ string, p *svcAccountProfile) bool { return now.Sub(p.LastSeen) > keep }
	before := sm.places()
	maps.DeleteFunc(sm.accounts, old)
	if sm.memory != nil {
		maps.DeleteFunc(sm.memory.saved, old)
	}
	sm.dirty = sm.dirty || sm.places() != before
}

func hasHighEntropy(s string) bool {
	if len(s) < 8 {
		return false
	}
	digits := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits++
		}
	}
	return float64(digits)/float64(len(s)) > 0.4
}

func isDisposableDomain(email string) bool {
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return false
	}
	domain := strings.ToLower(parts[1])
	disposable := map[string]bool{
		"tempmail.com": true, "throwaway.email": true, "guerrillamail.com": true,
		"mailinator.com": true, "yopmail.com": true, "10minutemail.com": true,
		"trashmail.com": true, "fakeinbox.com": true, "sharklasers.com": true,
		"guerrillamailblock.com": true, "grr.la": true, "dispostable.com": true,
		"temp-mail.org": true, "tempail.com": true, "mohmal.com": true,
	}
	return disposable[domain]
}

func looksGenerated(name string) bool {
	parts := strings.Fields(name)
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		digits := 0
		for _, c := range part {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits > 2 {
			return true
		}
	}
	return false
}

func classifyAccountMutation(event *core.SecurityEvent) string {
	switch event.Type {
	case "email_changed", "account_email_changed":
		return "email_change"
	case "password_changed", "password_reset":
		return "password_change"
	case "account_recovery":
		return "account_recovery"
	}

	mutation := strings.ToLower(getStringDetail(event, "mutation_type"))
	if mutation == "" {
		mutation = strings.ToLower(getStringDetail(event, "action"))
	}
	if mutation != "" {
		switch {
		case strings.Contains(mutation, "email"):
			return "email_change"
		case strings.Contains(mutation, "password") || strings.Contains(mutation, "credential"):
			return "password_change"
		case strings.Contains(mutation, "recover"):
			return "account_recovery"
		}
	}

	changed := strings.ToLower(strings.Join([]string{
		core.DetailList(event, "changed_fields", ","),
		core.DetailList(event, "fields", ","),
		getStringDetail(event, "new_email"),
		getStringDetail(event, "email"),
	}, " "))
	switch {
	case strings.Contains(changed, "email"):
		return "email_change"
	case strings.Contains(changed, "password") || strings.Contains(changed, "credential"):
		return "password_change"
	}
	return ""
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

// getIdentityMitigations returns context-specific mitigations based on alert type.
func getIdentityMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	switch alertType {
	case "mailbox_rule":
		return []string{
			"Remove the rule, end all sessions of the account and change the password",
			"Read what the rule hid or sent away",
			"Check whether invoices or bank details were sent from this mailbox",
			"Block automatic forwarding to other companies",
		}
	case "synthetic_identity":
		return []string{
			"Require additional identity verification (document check, biometric)",
			"Flag the account for manual review before granting access",
			"Check for correlated synthetic identity indicators across accounts",
			"Implement progressive trust — limit new account capabilities initially",
		}
	case "bulk_identity_creation":
		return []string{
			"Implement CAPTCHA or proof-of-work for account creation",
			"Rate limit account creation per IP address and email domain",
			"Block disposable email domains for account registration",
			"Investigate the source IP for bot activity indicators",
		}
	case "privilege_escalation":
		return []string{
			"Review and revert the privilege change if unauthorized",
			"Implement multi-party approval for privilege escalations",
			"Enforce separation of duties — users should not approve their own escalations",
			"Audit all privilege changes with immutable logging",
		}
	case "self_granted_privilege":
		return []string{
			"Immediately revert the self-granted privilege",
			"Investigate the account for compromise indicators",
			"Implement controls preventing self-service privilege escalation",
			"Require a different administrator to approve privilege changes",
		}
	case "sensitive_permission_grant":
		return []string{
			"Verify the permission grant was authorized through proper channels",
			"Implement just-in-time access for sensitive permissions",
			"Set expiration times on sensitive permission grants",
			"Monitor usage of sensitive permissions for anomalies",
		}
	case "unusual_service_account_activity":
		return []string{
			"Investigate the unusual action for signs of compromise",
			"Review service account permissions — apply least privilege",
			"Implement behavioral baselines for service accounts",
			"Rotate service account credentials if compromise is suspected",
		}
	case "service_account_new_ip":
		return []string{
			"Verify the new IP is a legitimate infrastructure change",
			"Implement IP allowlisting for service accounts",
			"Check for credential theft or lateral movement indicators",
		}
	case "service_account_high_volume":
		return []string{
			"Investigate the cause of elevated activity",
			"Implement rate limiting on service account API calls",
			"Check for automated abuse or credential compromise",
		}
	case "verification_failed":
		return []string{
			"Lock the account pending manual identity verification",
			"Investigate for stolen or synthetic identity indicators",
			"Require step-up authentication before allowing access",
		}
	case "offboarded_account_active", "offboarded_name_active":
		return []string{
			"Disable the account again and revoke its sessions, tokens and API keys",
			"Check who enabled or used the account after it was offboarded",
			"Check that every connected application follows the offboarding",
		}
	case "account_name_reused":
		return []string{
			"Review access granted by account name rather than by account ID",
			"Remove leftover permissions, group memberships and mail rules of the earlier account",
			"Avoid reissuing the names of offboarded accounts",
		}
	case "account_mutation":
		return []string{
			"Require step-up authentication for email, password, and recovery changes",
			"Temporarily lock the account when mutation follows support-bot or LLM anomalies",
			"Notify the previous email address before finalizing identity changes",
			"Review actor, session, and source IP telemetry for account takeover indicators",
		}
	case "verification_farm":
		return []string{
			"Block new applications from this address",
			"Look at the applications from it that passed",
			"Ask for a live check in addition to photos",
		}
	case "service_account_interactive":
		return []string{
			"Change the password or key of the service account",
			"Find out who used it and what they opened",
			"Forbid sign-in at a screen for service accounts",
		}
	default:
		return []string{
			"Review the identity event and investigate for anomalies",
			"Implement multi-factor authentication for sensitive operations",
			"Monitor identity lifecycle events for suspicious patterns",
		}
	}
}
