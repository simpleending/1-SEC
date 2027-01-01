package auth

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"iter"
	"maps"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

const ModuleName = "auth_fortress"

// Fortress is the Auth Fortress module providing brute force detection,
// credential stuffing, session theft, impossible travel, MFA bypass,
// password spraying, OAuth token abuse, consent phishing detection,
// passkey/FIDO2 downgrade detection, AitM proxy detection, and
// session token binding verification.
type Fortress struct {
	core.InputMonitor
	logger       zerolog.Logger
	bus          *core.EventBus
	pipeline     *core.AlertPipeline
	cfg          *core.Config
	ctx          context.Context
	cancel       context.CancelFunc
	loginTracker *LoginTracker
	sessionMon   *SessionMonitor
	oauthMon     *OAuthMonitor
	sprayDet     *PasswordSprayDetector // every failure, for one address with many accounts
	spreadDet    *PasswordSprayDetector // failures from strange addresses, for an attack by many
	aitmDet      *AitMDetector
	people       *personBook
	accounts     *accountWatch
	names        *accountWatch // failures that name nobody by ID, by the name: two people can share it
	addresses    *addressWatch
	clients      *clientWatch // failures that one program sends from many addresses
	codes        *codeWatch
	services     *serviceWatch
	factors      *factorWatch
	pushes       *pushWatch
	once         *onceWatch
	lookupHost   func(context.Context, string) ([]string, error)
	lookups      chan struct{}
	revokedJTIs  *lru.Cache[string, time.Time]
	sessionState *sessionState    // nil unless session_state is enabled
	leaked       *LeakedPasswords // nil unless leaked_passwords is set
	clock        eventClock
	history      *signInHistory // nil unless sign_in_history is enabled; both lanes share it, their keys differ
	decoys       *decoyWatch    // nil unless decoy_accounts is set
	admins       map[string]bool
	observations *Fortress
}

func New() *Fortress { return &Fortress{} }

func (f *Fortress) Name() string { return ModuleName }
func (f *Fortress) Description() string {
	return "Brute force, credential stuffing, session theft, impossible travel, MFA bypass, password spraying, OAuth token abuse, consent phishing, passkey/FIDO2 downgrade, AitM proxy, session token binding, and SAML response structure detection"
}
func (f *Fortress) EventTypes() []string {
	return []string{
		"login_attempt", "auth_attempt",
		"login_success", "auth_success",
		"login_failure", "auth_failure",
		"logout", "token_revocation",
		"session_activity",
		"mfa_attempt",
		"oauth_grant", "oauth_consent", "oauth_token",
		"token_usage", "api_key_usage",
		"jwt_validation", "token_event",
		"password_spray", "distributed_auth",
		"passkey_register", "passkey_auth", "webauthn_ceremony",
		"auth_downgrade",
		"saml_response",
		"password_changed", "password_reset", "user_updated",
		"role_change", "provider_warning",
		// Read only for decoy_accounts.
		"kerberos_event", "smb_connection", "rdp_connection", "winrm_connection",
	}
}

func (f *Fortress) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	f.ctx, f.cancel = context.WithCancel(ctx)
	f.bus = bus
	f.pipeline = pipeline
	f.cfg = cfg
	f.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	settings := cfg.GetModuleSettings(ModuleName)
	maxFailures := getIntSetting(settings, "max_failures_per_minute", 10)
	lockoutDuration := getIntSetting(settings, "lockout_duration_seconds", 300)
	stuffingThreshold := getIntSetting(settings, "stuffing_threshold", 50)

	admins, err := core.AdminAccounts(cfg)
	if err != nil {
		f.cancel()
		return err
	}
	f.admins = admins
	if f.sessionState, err = newSessionState(settings); err != nil {
		f.cancel()
		return err
	}
	if f.leaked, err = NewLeakedPasswords(settings); err != nil {
		f.cancel()
		return err
	}
	if f.history, err = newSignInHistory(settings); err != nil {
		f.cancel()
		return err
	}
	decoys, err := core.ReadDecoyAccounts(cfg)
	if err != nil {
		f.cancel()
		return err
	}
	for _, warning := range DecoyWarnings(cfg) {
		f.logger.Warn().Msg(warning)
	}
	f.startState(maxFailures, stuffingThreshold, lockoutDuration, decoys)
	f.observations = &Fortress{history: f.history, logger: f.logger, bus: f.bus, pipeline: f.pipeline, cfg: f.cfg, ctx: f.ctx, admins: admins}
	if f.observations.sessionState, err = newSessionState(settings); err != nil {
		f.cancel()
		return err
	}
	f.observations.startState(maxFailures, stuffingThreshold, lockoutDuration, decoys)
	if f.history != nil {
		go f.history.run(f.ctx, func(err error) {
			f.logger.Warn().Err(err).Msg("the sign-in history cannot be saved; after a restart people look new")
		})
		if problem := f.history.status.StateError; problem != "" {
			event := core.NewSecurityEvent(ModuleName, "sign_in_history_state", core.SeverityMedium, "Sign-in history not usable")
			event.ObservationOnly = true
			f.raiseAlert(event, core.SeverityMedium, "Sign-in History Not Usable",
				"The habits of your people are not known and are learned again, in memory only. Reason: "+problem, "sign_in_history_state")
		}
	}

	f.logger.Info().
		Int("max_failures", maxFailures).
		Int("lockout_sec", lockoutDuration).
		Msg("auth fortress started")
	return nil
}

// The two lanes share configuration and sinks, but never mutable detection
// history: observation-only success, failures, sessions and token state must
// not change an enforcement-eligible decision.
func (f *Fortress) startState(maxFailures, stuffingThreshold, lockoutDuration int, decoys core.DecoyAccounts) {
	f.loginTracker = NewLoginTracker(maxFailures, stuffingThreshold, time.Duration(lockoutDuration)*time.Second)
	f.sessionMon = NewSessionMonitor()
	f.oauthMon = NewOAuthMonitor()
	f.sprayDet = NewPasswordSprayDetector()
	f.spreadDet = NewPasswordSprayDetector()
	f.aitmDet = NewAitMDetector()
	f.people = newPersonBook(f.history)
	f.accounts = newAccountWatch()
	f.accounts.history = f.history
	f.names = newAccountWatch()
	f.addresses = newAddressWatch()
	f.clients = newClientWatch()
	f.codes = newCodeWatch()
	f.services = newServiceWatch()
	f.factors = newFactorWatch(f.admins, f.person)
	f.pushes = newPushWatch()
	f.once = newOnceWatch()
	c := &f.clock
	f.loginTracker.clock, f.sessionMon.clock, f.oauthMon.clock, f.sprayDet.clock, f.spreadDet.clock, f.aitmDet.clock = c, c, c, c, c, c
	f.accounts.clock, f.names.clock, f.addresses.clock, f.clients.clock, f.codes.clock = c, c, c, c, c
	f.services.clock, f.factors.clock, f.pushes.clock, f.once.clock = c, c, c, c
	if f.decoys = newDecoyWatch(decoys); f.decoys != nil {
		f.decoys.clock = c
	}
	f.lookupHost = net.DefaultResolver.LookupHost
	f.lookups = make(chan struct{}, clientNameLookups)
	f.revokedJTIs, _ = lru.New[string, time.Time](50000)

	go f.oauthMon.CleanupLoop(f.ctx)
	go f.sprayDet.CleanupLoop(f.ctx)
	go f.spreadDet.CleanupLoop(f.ctx)
}

func (f *Fortress) Stop() error {
	if f.cancel != nil {
		f.cancel()
	}
	for _, lane := range []*Fortress{f, f.observations} {
		if lane != nil && lane.factors != nil {
			lane.factors.stop()
		}
	}
	if f.history != nil && f.observations != nil {
		<-f.history.done
	}
	return nil
}

func (f *Fortress) HandleEvent(event *core.SecurityEvent) error {
	if event.Type == "login_success" || event.Type == "auth_success" {
		state := core.ReportedFields(event, "username", "auth_method", "session_id")
		if event.SourceIP == "" {
			state = core.InputMissing
		}
		f.RecordInput(state)
	}
	if f.observations != nil && !core.EventMayAffectLocalResponse(event) {
		observed := *event
		observed.ObservationOnly = true
		return f.observations.clock.during(&observed, func() error { return f.observations.handleEvent(&observed) })
	}
	return f.clock.during(event, func() error { return f.handleEvent(event) })
}

func (f *Fortress) handleEvent(event *core.SecurityEvent) error {
	f.trackSessionState(event)
	f.checkDecoy(event)
	switch event.Type {
	case "session_activity", "api_key_usage", "token_usage":
		f.checkServiceSecrets(event)
	case "auth_success", "auth_failure", "auth_attempt", "mfa_attempt":
		if getStringDetail(event, "warning") != "" { // what the sign-in service knows about this sign-in
			f.handleProviderWarning(event)
		}
	}
	switch event.Type {
	case "login_attempt", "auth_attempt":
		f.handleLoginAttempt(event)
	case "login_success", "auth_success":
		f.handleLoginSuccess(event)
	case "login_failure", "auth_failure":
		f.handleLoginFailure(event)
	case "logout", "token_revocation":
		f.handleTokenRevocation(event)
	case "session_activity":
		f.handleSessionActivity(event)
	case "mfa_attempt":
		if !f.watchFactors(event) {
			f.handleMFAAttempt(event)
		}
	case "oauth_grant", "oauth_consent", "oauth_token":
		f.handleOAuthEvent(event)
	case "token_usage", "api_key_usage":
		f.handleTokenUsage(event)
	case "jwt_validation", "token_event":
		f.handleJWTValidation(event)
	case "password_spray", "distributed_auth":
		f.handlePasswordSpray(event)
	case "passkey_register", "passkey_auth", "webauthn_ceremony":
		f.watchFactors(event)
		f.handlePasskeyEvent(event)
	case "auth_downgrade":
		f.handleAuthDowngrade(event)
	case "saml_response":
		f.handleSAMLResponse(event)
	case "password_changed", "password_reset":
		f.handlePasswordChange(event)
	case "user_updated":
		if !f.watchFactors(event) {
			f.handleUserUpdate(event)
		}
	case "role_change":
		f.watchAdmins(event)
	case "provider_warning":
		f.handleProviderWarning(event)
	}
	return nil
}

func (f *Fortress) handleLoginFailure(event *core.SecurityEvent) {
	ip := event.SourceIP
	username := getStringDetail(event, "username")
	f.maybeRecordRevokedToken(event)

	if tokenExpired.MatchString(truncate(getStringDetail(event, "reason"), 200)) {
		// After a break, every phone of an app sends its old token. Nobody guesses
		// a password there, so it only counts as traffic of this address.
		f.tellFailures(event, ip, f.loginTracker.RecordFailure(ip, ""))
		return
	}

	// Also feed into spray detector
	f.recordSpray(event, ip, username)
	f.checkClientSpray(event, ip, username)

	result := f.loginTracker.RecordFailure(ip, f.person(event))
	f.accounts.retried(f.person(event), ip, event.UserAgent, getStringDetail(event, "reason"))
	slow, spread := f.accounts.failed(f.person(event), ip)
	if n := namesOf(event); n.byID == "" && n.byName != "" {
		f.names.failed(n.byName, ip) // whom it was meant for is not certain
	}
	if username == "" {
		slow, spread = false, false
	}

	if spread {
		f.raiseAlert(event, core.SeverityHigh,
			"One Account Attacked From Many Addresses",
			fmt.Sprintf("Within a day, %d addresses that %q never signed in from sent wrong passwords for this account. MITRE ATT&CK T1110.",
				manyAddresses, username),
			"distributed_brute_force")
	} else if slow && !result.BruteForce {
		severity := core.SeverityMedium
		if f.oldDevice(event, ip, username) {
			severity = core.SeverityLow // still recorded
		}
		f.raiseAlert(event, severity,
			"Slow Password Guessing",
			fmt.Sprintf("Within a day, %d wrong passwords for %q came from addresses this person never signed in from, the last from %s. MITRE ATT&CK T1110.",
				slowFailures, username, ip),
			"slow_brute_force")
	}
	f.tellFailures(event, ip, result)
}

var tokenExpired = regexp.MustCompile(`(?i)(token|session|jwt|cookie)[\W_]*((has|is|was)[\W_]*)?expired|expired[\W_]*(\w+[\W_]*)?(token|session|jwt|cookie)`)

// tellFailures reports an address with many failures in a minute.
func (f *Fortress) tellFailures(event *core.SecurityEvent, ip string, result LoginResult) {
	address := "IP " + ip
	if ip == "" {
		address = "an unknown address"
	}
	if result.tellBruteForce {
		f.raiseAlert(event, core.SeverityHigh,
			"Brute Force Attack Detected",
			fmt.Sprintf("The detector recorded %d failed sign-in reports from %s in the last minute. This does not confirm an account lock.",
				result.FailureCount, address),
			"brute_force")
	}

	if result.tellStuffing {
		f.raiseAlert(event, core.SeverityCritical,
			"Credential Stuffing Attack Detected",
			fmt.Sprintf("Sign-ins to %d different usernames failed from %s. This indicates a credential stuffing attack.",
				result.UniqueUsers, address),
			"credential_stuffing")
	}
}

func (f *Fortress) recordSpray(event *core.SecurityEvent, ip, username string) {
	person := f.person(event)
	f.sprayDet.RecordFailure(ip, person)
	if f.addresses.record(ip, person, false) && !f.loginTracker.WasRecentlyBlocked(ip) { // the fast attack was told
		f.raiseAlert(event, core.SeverityMedium,
			"Slow Password Spraying",
			fmt.Sprintf("Within a day, %s failed to sign in to %d or more accounts, and got into few or none. A patient attacker tries one common password on everyone. MITRE ATT&CK T1110.003.", ip, slowSprayAccounts),
			"slow_password_spray")
	}
	if f.addresses.trusted(ip) {
		return // an office or a shop where most people get in
	}
	if accounts := f.sprayDet.fromOne(ip); accounts > 0 {
		f.raiseAlert(event, core.SeverityCritical,
			"Password Spraying Attack Detected",
			fmt.Sprintf("Within ten minutes, %s failed to sign in to %d accounts. It tries a few common passwords on everyone. MITRE ATT&CK T1110.003.", cmp.Or(ip, "an unknown address"), accounts),
			"password_spray")
		return
	}
	if f.accounts.uses(person, ip) {
		return // someone mistyped a password at home
	}
	f.spreadDet.RecordFailure(ip, person)
	if spray := f.spreadDet.spread(); spray.Detected {
		// The latest address may belong to anyone, so nothing is blocked for this.
		observed := *event
		observed.ObservationOnly = true
		f.raiseAlert(&observed, core.SeverityCritical,
			"Password Spraying From Many Addresses",
			fmt.Sprintf("%d addresses failed to sign in to %d accounts within %s, with few tries each. "+
				"This gets around limits per address. The latest one is %s; look at the list of failed sign-ins for the others. MITRE ATT&CK T1110.003.",
				spray.UniqueIPs, spray.UniqueUsers, spray.TimeWindow, ip),
			"password_spray")
	}
}

func (f *Fortress) handleLoginSuccess(event *core.SecurityEvent) {
	ip := event.SourceIP
	username := getStringDetail(event, "username")
	sessionID := getStringDetail(event, "session_id")
	authMethod := getStringDetail(event, "auth_method")

	country, where := reportedPlace(event)
	if f.history != nil && country == "" {
		if country = f.history.places.Country(ip); country != "" {
			lat, lon, ok := countryCentroid(country)
			where = spot{lat, lon, ok}
		}
	}
	told := core.SeverityInfo // one sign-in, one alert about its place
	signs := f.attackSigns(event, username)
	oldDevice := f.oldDevice(event, ip, username) // before the sign-in forgives its failures
	tried := f.tried(event)
	used := f.accounts.uses(f.person(event), ip)
	f.recordClientSuccess(event, username)
	abroad := f.accounts.foreign(f.person(event), country) // before this sign-in adds it
	f.checkServiceSignIn(event, username, f.accounts.uses(f.person(event), ip))
	stranger, familiar := f.accounts.stranger(f.person(event), ip, country)
	if stranger && username != "" {
		told = f.factorSignIn(event, familiar)
	}
	f.checkRiskySignIn(event, username, stranger)
	f.checkLegacyClient(event, username)
	f.checkOldNTLM(event, username)
	if isPush(authMethod) {
		f.checkPushApproved(event, username)
	}
	guessed, farFrom := f.accounts.signedIn(f.person(event), ip, country, where)
	if n := namesOf(event); n.byID != "" && n.byName != "" {
		byName, _ := f.names.signedIn(n.byName, ip, "", spot{})
		guessed = guessed || byName && !used
	}
	f.addresses.record(ip, f.person(event), true)
	if farFrom != "" && username != "" {
		severity := core.SeverityMedium
		if provesDevice(authMethod) {
			severity = core.SeverityLow // the person's own key was there, so this is a VPN
		}
		told = max(told, severity)
		f.raiseAlert(event, severity,
			"Sign-in From A Distant New Country",
			fmt.Sprintf("%q signed in from %s sooner than anyone could travel there from %s, and never used that country before. A VPN does this too, so ask the person.",
				username, country, farFrom),
			"distant_login")
	}

	// Failures without an address come from anyone, so they say nothing here.
	if blocked := ip != "" && f.loginTracker.WasRecentlyBlocked(ip); blocked || guessed && username != "" {
		severity := core.SeverityHigh
		if !blocked && oldDevice {
			severity = core.SeverityLow
		}
		told = max(told, severity)
		about := event
		if !guessed && tried < 3 {
			about = core.WithoutProviderAccount(event) // perhaps a colleague of the guesser, behind the same address
		}
		f.raiseAlert(about, severity,
			"Successful Login After Brute Force",
			fmt.Sprintf("IP %s successfully logged in as %q after previous brute force attempts. Possible credential compromise.",
				ip, username),
			"post_bruteforce_login")
	}

	if f.history != nil {
		f.newPlace(event, username, country, signs, told)
	}

	// AitM detection: check for proxy indicators on successful login
	tlsFingerprint := getStringDetail(event, "tls_fingerprint")
	proxyHeaders := getStringDetail(event, "proxy_headers")
	loginLatency := getStringDetail(event, "login_latency_ms")
	aitmResult := f.aitmDet.AnalyzeLogin(ip, f.person(event), event.UserAgent, tlsFingerprint, proxyHeaders, loginLatency, authMethod)
	if aitmResult.Detected {
		f.raiseAlert(event, core.SeverityCritical,
			"Adversary-in-the-Middle (AitM) Proxy Detected",
			fmt.Sprintf("Login for user %q from %s shows AitM proxy indicators: %s. "+
				"Session tokens may be stolen in real-time. MITRE ATT&CK T1557.",
				username, ip, aitmResult.Reason),
			"aitm_proxy_detected")
	}

	if sessionID != "" {
		f.sessionMon.RegisterSession(core.HistoryKey(event, sessionID, ""), username, ip, country, event.UserAgent)
	}

	f.checkClientName(event)
	f.checkDeviceCode(event, abroad)

	f.loginTracker.ClearFailures(ip, username)
}

func (f *Fortress) handleLoginAttempt(event *core.SecurityEvent) {
	ip := event.SourceIP
	if f.loginTracker.IsLockedOut(ip) {
		f.raiseAlert(event, core.SeverityMedium,
			"Sign-in Attempt During a Local Risk Window",
			fmt.Sprintf("A sign-in attempt was reported from IP %s while its local detector risk window was active. This does not confirm that the attempt was blocked.", ip),
			"lockout_violation")
	}
}

func (f *Fortress) handleSessionActivity(event *core.SecurityEvent) {
	sessionID := getStringDetail(event, "session_id")
	if sessionID == "" {
		return
	}

	if movedOn.MatchString(getStringDetail(event, "reason")) {
		f.raiseAlert(event, core.SeverityMedium,
			"Session Continued Elsewhere Without A Sign-in",
			fmt.Sprintf("The session of %q went on from %s without a new sign-in there: %s. A stolen session looks like this. End it and let the person sign in again. MITRE ATT&CK T1550.004.", getStringDetail(event, "username"), event.SourceIP, truncate(getStringDetail(event, "reason"), 200)),
			"session_hijack")
	}

	currentIP := event.SourceIP
	currentUA := event.UserAgent
	currentCountry, _ := reportedPlace(event)

	anomaly := f.sessionMon.CheckAnomaly(core.HistoryKey(event, sessionID, ""), currentIP, currentCountry, currentUA)

	if anomaly.IPChanged {
		severity := core.SeverityHigh
		if anomaly.Roaming {
			severity = core.SeverityLow // a phone or laptop that changed networks
		} else if anomaly.SameProgram {
			severity = core.SeverityMedium // probably that too, but no source told the country
		}
		f.raiseAlert(event, severity,
			"Session Hijacking Suspected",
			fmt.Sprintf("Session source changed from %s to %s. Verify the change with the account owner.",
				anomaly.OriginalIP, currentIP),
			"session_hijack")
	}

	if anomaly.UAChanged {
		f.raiseAlert(event, core.SeverityMedium,
			"Session User-Agent Changed",
			"The reported user agent changed within the session. Verify the client change independently.",
			"session_ua_change")
	}

	if anomaly.ImpossibleTravel {
		f.raiseAlert(event, core.SeverityCritical,
			"Impossible Travel Detected",
			fmt.Sprintf("Session sources %s and %s were reported within %s. Check network routing and login history before attributing travel.",
				anomaly.OriginalIP, currentIP, anomaly.TimeDelta.String()),
			"impossible_travel")
	}
}

func (f *Fortress) handleMFAAttempt(event *core.SecurityEvent) {
	ip := event.SourceIP
	success := getStringDetail(event, "success") == "true"
	method := getStringDetail(event, "method")

	f.checkHandover(event)
	if isPush(method) {
		if username := getStringDetail(event, "username"); success {
			f.checkPushApproved(event, username)
		} else if username != "" {
			f.pushes.refused(f.person(event), ip, getStringDetail(event, "reason"))
		}
	}
	if success {
		f.loginTracker.RecordMFAFailure("passed " + core.AddressKey(ip))
	}
	if !success {
		f.checkRefusedPhish(event)
		// Many people share an office address, so one person's failures say more.
		who, limit := "Address "+ip, 5
		failures := f.loginTracker.RecordMFAFailure(ip)
		if username := getStringDetail(event, "username"); username != "" {
			own := f.loginTracker.RecordMFAFailure("person " + f.person(event))
			if own > limit || failures <= 3*limit {
				who, failures = fmt.Sprintf("%q", username), own
			} else {
				limit *= 3
			}
			if own <= limit && f.loginTracker.mfaCount("passed "+core.AddressKey(ip)) > failures {
				return // most people behind this address get it right
			}
		}
		if failures > limit {
			f.raiseAlert(event, core.SeverityHigh,
				"MFA Bypass Attempt",
				fmt.Sprintf("%s has %d failed second sign-in steps within an hour, the last with method %q from %s. Possible MFA bypass attack.",
					who, failures, method, ip),
				"mfa_bypass")
		}
		// MFA fatigue detection: rapid repeated push notifications
		if method == "push" && failures > 2*limit {
			f.raiseAlert(event, core.SeverityCritical,
				"MFA Fatigue Attack Detected",
				fmt.Sprintf("%s has %d refused or unanswered sign-in requests on the phone within an hour. An attacker keeps "+
					"sending them and hopes that one is approved. MITRE ATT&CK T1621.",
					who, failures),
				"mfa_fatigue")
		}
	}
}

// handleOAuthEvent detects OAuth token abuse, consent phishing, and token theft.
func (f *Fortress) handleOAuthEvent(event *core.SecurityEvent) {
	ip := event.SourceIP
	appID := getStringDetail(event, "app_id")
	appName := getStringDetail(event, "app_name")
	scopes := core.DetailList(event, "scopes", " ")
	user := getStringDetail(event, "username")
	grantType := getStringDetail(event, "grant_type")
	redirectURI := getStringDetail(event, "redirect_uri")

	if event.Type == "oauth_token" {
		country, _ := reportedPlace(event)
		f.checkDeviceCode(event, f.accounts.foreign(f.person(event), country))
	}
	result := f.oauthMon.Analyze(ip, appID, appName, scopes, user, grantType, redirectURI)

	// Tokens are renewed all day; only a grant asks the user for something.
	if result.ConsentPhishing && event.Type != "oauth_token" {
		f.raiseAlert(event, core.SeverityCritical,
			"OAuth Consent Phishing Detected",
			fmt.Sprintf("Suspicious OAuth consent request from app %q (ID: %s) to user %q. "+
				"Requesting excessive scopes: %s. Redirect URI: %s. "+
				"This may be a malicious app tricking users into granting access. MITRE ATT&CK T1528.",
				appName, appID, user, scopes, redirectURI),
			"consent_phishing")
	}

	if result.TokenAbuse {
		severity := core.SeverityHigh
		if result.HarmlessScopes || result.Learning {
			severity = core.SeverityLow // a new company app, or an app that was here before the engine
		}
		f.raiseAlert(event, severity,
			"OAuth Token Abuse Detected",
			fmt.Sprintf("App %q (ID: %s) received tokens unusually fast. %s. "+
				"Token used from %s. MITRE ATT&CK T1528.",
				appName, appID, result.Reason, ip),
			"oauth_token_abuse")
	}

	if result.ExcessiveScopes {
		f.raiseAlert(event, core.SeverityMedium,
			"Excessive OAuth Scope Request",
			fmt.Sprintf("App %q requesting broad OAuth scopes: %s for user %q. "+
				"Review whether this app needs this level of access.",
				appName, scopes, user),
			"excessive_oauth_scopes")
	}
}

// handleTokenUsage detects stolen token replay and API key abuse.
func (f *Fortress) handleTokenUsage(event *core.SecurityEvent) {
	if f.handleRevokedTokenReuse(event, "token_reuse_post_logout") {
		return
	}

	tokenID := getStringDetail(event, "token_id")
	ip := event.SourceIP
	user := getStringDetail(event, "username")
	action := getStringDetail(event, "action")

	if addsSignIn.MatchString(action+" "+getStringDetail(event, "app_name")) && f.codes.recent(f.person(event)) {
		f.raiseAlert(event, core.SeverityHigh,
			"Device Added Right After A Device Code Sign-in",
			fmt.Sprintf("%q got a token through a device code, and it was used from %s within an hour to add a device or sign-in method. Attackers send such codes by mail and then add their own device to stay in. Remove the device unless the person confirms it. MITRE ATT&CK T1098.005.", user, ip),
			"device_code_takeover")
	}

	if f.codes.bulkRead(f.person(event), ip, action) {
		f.raiseAlert(event, core.SeverityHigh,
			"Mail Or Files Read In Bulk After A Device Code Sign-in",
			fmt.Sprintf("%q got a token through a device code, and %s then used it to read %d or more messages or files within an hour. End all sessions of this person and find out what was read. MITRE ATT&CK T1528, T1114.002.", user, ip, bulkReads),
			"device_code_takeover")
	}

	if tokenID == "" {
		return
	}

	result := f.oauthMon.TrackTokenUsage(tokenID, ip, user, actionKind(action))

	if result.MultiIPUsage && result.tell {
		severity := core.SeverityCritical
		if event.Type == "api_key_usage" {
			severity = core.SeverityMedium // several servers often share one key
		}
		f.raiseAlert(event, severity,
			"Stolen Token Detected",
			fmt.Sprintf("Token %s for user %q is being used from %d different networks in %s. "+
				"Original IP: %s, current: %s. Somebody may have stolen it. MITRE ATT&CK T1528.",
				truncate(tokenID, 16), user, result.IPCount, result.TimeWindow,
				result.OriginalIP, ip),
			"stolen_token")
	}

	if result.AnomalousAction {
		severity := core.SeverityMedium
		if result.Learning {
			severity = core.SeverityLow
		}
		f.raiseAlert(event, severity,
			"Anomalous Token Activity",
			fmt.Sprintf("Token %s for user %q performing unusual action %q from %s. "+
				"This action has not been seen from this token before.",
				truncate(tokenID, 16), user, action, ip),
			"anomalous_token_activity")
	}
}

func (f *Fortress) handleJWTValidation(event *core.SecurityEvent) {
	f.checkUnsigned(event)
	f.handleRevokedTokenReuse(event, "token_reuse_post_logout")
}

func (f *Fortress) handleTokenRevocation(event *core.SecurityEvent) {
	jti := extractTokenIdentifier(event)
	if jti == "" || f.revokedJTIs == nil {
		return
	}
	f.revokedJTIs.Add(jti, f.clock.now())
}

func (f *Fortress) maybeRecordRevokedToken(event *core.SecurityEvent) {
	reason := strings.ToLower(getStringDetail(event, "reason"))
	action := strings.ToLower(getStringDetail(event, "action"))
	status := strings.ToLower(getStringDetail(event, "status"))
	if strings.Contains(reason, "revoked") || strings.Contains(reason, "logout") ||
		strings.Contains(action, "revoke") || strings.Contains(action, "logout") ||
		strings.Contains(status, "revoked") {
		f.handleTokenRevocation(event)
	}
}

func (f *Fortress) handleRevokedTokenReuse(event *core.SecurityEvent, alertType string) bool {
	jti := extractTokenIdentifier(event)
	if jti == "" || f.revokedJTIs == nil {
		return false
	}
	if _, ok := f.revokedJTIs.Get(jti); !ok {
		return false
	}

	f.raiseAlert(event, core.SeverityCritical,
		"Revoked JWT Reused After Logout",
		fmt.Sprintf("Token identifier %q was observed after explicit revocation/logout. "+
			"This indicates stateful JWT non-invalidation or token replay after session termination.",
			truncate(jti, 24)),
		alertType)
	return true
}

// handlePasswordSpray handles explicit password spray events from external detectors.
func (f *Fortress) handlePasswordSpray(event *core.SecurityEvent) {
	ip := event.SourceIP
	username := getStringDetail(event, "username")
	f.recordSpray(event, ip, username)
}

// handlePasskeyEvent detects passkey/FIDO2/WebAuthn security issues.
// Post-passkey, the attack surface shifts to session hijacking, downgrade
// attacks, and WebAuthn API hijacking.
// Ref: DEF CON 33 WebAuthn API hijacking, BleepingComputer FIDO downgrade 2025
func (f *Fortress) handlePasskeyEvent(event *core.SecurityEvent) {
	action := getStringDetail(event, "action")
	method := getStringDetail(event, "method")
	origin := getStringDetail(event, "origin")
	ip := event.SourceIP
	username := getStringDetail(event, "username")
	attestation := getStringDetail(event, "attestation")

	// Detect passkey registration from suspicious context
	if action == "register" || event.Type == "passkey_register" {
		f.checkHandover(event)
		// Multiple passkey registrations from same IP for different users = suspicious
		f.aitmDet.RecordPasskeyRegistration(ip, f.person(event))
		if f.aitmDet.IsPasskeyRegistrationAnomaly(ip) {
			severity := core.SeverityHigh
			if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().IsPrivate() {
				severity = core.SeverityLow // a welcome desk, or a proxy that hides the real addresses
			}
			f.raiseAlert(event, severity,
				"Suspicious Passkey Registration Pattern",
				fmt.Sprintf("IP %s has registered passkeys for multiple users. "+
					"This may indicate an attacker registering rogue passkeys via compromised sessions.",
					ip),
				"suspicious_passkey_registration")
		}

		if f.codes.recent(f.person(event)) {
			f.raiseAlert(event, core.SeverityHigh,
				"Passkey Added Right After A Device Code Sign-in",
				fmt.Sprintf("%q got a token through a device code and added a passkey from %s within an hour. Attackers send such codes by mail and then add their own passkey to stay in. Remove the passkey unless the person confirms it. MITRE ATT&CK T1098.005.", username, ip),
				"device_code_takeover")
		}

		// No attestation = self-attestation, lower trust
		if attestation == "none" || attestation == "self" {
			f.raiseAlert(event, core.SeverityLow,
				"Passkey Registered Without Attestation",
				fmt.Sprintf("User %q registered a passkey from %s without hardware attestation. "+
					"Self-attested passkeys provide weaker device binding guarantees.",
					username, ip),
				"passkey_no_attestation")
		}
	}

	// Detect origin mismatch (WebAuthn API hijacking indicator)
	expectedOrigin := getStringDetail(event, "expected_origin")
	if origin != "" && expectedOrigin != "" && origin != expectedOrigin {
		f.raiseAlert(event, core.SeverityCritical,
			"WebAuthn Origin Mismatch Detected",
			fmt.Sprintf("Passkey ceremony for user %q has origin mismatch: expected %q, got %q. "+
				"This indicates a WebAuthn API hijacking attack. Ref: DEF CON 33.",
				username, expectedOrigin, origin),
			"webauthn_origin_mismatch")
	}

	// Detect downgrade from passkey to weaker method
	if method != "" && (method == "password" || method == "otp" || method == "sms") {
		previousMethod := getStringDetail(event, "previous_method")
		if previousMethod == "passkey" || previousMethod == "fido2" || previousMethod == "webauthn" {
			f.raiseAlert(event, core.SeverityHigh,
				"Authentication Downgrade from Passkey",
				fmt.Sprintf("User %q downgraded from %s to %s. "+
					"AitM proxies force downgrades by spoofing unsupported user agents. "+
					"Ref: Silverfort FIDO downgrade research 2025.",
					username, previousMethod, method),
				"passkey_downgrade")
		}
	}
}

// handleAuthDowngrade detects forced authentication method downgrades.
func (f *Fortress) handleAuthDowngrade(event *core.SecurityEvent) {
	username := getStringDetail(event, "username")
	fromMethod := getStringDetail(event, "from_method")
	toMethod := getStringDetail(event, "to_method")
	reason := getStringDetail(event, "reason")
	ip := event.SourceIP

	severity := core.SeverityMedium
	// Downgrade from phishing-resistant to phishable = high severity
	phishingResistant := map[string]bool{"passkey": true, "fido2": true, "webauthn": true, "hardware_key": true}
	if phishingResistant[strings.ToLower(fromMethod)] && !phishingResistant[strings.ToLower(toMethod)] {
		severity = core.SeverityHigh
	}

	f.raiseAlert(event, severity,
		"Authentication Method Downgrade",
		fmt.Sprintf("User %q authentication downgraded from %s to %s (reason: %s) from IP %s. "+
			"Forced downgrades are a common AitM proxy technique.",
			username, fromMethod, toMethod, reason, ip),
		"auth_method_downgrade")
}

func (f *Fortress) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	newEvent.SourceIP = event.SourceIP
	newEvent.UserAgent = event.UserAgent
	newEvent.Details["original_event_id"] = event.ID

	if f.bus != nil {
		_ = f.bus.PublishEvent(newEvent)
	}
	alert := core.NewAlert(newEvent, title, description)
	alert.Mitigations = getAuthMitigations(alertType)
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// ---------------------------------------------------------------------------
// LoginTracker — brute force and credential stuffing detection
// ---------------------------------------------------------------------------

type LoginTracker struct {
	clock             *eventClock
	mu                sync.RWMutex
	failures          *lru.Cache[string, *failureRecord] // by address and source of the time
	userFailures      *lru.Cache[string, *failureRecord]
	mfaFailures       *lru.Cache[string, mfaFailure]
	lockouts          *lru.Cache[string, time.Time]
	maxPerMinute      int
	stuffingThreshold int
	lockoutDuration   time.Duration
}

type mfaFailure struct {
	count int
	since time.Time
}

type failureRecord struct {
	count       int
	uniqueUsers map[string]bool
	window      time.Time
	lastSeen    time.Time

	toldFailures, toldUsers int // the numbers in the latest alerts
	blocked                 bool
}

type LoginResult struct {
	BruteForce         bool
	CredentialStuffing bool
	FailureCount       int
	UniqueUsers        int

	tellBruteForce, tellStuffing bool
}

func NewLoginTracker(maxPerMinute, stuffingThreshold int, lockoutDuration time.Duration) *LoginTracker {
	fCache, _ := lru.New[string, *failureRecord](50000)
	uCache, _ := lru.New[string, *failureRecord](50000)
	mCache, _ := lru.New[string, mfaFailure](50000)
	lCache, _ := lru.New[string, time.Time](50000)
	return &LoginTracker{
		failures:          fCache,
		userFailures:      uCache,
		mfaFailures:       mCache,
		lockouts:          lCache,
		maxPerMinute:      maxPerMinute,
		stuffingThreshold: stuffingThreshold,
		lockoutDuration:   lockoutDuration,
	}
}

func (lt *LoginTracker) RecordFailure(ip, username string) LoginResult {
	lt.mu.Lock()
	defer lt.mu.Unlock()

	now := lt.clock.now()
	result := LoginResult{}

	key := failureKey(ip, lt.clock.source())
	rec, exists := lt.failures.Get(key)
	if !exists || now.Sub(rec.window).Abs() > time.Minute {
		rec = &failureRecord{uniqueUsers: make(map[string]bool), window: now}
		lt.failures.Add(key, rec)
	}

	if username != "" && len(rec.uniqueUsers) < max(100, lt.stuffingThreshold) { // bounds the memory
		rec.uniqueUsers[username] = true
	}

	rec.count++
	rec.lastSeen = now

	// What other sources say about the same minute counts too.
	same := []*failureRecord{rec}
	users := rec.uniqueUsers
	for other := range lt.of(ip) {
		if other == rec || now.Sub(other.window).Abs() > time.Minute {
			continue
		}
		if len(same) == 1 {
			users = maps.Clone(users)
		}
		same = append(same, other)
		maps.Copy(users, other.uniqueUsers)
	}
	toldFailures, toldUsers := 0, 0
	for _, r := range same {
		result.FailureCount += r.count
		toldFailures, toldUsers = max(toldFailures, r.toldFailures), max(toldUsers, r.toldUsers)
	}
	result.UniqueUsers = len(users)

	// A record lasts a minute, so an attack that goes on is told again, and a
	// block that failed gets another try.
	if result.FailureCount >= lt.maxPerMinute {
		result.BruteForce = true
		result.tellBruteForce = core.WorthTelling(result.FailureCount, &toldFailures)
		lt.lockouts.Add(ip, now.Add(lt.lockoutDuration))
	}
	if result.UniqueUsers >= lt.stuffingThreshold {
		result.CredentialStuffing = true
		result.tellStuffing = core.WorthTelling(result.UniqueUsers, &toldUsers)
	}
	for _, r := range same {
		r.toldFailures, r.toldUsers, r.blocked = toldFailures, toldUsers, r.blocked || result.BruteForce
	}
	return result
}

func failureKey(ip, source string) string {
	if source == "" {
		return ip
	}
	return ip + " " + source
}

// of is every record of an address.
func (lt *LoginTracker) of(ip string) iter.Seq[*failureRecord] {
	return func(yield func(*failureRecord) bool) {
		if r, ok := lt.failures.Peek(ip); ok && !yield(r) {
			return
		}
		for _, source := range lt.clock.all() {
			if r, ok := lt.failures.Peek(failureKey(ip, source)); ok && !yield(r) {
				return
			}
		}
	}
}

// RecordMFAFailure counts within an hour, for an address or a person.
func (lt *LoginTracker) RecordMFAFailure(key string) int {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	val, _ := lt.mfaFailures.Get(key)
	if lt.clock.since(val.since) > time.Hour {
		val = mfaFailure{since: lt.clock.now()}
	}
	val.count++
	lt.mfaFailures.Add(key, val)
	return val.count
}

func (lt *LoginTracker) mfaCount(key string) int {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if val, ok := lt.mfaFailures.Get(key); ok && lt.clock.since(val.since) <= time.Hour {
		return val.count
	}
	return 0
}

func (lt *LoginTracker) IsLockedOut(ip string) bool {
	lt.mu.RLock()
	defer lt.mu.RUnlock()
	lockoutEnd, exists := lt.lockouts.Get(ip)
	return exists && lt.clock.now().Before(lockoutEnd)
}

func (lt *LoginTracker) WasRecentlyBlocked(ip string) bool {
	lt.mu.RLock()
	defer lt.mu.RUnlock()
	for rec := range lt.of(ip) {
		if rec.blocked && lt.clock.since(rec.lastSeen) < 10*time.Minute {
			return true
		}
	}
	return false
}

func (lt *LoginTracker) ClearFailures(ip, username string) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	lt.failures.Remove(ip)
	for _, source := range lt.clock.all() {
		lt.failures.Remove(failureKey(ip, source))
	}
	lt.mfaFailures.Remove(ip)
}

// ---------------------------------------------------------------------------
// SessionMonitor — session hijacking and impossible travel detection
// ---------------------------------------------------------------------------

type SessionMonitor struct {
	clock    *eventClock
	mu       sync.RWMutex
	sessions *lru.Cache[string, *sessionRecord]
}

type sessionRecord struct {
	username  string
	ip        string
	country   string
	userAgent string
	created   time.Time
	lastSeen  time.Time
	places    map[string]bool // where the session was before; an IPv6 network is one place
}

type SessionAnomaly struct {
	IPChanged        bool
	UAChanged        bool
	ImpossibleTravel bool
	Roaming          bool // the same program, still in the same country
	SameProgram      bool
	OriginalIP       string
	OriginalUA       string
	TimeDelta        time.Duration
}

func NewSessionMonitor() *SessionMonitor {
	sCache, _ := lru.New[string, *sessionRecord](100000)
	return &SessionMonitor{sessions: sCache}
}

func (sm *SessionMonitor) RegisterSession(sessionID, username, ip, country, userAgent string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.sessions.Add(sessionID, &sessionRecord{
		username: username, ip: ip, country: country,
		userAgent: userAgent, created: sm.clock.now(), lastSeen: sm.clock.now(),
		places: map[string]bool{core.AddressKey(ip): true},
	})
}

func (sm *SessionMonitor) CheckAnomaly(sessionID, currentIP, currentCountry, currentUA string) SessionAnomaly {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	anomaly := SessionAnomaly{}
	rec, exists := sm.sessions.Get(sessionID)
	if !exists {
		return anomaly
	}

	timeDelta := sm.clock.since(rec.lastSeen)
	anomaly.OriginalIP = rec.ip
	anomaly.OriginalUA = rec.userAgent
	anomaly.TimeDelta = timeDelta

	// Browsers go back and forth between IPv4 and IPv6, and change the second
	// half of an IPv6 address every day.
	place := core.AddressKey(currentIP)
	if currentIP != "" && rec.ip != "" && !rec.places[place] {
		if len(rec.places) < 100 {
			rec.places[place] = true
		}
		anomaly.IPChanged = true
		anomaly.SameProgram = currentUA != "" && currentUA == rec.userAgent
		prevCountry := rec.country
		anomaly.Roaming = currentUA != "" && currentUA == rec.userAgent && currentCountry != "" && currentCountry == prevCountry
		if prevCountry != "" && currentCountry != "" && prevCountry != currentCountry {
			prevLat, prevLon, prevOk := countryCentroid(prevCountry)
			curLat, curLon, curOk := countryCentroid(currentCountry)
			if prevOk && curOk {
				distKm := haversineDistance(prevLat, prevLon, curLat, curLon)
				maxTravelKm := timeDelta.Hours() * 1000
				if distKm > maxTravelKm && distKm > 500 {
					anomaly.ImpossibleTravel = true
				}
			} else if timeDelta < 5*time.Minute {
				anomaly.ImpossibleTravel = true
			}
		}
	}

	if currentUA != "" && rec.userAgent != "" && currentUA != rec.userAgent {
		anomaly.UAChanged = true
	}

	rec.ip = cmp.Or(currentIP, rec.ip)
	rec.userAgent = cmp.Or(currentUA, rec.userAgent)
	rec.lastSeen = sm.clock.now()
	if currentCountry != "" {
		rec.country = currentCountry
	}
	sm.sessions.Add(sessionID, rec) // Update the LRU cache with the modified record
	return anomaly
}

func (sm *SessionMonitor) CleanupLoop(ctx context.Context) {
	// LRU cache handles cleanup automatically based on size.
	// No explicit time-based cleanup loop needed for sessions.
}

// ---------------------------------------------------------------------------
// OAuthMonitor — OAuth token abuse, consent phishing, token theft detection
// ---------------------------------------------------------------------------

type OAuthMonitor struct {
	clock      *eventClock
	started    time.Time
	mu         sync.Mutex
	appGrants  map[string]*oauthAppProfile // key: appID
	tokenUsage *lru.Cache[string, *tokenProfile]
}

type oauthAppProfile struct {
	grantCount  int
	uniqueUsers map[string]bool
	scopes      map[string]bool
	firstSeen   time.Time
	lastSeen    time.Time
}

type tokenProfile struct {
	user      string
	ips       map[string]time.Time
	actions   map[string]bool
	firstIP   string
	firstSeen time.Time
	lastSeen  time.Time
	told      int // the number of addresses in the latest alert
}

type OAuthResult struct {
	ConsentPhishing bool
	TokenAbuse      bool
	ExcessiveScopes bool
	HarmlessScopes  bool // every scope is known and none is dangerous
	Learning        bool // the app was seen in the first day of this engine
	Reason          string
}

type TokenUsageResult struct {
	MultiIPUsage    bool
	AnomalousAction bool
	Learning        bool // the first day of this token, when most calls are new
	IPCount         int
	tell            bool
	OriginalIP      string
	TimeWindow      string
}

func NewOAuthMonitor() *OAuthMonitor {
	tokens, _ := lru.New[string, *tokenProfile](50000)
	return &OAuthMonitor{
		started:    time.Now(),
		appGrants:  make(map[string]*oauthAppProfile),
		tokenUsage: tokens,
	}
}

func (om *OAuthMonitor) Analyze(ip, appID, appName, scopes, user, grantType, redirectURI string) OAuthResult {
	om.mu.Lock()
	defer om.mu.Unlock()

	result := OAuthResult{}
	now := om.clock.now()

	// Track app grants
	profile, exists := om.appGrants[appID]
	if !exists {
		profile = &oauthAppProfile{
			uniqueUsers: make(map[string]bool),
			scopes:      make(map[string]bool),
			firstSeen:   now,
		}
		om.appGrants[appID] = profile
	}
	profile.grantCount++
	profile.lastSeen = now
	if user != "" && len(profile.uniqueUsers) < 1000 {
		profile.uniqueUsers[user] = true
	}
	for _, s := range strings.Split(scopes, " ") {
		s = strings.TrimSpace(s)
		if s != "" && len(profile.scopes) < 1000 {
			profile.scopes[s] = true
		}
	}

	// Consent phishing: new app requesting dangerous scopes from many users quickly
	dangerousScopes := map[string]bool{
		"mail.read": true, "mail.readwrite": true, "mail.send": true,
		"files.readwrite.all": true, "directory.readwrite.all": true,
		"user.readwrite.all": true, "sites.readwrite.all": true,
		"mailboxsettings.readwrite": true, "contacts.readwrite": true,
		"calendars.readwrite": true, "offline_access": true,
	}

	dangerousCount := 0
	for s := range profile.scopes {
		if dangerousScopes[strings.ToLower(s)] {
			dangerousCount++
		}
	}

	if dangerousCount >= 3 && profile.grantCount >= 3 &&
		now.Sub(profile.firstSeen) < 1*time.Hour {
		result.ConsentPhishing = true
	}

	// Excessive scopes
	if dangerousCount >= 4 || len(profile.scopes) >= 8 {
		result.ExcessiveScopes = true
	}

	result.HarmlessScopes = len(profile.scopes) > 0 && dangerousCount == 0
	result.Learning = profile.firstSeen.Sub(om.started) < 24*time.Hour

	// Token abuse: rapid grants to many users
	if profile.grantCount > 20 && len(profile.uniqueUsers) > 10 &&
		now.Sub(profile.firstSeen) < 30*time.Minute {
		result.TokenAbuse = true
		result.Reason = fmt.Sprintf("Rapid OAuth grants: %d grants to %d users in %s",
			profile.grantCount, len(profile.uniqueUsers),
			now.Sub(profile.firstSeen).Round(time.Second))
	}

	return result
}

func (om *OAuthMonitor) TrackTokenUsage(tokenID, ip, user, action string) TokenUsageResult {
	om.mu.Lock()
	defer om.mu.Unlock()

	result := TokenUsageResult{}
	now := om.clock.now()

	profile, exists := om.tokenUsage.Get(tokenID)
	if !exists || now.Sub(profile.lastSeen) > 24*time.Hour {
		profile = &tokenProfile{
			user:      user,
			ips:       make(map[string]time.Time),
			actions:   make(map[string]bool),
			firstIP:   ip,
			firstSeen: now,
		}
		om.tokenUsage.Add(tokenID, profile)
	}
	profile.lastSeen = now
	if place := core.AddressKey(ip); ip != "" && (len(profile.ips) < 1000 || !profile.ips[place].IsZero()) {
		profile.ips[place] = now
	}

	// Check for anomalous action (new action not seen before)
	if action != "" {
		// A key with so many kinds of calls has no habit to break.
		if full := len(profile.actions) >= 500; !full && len(profile.actions) > 5 && !profile.actions[action] {
			result.AnomalousAction = true
			result.Learning = now.Sub(profile.firstSeen) < 24*time.Hour
		} else if full {
			return om.addresses(profile, result, now)
		}
		profile.actions[action] = true
	}

	return om.addresses(profile, result, now)
}

// addresses adds what the places tell that a token was used from.
func (om *OAuthMonitor) addresses(profile *tokenProfile, result TokenUsageResult, now time.Time) TokenUsageResult {
	// Three networks within an hour. Over a week every phone has more than that.
	for ip, used := range profile.ips {
		if now.Sub(used) > time.Hour {
			delete(profile.ips, ip)
		}
	}
	// A phone or a laptop has one address of each kind at the same time, so one
	// pair is one place.
	v6 := 0
	for ip := range profile.ips {
		if strings.Contains(ip, ":") {
			v6++
		}
	}
	result.IPCount = len(profile.ips) - min(1, v6, len(profile.ips)-v6)
	result.OriginalIP = profile.firstIP
	result.TimeWindow = min(now.Sub(profile.firstSeen), time.Hour).Round(time.Second).String()
	if result.IPCount >= 3 {
		result.MultiIPUsage = true
		result.tell = core.WorthTelling(result.IPCount, &profile.told)
	} else {
		profile.told = 0
	}

	return result
}

func (om *OAuthMonitor) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			om.mu.Lock()
			// Forgetting an app overnight would make it new every morning.
			cutoff := time.Now().Add(-30 * 24 * time.Hour)
			if len(om.appGrants) > 10000 {
				cutoff = time.Now().Add(-time.Hour)
			}
			for id, p := range om.appGrants {
				if p.lastSeen.Before(cutoff) {
					delete(om.appGrants, id)
				}
			}
			tokenCutoff := time.Now().Add(-24 * time.Hour)
			for _, id := range om.tokenUsage.Keys() {
				if p, ok := om.tokenUsage.Peek(id); ok && p.lastSeen.Before(tokenCutoff) {
					om.tokenUsage.Remove(id)
				}
			}
			om.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// PasswordSprayDetector — detects distributed low-and-slow password spraying
// ---------------------------------------------------------------------------

type SprayResult struct {
	Detected        bool
	UniqueIPs       int
	UniqueUsers     int
	UniquePasswords int
	TimeWindow      string
}

// ---------------------------------------------------------------------------
// AitMDetector — Adversary-in-the-Middle proxy detection
// ---------------------------------------------------------------------------

// AitMDetector identifies AitM/reverse-proxy phishing attacks that intercept
// session tokens in real-time. These attacks bypass MFA including passkeys by
// proxying the entire authentication flow.
// Ref: keepnetlabs.com AitM research 2025, Silverfort FIDO downgrade 2025
type AitMDetector struct {
	clock                *eventClock
	mu                   sync.Mutex
	passkeyRegistrations *lru.Cache[string, *passkeyRegRecord]
	signedIn             *lru.Cache[string, map[string]bool] // IP -> users who signed in there, at most 500
	// Known AitM proxy TLS fingerprints and indicators
	suspiciousFingerprints map[string]bool
}

type passkeyRegRecord struct {
	Users     map[string]bool
	FirstSeen time.Time
}

type AitMResult struct {
	Detected bool
	Reason   string
}

func NewAitMDetector() *AitMDetector {
	pCache, _ := lru.New[string, *passkeyRegRecord](50000)
	users, _ := lru.New[string, map[string]bool](20000)
	return &AitMDetector{
		passkeyRegistrations: pCache,
		signedIn:             users,
		suspiciousFingerprints: map[string]bool{
			// Known AitM toolkit fingerprints (Evilginx, Modlishka, Muraena, EvilnoVNC)
			"evilginx": true, "modlishka": true, "muraena": true,
			"evilnovnc": true, "caffeine": true, "greatness": true,
			"tycoon2fa": true, "dadsec": true, "storm-1575": true,
		},
	}
}

func (ad *AitMDetector) AnalyzeLogin(ip, username, userAgent, tlsFingerprint, proxyHeaders, loginLatency, authMethod string) AitMResult {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if ip != "" && username != "" {
		users, _ := ad.signedIn.Get(ip)
		if users == nil {
			users = map[string]bool{}
			ad.signedIn.Add(ip, users)
		}
		if len(users) < 500 {
			users[username] = true
		}
	}

	result := AitMResult{}
	indicators := []string{}

	// Check for known AitM proxy TLS fingerprints
	if tlsFingerprint != "" && ad.suspiciousFingerprints[strings.ToLower(tlsFingerprint)] {
		indicators = append(indicators, "known AitM proxy TLS fingerprint: "+tlsFingerprint)
	}

	// Check for proxy header artifacts
	proxyLower := strings.ToLower(proxyHeaders)
	if strings.Contains(proxyLower, "x-forwarded-for") && strings.Contains(proxyLower, "x-real-ip") {
		indicators = append(indicators, "dual proxy headers (X-Forwarded-For + X-Real-IP)")
	}
	if strings.Contains(proxyLower, "via:") {
		indicators = append(indicators, "Via header present indicating proxy")
	}

	// Abnormal login latency (AitM proxies add measurable latency)
	if loginLatency != "" {
		latencyMs := 0
		fmt.Sscanf(loginLatency, "%d", &latencyMs)
		if latencyMs > 2000 {
			indicators = append(indicators, fmt.Sprintf("high login latency: %dms (AitM proxy overhead)", latencyMs))
		}
	}

	if len(indicators) >= 2 {
		result.Detected = true
		result.Reason = strings.Join(indicators, "; ")
	}

	return result
}

func (ad *AitMDetector) RecordPasskeyRegistration(ip, username string) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	rec, exists := ad.passkeyRegistrations.Get(ip)
	if !exists || ad.clock.since(rec.FirstSeen) > time.Hour {
		rec = &passkeyRegRecord{Users: make(map[string]bool), FirstSeen: ad.clock.now()}
		ad.passkeyRegistrations.Add(ip, rec)
	}
	rec.Users[username] = true
}

func (ad *AitMDetector) IsPasskeyRegistrationAnomaly(ip string) bool {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	rec, exists := ad.passkeyRegistrations.Get(ip)
	if !exists {
		return false
	}
	// An office shares one address. There, only a few of those who sign in
	// register a passkey in the same hour; a thief registers for all of them.
	users, _ := ad.signedIn.Get(ip)
	return len(rec.Users) >= 3 && len(rec.Users)*2 > len(users)
}

// ---------------------------------------------------------------------------
// Contextual Mitigations
// ---------------------------------------------------------------------------

func getAuthMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	switch alertType {
	case "account_handover":
		return []string{
			"Lock the account, and call the person on a number you already know",
			"Remove the new second factor, and end all sessions",
			"Check every account that the same help desk person reset today",
			"Let the help desk confirm a caller in person or through their manager",
		}
	case "session_used_after_end", "session_user_conflict":
		return []string{
			"Revoke the session at the identity provider and in each application that accepts it",
			"Ask the account owner whether they recognize the activity",
			"Check that applications reject a session after the identity provider ends it",
		}
	case "saml_structure_violation":
		return []string{
			"Reject ambiguous SAML structures and validate against trusted local schemas",
			"Verify the exact Response or Assertion signature with the configured IdP key before using claims",
			"Validate issuer, audience, destination, request binding, expiry, and replay at the service provider",
		}
	case "brute_force":
		return []string{
			"Implement progressive account lockout with exponential backoff",
			"Deploy CAPTCHA after repeated failures",
			"Consider IP-based rate limiting at the WAF/load balancer level",
		}
	case "credential_stuffing":
		return []string{
			"Deploy credential breach detection (check passwords against known breach databases)",
			"Require MFA for all accounts, preferably passkeys/FIDO2",
			"Implement bot detection and device fingerprinting",
		}
	case "post_bruteforce_login":
		return []string{
			"Force password reset for the compromised account",
			"Review account activity for unauthorized changes",
			"Enable MFA if not already active",
		}
	case "session_hijack", "session_ua_change":
		return []string{
			"Implement session token binding to TLS channel (RFC 8471)",
			"Use short-lived session tokens with frequent rotation",
			"Bind sessions to device fingerprint and IP range",
		}
	case "impossible_travel":
		return []string{
			"Require step-up authentication for geographically anomalous access",
			"Implement risk-based authentication that considers location history",
			"Alert the user about access from an unexpected location",
		}
	case "mfa_bypass", "mfa_fatigue":
		return []string{
			"Migrate from push-based MFA to phishing-resistant methods (passkeys/FIDO2)",
			"Implement number matching for push notifications",
			"Rate-limit MFA push notifications per user",
		}
	case "consent_phishing", "oauth_token_abuse", "excessive_oauth_scopes":
		return []string{
			"Restrict OAuth app registrations to admin-approved apps only",
			"Implement OAuth scope review and approval workflows",
			"Monitor for apps requesting dangerous scope combinations",
		}
	case "stolen_token", "anomalous_token_activity":
		return []string{
			"Implement token binding to prevent replay from different IPs",
			"Use short-lived tokens with refresh token rotation",
			"Deploy token revocation on anomaly detection",
		}
	case "password_spray":
		return []string{
			"Implement smart lockout that locks the password, not the account",
			"Deploy IP reputation scoring for authentication endpoints",
			"Require passkeys/FIDO2 to eliminate password-based attacks entirely",
		}
	case "aitm_proxy_detected":
		return []string{
			"Deploy phishing-resistant authentication (passkeys/FIDO2 with origin binding)",
			"Implement TLS token binding (RFC 8471) to prevent session token theft",
			"Monitor for known AitM proxy TLS fingerprints at the network edge",
			"Enforce Conditional Access policies that block legacy auth protocols",
		}
	case "suspicious_passkey_registration":
		return []string{
			"Require identity verification before passkey registration",
			"Limit passkey registrations per IP per time window",
			"Send out-of-band notification to user on new passkey registration",
		}
	case "passkey_no_attestation":
		return []string{
			"Consider requiring hardware attestation for high-privilege accounts",
			"Log attestation level for audit and risk scoring purposes",
		}
	case "webauthn_origin_mismatch":
		return []string{
			"Reject WebAuthn ceremonies with origin mismatches immediately",
			"Implement strict origin validation in the relying party",
			"Alert security team — this is a strong indicator of active attack",
		}
	case "passkey_downgrade", "auth_method_downgrade":
		return []string{
			"Block authentication downgrades for accounts with passkeys enrolled",
			"If downgrade is necessary, require additional verification step",
			"Monitor for user-agent spoofing that triggers downgrade paths",
		}
	case "ptr_spoofing":
		return []string{
			"Validate PTR records against forward DNS (A/AAAA) before trusting hostname claims",
			"Do not use reverse DNS for authorization decisions without forward confirmation",
			"Implement allowlists for trusted hostnames in authentication policies",
		}
	case "slow_password_spray":
		return []string{
			"Block the address",
			"Check the accounts it tried for sign-ins that worked",
			"Require a second factor for everyone",
		}
	case "device_code_takeover":
		return []string{
			"Remove the new passkey and end all sessions of this person",
			"Ask the person whether they typed a code from a message",
			"Turn off sign-in by device code for people who do not need it",
		}
	default:
		return []string{
			"Review authentication logs for suspicious patterns",
			"Enforce multi-factor authentication",
			"Monitor for credential compromise indicators",
		}
	}
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

func extractTokenIdentifier(event *core.SecurityEvent) string {
	if jti := getStringDetail(event, "jti"); jti != "" {
		return jti
	}
	if tokenID := getStringDetail(event, "token_id"); tokenID != "" {
		return tokenID
	}
	if claims := getStringDetail(event, "claims"); claims != "" {
		if jti := extractJSONField(claims, "jti"); jti != "" {
			return jti
		}
	}
	if token := getStringDetail(event, "token"); token != "" {
		if jti := extractJWTJTI(token); jti != "" {
			return jti
		}
	}
	return ""
}

func extractJSONField(jsonLike, key string) string {
	needle := `"` + key + `"`
	idx := strings.Index(jsonLike, needle)
	if idx < 0 {
		return ""
	}
	rest := jsonLike[idx+len(needle):]
	colon := strings.Index(rest, ":")
	if colon < 0 {
		return ""
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if !strings.HasPrefix(rest, `"`) {
		return ""
	}
	rest = rest[1:]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func extractJWTJTI(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	return extractJSONField(string(payload), "jti")
}

func getIntSetting(settings map[string]interface{}, key string, defaultVal int) int {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case int:
			return v
		case float64:
			return int(v)
		}
	}
	return defaultVal
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}

func haversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371.0
	dLat := (lat2 - lat1) * math.Pi / 180
	dLon := (lon2 - lon1) * math.Pi / 180
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1*math.Pi/180)*math.Cos(lat2*math.Pi/180)*
			math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return R * c
}

func countryCentroid(code string) (lat, lon float64, ok bool) {
	return core.CountryCenter(code)
}
