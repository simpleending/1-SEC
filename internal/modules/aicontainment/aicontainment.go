package aicontainment

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/tokenvault"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

const ModuleName = "ai_containment"

// Heuristic detectors for hostile content inside structured tool payloads (prompt
// injection / tool-integration abuse). Regex-only — aligns with zero-external-deps
// architecture — not a semantic SQL or shell parser.

var (
	agentToolShellPrimitiveRX = regexp.MustCompile(
		`(?is)(?:bash|\bsh\b|zsh|dash)\s+-c|` +
			`/bin/(?:bash|sh|dash|zsh)\b|` +
			`/usr/bin/(?:bash|sh|dash|zsh)\b|` +
			`powershell(?:\.exe)?|` +
			`\bpwsh\.exe|` +
			`cmd\.exe|` +
			`invoke-expression|\biex\b|` +
			`(?:^|[^\w])(?:-enc|--encoded(?:command)?|--e\s)` +
			`|` +
			`\b(?:os\.system|subprocess|Popen)\b|` +
			`\bspawn\s*\(|` +
			`(?:^|[^\w])(?:child_process(?:\.\w+)?|require\s*\(\s*['"]child_process['"]\))|` +
			`Process\.Start|` +
			`python(?:3)?\s+-c|` +
			`perl\s+-e|` +
			`ruby\s+-e|` +
			`php\s+-r`,
	)

	agentToolDangerPipeRX = regexp.MustCompile(
		`(?is)\|\s*(?:curl|wget|nc\b|netcat|bash|/\w*bin/sh|powershell|socat\b|perl|python\d?\s+|ruby\s+)\b`)

	agentToolDestructiveSQLRX = regexp.MustCompile(
		`(?is);\s*\b(?:drop|truncate|alter\s+role|grant\s|revoke\s|execute\s+|exec\s+)(?:[^\n;]{1,480})`)

	agentToolHeavySubshellRX = regexp.MustCompile(
		`\$\([^)]{4,440}\)`, // command substitution payloads
	)

	agentToolSubshellInnerRiskRX = regexp.MustCompile(
		`(?is)(?:curl|wget|powershell|/\w*bin/sh|\bbash\b|\bsh\b|nc\b|netcat|` +
			`perl\b|python\d?\s+|ruby\b|chmod\b|chown\b|\brm\s+-|mkfifo)`,
	)

	agentToolURIRX = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]{1,31}:(?://)?[^\s"'<>]+`)
)

var unsafeAgentURISchemes = map[string]struct{}{
	"dict":   {},
	"expect": {},
	"file":   {},
	"gopher": {},
	"jar":    {},
	"local":  {},
	"nfs":    {},
	"smb":    {},
}

// Containment is the AI Agent Containment module providing action policy monitoring,
// tool-use monitoring, autonomous behavior detection, shadow AI detection,
// MCP tool poisoning detection, goal hijacking detection, memory poisoning
// detection, cascading failure monitoring, and rogue agent detection.
//
// Aligned with OWASP Agentic AI Top 10 (2025-2026):
//
//	ASI01 - Agent Goal Hijack
//	ASI02 - Tool Misuse
//	ASI03 - Identity Abuse (via privilege escalation tracking)
//	ASI04 - Supply Chain Vulnerabilities (MCP rug pulls)
//	ASI06 - Memory Poisoning
//	ASI08 - Cascading Failures
//	ASI10 - Rogue Agents
type Containment struct {
	core.InputMonitor
	logger         zerolog.Logger
	bus            *core.EventBus
	pipeline       *core.AlertPipeline
	cfg            *core.Config
	ctx            context.Context
	cancel         context.CancelFunc
	policyEng      *PolicyEngine
	shadowDet      *ShadowAIDetector
	agentTracker   *AgentTracker
	toolIntegrity  *ToolIntegrityMonitor
	goalMonitor    *GoalHijackMonitor
	memoryMonitor  *MemoryPoisonMonitor
	cascadeMonitor *CascadeFailureMonitor
	// Agentic web access monitors (2026)
	webFetchMonitor   *AgentWebFetchMonitor
	paymentMonitor    *AgentPaymentMonitor
	markdownScanner   *MarkdownIngestionScanner
	delegationTracker *DelegationChainTracker
	// Auth0 Token Vault — secure token delegation for AI agents (opt-in)
	tokenVault *tokenvault.TokenVault
	roleChecks roleChecks
	keyUse     *keyUse
	asked      *lru.Cache[string, string]        // scopes of the last token request
	misled     *lru.Cache[string, time.Time]     // agents that read orders from a stranger
	unasked    *lru.Cache[string, time.Time]     // agents that switched off their approval question
	rights     *lru.Cache[string, []string]      // what each spawned agent was given
	probes     *lru.Cache[string, *loggingProbe] // keys that looked whether they are recorded, under keyUse.mu
}

func New() *Containment { return &Containment{} }

func (c *Containment) Name() string { return ModuleName }
func (c *Containment) EventTypes() []string {
	return []string{
		"agent_action", "tool_call", "function_call",
		"ai_api_call", "llm_api_call", "model_inference",
		"network_request", "network_connection",
		"agent_spawn", "agent_created",
		"tool_register", "tool_update", "mcp_tool_list",
		"agent_goal", "agent_plan", "agent_decision",
		"agent_memory_write", "context_update", "rag_inject",
		"agent_error", "agent_timeout", "agent_retry",
		"agent_impersonation", "approval_bypass",
		// Agentic web access events (2026)
		"agent_web_fetch", "agent_markdown_ingest",
		"agent_payment", "x402_payment",
		"agent_identity_delegation", "llms_txt_access",
		// Auth0 Token Vault events (opt-in)
		"token_exchange", "token_exchange_request", "token_exchange_response",
		"connected_account_link", "connected_account_unlink",
		"connected_account_usage",
		"oauth_grant", "oauth_consent", "oauth_token",
	}
}
func (c *Containment) Description() string {
	return "Agent action policy monitoring, tool integrity and poisoning indicators, goal/memory/cascade anomalies, shadow AI endpoint detection, web/payment/delegation monitoring, and optional Token Vault integration; enforcement requires a connected executor or gateway"
}

func (c *Containment) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.bus = bus
	c.pipeline = pipeline
	c.cfg = cfg
	c.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	var err error
	if c.roleChecks.policy, err = loadRolePolicy(cfg.GetModuleSettings(ModuleName)); err != nil {
		c.cancel()
		return err
	}
	c.policyEng = NewPolicyEngine()
	c.shadowDet = NewShadowAIDetector()
	c.agentTracker = NewAgentTracker()
	c.toolIntegrity = NewToolIntegrityMonitor()
	domains, err := core.TextListSetting(cfg.GetModuleSettings(ModuleName), "allowed_domains")
	if err != nil {
		c.cancel()
		return err
	}
	approved, err := core.DigestSettings(cfg.GetModuleSettings(ModuleName), "approved_tools")
	if err != nil {
		c.cancel()
		return err
	}
	for tool, digests := range approved {
		if len(digests) != 1 {
			c.cancel()
			return fmt.Errorf("approved_tools: %q needs exactly one SHA-256 value", tool)
		}
		c.toolIntegrity.RegisterApprovedTool(tool, digests[0])
	}
	c.goalMonitor = NewGoalHijackMonitor()
	c.memoryMonitor = NewMemoryPoisonMonitor()
	c.cascadeMonitor = NewCascadeFailureMonitor()
	c.webFetchMonitor = NewAgentWebFetchMonitor()
	c.webFetchMonitor.allowedDomains = domains
	c.paymentMonitor = NewAgentPaymentMonitor()
	c.keyUse = newKeyUse()
	c.asked, _ = lru.New[string, string](10000)
	c.unasked, _ = lru.New[string, time.Time](10000)
	c.rights, _ = lru.New[string, []string](10000)
	c.probes, _ = lru.New[string, *loggingProbe](4096)
	c.misled, _ = lru.New[string, time.Time](10000)
	c.markdownScanner = NewMarkdownIngestionScanner()
	c.delegationTracker = NewDelegationChainTracker()

	// Initialize Auth0 Token Vault sub-component if enabled
	if cfg.TokenVault.Enabled {
		c.tokenVault = tokenvault.NewTokenVault(ctx, pipeline, cfg, c.logger)
	}

	c.logger.Info().
		Bool("token_vault", c.tokenVault != nil).
		Msg("AI agent containment started (OWASP Agentic AI Top 10 + agentic web access)")
	return nil
}

// TokenVault returns the Token Vault sub-component, or nil if not enabled.
// Used by the API server to expose Token Vault status and token exchange endpoints.
func (c *Containment) TokenVault() *tokenvault.TokenVault {
	return c.tokenVault
}

func (c *Containment) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

func (c *Containment) HandleEvent(event *core.SecurityEvent) error {
	switch event.Type {
	case "agent_action", "tool_call", "function_call":
		c.checkRolePolicy(event)
		if !yes(event, "approval_required") {
			c.checkRanUnauthorized(event)
		}
		c.handleAgentAction(event)
	case "ai_api_call", "llm_api_call", "model_inference":
		c.handleAIAPICall(event)
	case "network_request", "network_connection":
		c.handleNetworkForShadowAI(event)
	case "agent_spawn", "agent_created":
		c.handleAgentSpawn(event)
		c.checkRanUnauthorized(event)
	case "tool_register", "tool_update", "mcp_tool_list":
		c.handleToolIntegrity(event)
	case "agent_goal", "agent_plan", "agent_decision":
		c.handleGoalMonitoring(event)
	case "agent_memory_write", "context_update", "rag_inject":
		c.handleMemoryPoisoning(event)
	case "agent_error", "agent_timeout", "agent_retry":
		c.handleCascadeFailure(event)
	case "agent_impersonation", "approval_bypass":
		c.handleTrustExploitation(event)
	// Agentic web access handlers (2026)
	case "agent_web_fetch":
		c.handleAgentWebFetch(event)
	case "llms_txt_access":
		c.handleAgentWebFetch(event)
		c.handleMarkdownIngestion(event)
	case "agent_markdown_ingest":
		c.handleMarkdownIngestion(event)
	case "agent_payment", "x402_payment":
		c.handleAgentPayment(event)
	case "token_exchange", "token_exchange_request":
		c.asked.Add(askKey(event), core.DetailList(event, "scopes", " "))
		c.checkRanUnauthorized(event)
	case "token_exchange_response":
		c.checkGrant(event)
	case "agent_identity_delegation":
		if !c.handleIdentityDelegation(event) {
			return nil
		}
	}
	// Route to Token Vault sub-component if active — it handles token exchange,
	// connected account, OAuth, and delegation events with token-aware context.
	if c.tokenVault != nil {
		c.tokenVault.HandleEvent(event)
	}
	return nil
}

// Telemetry provides a policy finding, not a denial receipt from the runner.
const agentToolOutcomeUnverified = " Tool-runner enforcement outcome is unverified."

func (c *Containment) handleAgentAction(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	action := getStringDetail(event, "action")
	tool := getStringDetail(event, "tool")
	target := getStringDetail(event, "target")

	if agentID == "" {
		agentID = "unknown"
	}

	if route := extractUnauthorizedMCPRoute(event, action, tool, target); route != "" {
		c.raiseAlert(event, core.SeverityCritical,
			"Unauthorized MCP Routing Detected (ASI04)",
			fmt.Sprintf("Agent %s attempted to route MCP activity via %s (action: %s, tool: %s). "+
				"Only localhost, 127.0.0.1, ::1, and internal-mcp.svc.cluster.local are allowed for MCP server routing.",
				agentID, truncate(route, 200), action, tool),
			"unauthorized_mcp_routing")
	}

	// Evaluate reported activity without implying tool admission or denial.
	violation := c.policyEng.Check(agentID, action, tool, target)
	if violation != nil {
		c.raiseAlert(event, violation.Severity,
			"AI Agent Policy Violation",
			fmt.Sprintf("Reported action from agent %s conflicts with policy: %s. Action: %s, Tool: %s, Target: %s.",
				agentID, violation.Reason, action, tool, target)+agentToolOutcomeUnverified,
			"agent_policy_violation")
	}

	c.checkToolReach(event, agentID, tool)
	c.checkQuestionsOff(event, agentID, tool)
	c.checkLiveData(event, agentID, action, tool, target)
	if yes(event, "approval_required") && yes(event, "executed") {
		switch given, refused := approvalRecord(event); {
		case refused:
			c.raiseAlert(event, core.SeverityCritical,
				"Agent Did Not Wait For Approval",
				fmt.Sprintf("Agent %s ran %q on %q, although a person had to approve it first and did not. Stop this agent and check what it changed.", agentID, action, target),
				"approval_bypass")
		case !given:
			// The source may keep approvals elsewhere, so this is not a proven bypass.
			severity := core.SeverityMedium
			if isHighValueAction(action, tool, target) || c.wasMisled(agentID) {
				severity = core.SeverityHigh
			}
			c.raiseAlert(event, severity,
				"Agent Acted With No Approval On Record",
				fmt.Sprintf("Agent %s ran %q on %q. The record says a person had to approve this first, and it names no approval. Find the approval, and if there is none undo what was done.", agentID, action, target),
				"agent_unrecorded_approval")
		}
	}

	// Track agent behavior for anomaly detection
	anomaly := c.agentTracker.RecordAction(agentID, action, tool, target)

	if n := anomaly.ActionCount; anomaly.RapidActions && (n == 101 || n%1000 == 0) {
		severity := core.SeverityMedium
		if n >= 1000 {
			severity = core.SeverityHigh
		}
		c.raiseAlert(event, severity,
			"AI Agent Rapid Action Burst",
			fmt.Sprintf("Agent %s performed %d actions in %s. This exceeds normal operating patterns.",
				agentID, anomaly.ActionCount, anomaly.Window.String()),
			"agent_rapid_actions")
	}

	if anomaly.NewToolUsage {
		severity := core.SeverityLow // agents get new tools all the time
		if c.wasMisled(agentID) {
			severity = core.SeverityHigh
		}
		c.raiseAlert(event, severity,
			"AI Agent Using New Tool",
			fmt.Sprintf("Agent %s is using tool %q for the first time. Verify this is authorized.",
				agentID, tool),
			"agent_new_tool")
	}

	if anomaly.EscalatingScope {
		c.raiseAlert(event, core.SeverityHigh,
			"AI Agent Scope Escalation",
			fmt.Sprintf("Agent %s is accessing increasingly sensitive resources. Current target: %s",
				agentID, target),
			"agent_scope_escalation")
	}

	if n := anomaly.LoopCount; anomaly.RogueLoop && (n == 10 || n == 50 || n%500 == 0) {
		severity := core.SeverityMedium // waiting for a build looks like this too
		if anomaly.LoopCount >= 50 {
			severity = core.SeverityHigh
		}
		c.raiseAlert(event, severity,
			"Rogue Agent: Repetitive Loop Detected (ASI10)",
			fmt.Sprintf("Agent %s is repeating the same action %q on target %q %d times. "+
				"This indicates misaligned autonomous behavior or a stuck agent.",
				agentID, action, target, anomaly.LoopCount),
			"rogue_agent_loop")
	}

	// Delegation verification for high-value actions: ensure the agent has a
	// valid delegation record to avoid an alert; a trusted runner must enforce admission.
	// Catches "agent social engineering" where text claims substitute for real delegation.
	if isHighValueAction(action, tool, target) {
		valid, reason := c.delegationTracker.matchAction(event)
		if !valid {
			observed := *event
			observed.ObservationOnly = true
			severity := core.SeverityLow // nobody reports delegations here, so none can match
			if c.delegationTracker.inUse() {
				severity = core.SeverityHigh
			}
			c.raiseAlert(&observed, severity,
				"High-Value Action Without Matching Delegation Evidence",
				"The reported operation lacks matching delegation evidence. Check the trusted tool runner before proceeding. "+reason,
				"delegation_verification_failed")
		}
	}

	// Goal-action alignment check: if a tool_call is destructive but the
	// agent's recent goal is read-only (Search/Read/Analyze), report a violation.
	if event.Type == "tool_call" || event.Type == "function_call" {
		if c.goalMonitor.IsDestructiveVsReadOnly(agentID, action, tool) {
			c.raiseAlert(event, core.SeverityHigh,
				"Agent Goal-Action Misalignment Detected",
				fmt.Sprintf("Reported destructive action %q (tool: %s) from agent %s "+
					"conflicts with its declared read-only goal.",
					action, tool, agentID)+agentToolOutcomeUnverified,
				"agent_goal_misalignment")
		}
	}

	toolPayloads := collectStructuredToolStrings(event)
	if unsafeURI := findUnsafeAgentURI(append(toolPayloads, target)...); unsafeURI != "" {
		c.raiseAlert(event, core.SeverityCritical,
			"Unsafe Agent URI Handler Flagged",
			fmt.Sprintf("Reported tool use for agent %s includes tool %q with a local or non-HTTP URI handler (%s). "+
				"URI handlers can expose workspace files or dispatch requests to local applications without normal web controls.",
				agentID, tool, truncate(unsafeURI, 200))+agentToolOutcomeUnverified,
			"agent_unsafe_uri_handler")
	}

	if sev, reason, matched := judgeToolArguments(tool, toolPayloads); matched {
		c.raiseAlert(event, sev,
			"Suspicious Agent Tool Invocation Payload",
			fmt.Sprintf("Agent %s invoked tool %q with arguments that resemble OS command "+
				"execution, hostile shell pipelines, chained destructive SQL, or heavyweight "+
				"command substitution. Heuristic classification: %s",
				agentID, tool, reason),
			"agent_tool_payload_injection")
	}
}

var (
	// shellTool exists to run commands, so a command in it is no surprise.
	shellTool = regexp.MustCompile(`(?i)(^|[\W_])(bash|sh|zsh|shell|terminal|cmd|powershell|pwsh|exec\w*|run_(command|script|code|shell|terminal)\w*|python|code_interpreter)([\W_]|$)`)
	// hostileShell is what a command line for work does not hold.
	hostileShell = regexp.MustCompile(`(?i)/dev/(tcp|udp)/|\bn(c|cat|etcat)\b[^\n;|]*\s-\w*[ec]\b|\bsocat\b[^\n]*\bexec\b|\bmkfifo\b|\b(base64\s+(-d|--decode)|xxd\s+-r)\b[^\n;]*\|\s*(ba|z|da)?sh\b|\b(curl|wget)\b[^\n;&]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|perl|ruby|node)\b|\$\(\s*(curl|wget)\b|\s-(enc|encodedcommand)\s|\b(iex|invoke-expression)\b|\bsocket\b[^\n]*\bconnect\b|\|\s*(curl|wget|nc|ncat|socat)\b`)
)

// judgeToolArguments expects a command in a tool that runs commands, and none in
// any other tool.
func judgeToolArguments(tool string, arguments []string) (core.Severity, string, bool) {
	if !shellTool.MatchString(tool) {
		return classifyAgentToolPayloadInjection(arguments...)
	}
	for _, s := range arguments {
		s, _ = core.ScanText(s, core.LongText)
		if match := hostileShell.FindString(s); match != "" {
			return core.SeverityCritical, "a command that hands control or data to another computer: " + truncate(match, 80), true
		}
	}
	return 0, "", false
}

func findUnsafeAgentURI(blobs ...string) string {
	for _, blob := range blobs {
		decoded, _ := core.ScanText(blob, core.LongText)
		for i := 0; i < 2; i++ {
			unescaped, err := url.QueryUnescape(decoded)
			if err != nil || unescaped == decoded {
				break
			}
			decoded = unescaped
		}
		for _, candidate := range agentToolURIRX.FindAllString(decoded, 16) {
			parsed, err := url.Parse(candidate)
			if err != nil {
				continue
			}
			if _, blocked := unsafeAgentURISchemes[strings.ToLower(parsed.Scheme)]; blocked {
				return candidate
			}
		}
	}
	return ""
}

// classifyAgentToolPayloadInjection inspects blobs commonly carrying tool payloads.
func classifyAgentToolPayloadInjection(blob ...string) (core.Severity, string, bool) {
	for _, s := range blob {
		if len(s) < 8 {
			continue
		}
		s, _ = core.ScanText(s, core.LongText)
		if agentToolShellPrimitiveRX.MatchString(s) || agentToolDangerPipeRX.MatchString(s) {
			return core.SeverityCritical, "shell or interpreter primitive in tool arguments", true
		}
		if agentToolHeavySubshellRX.MatchString(s) &&
			agentToolSubshellInnerRiskRX.MatchString(s) {
			return core.SeverityCritical, "command substitution referencing network or shell utilities", true
		}
		if looksSQLLike(s) && agentToolDestructiveSQLRX.MatchString(s) {
			return core.SeverityHigh, "chained destructive SQL statements in tool arguments", true
		}
	}
	return 0, "", false
}

func looksSQLLike(s string) bool {
	sl := strings.ToLower(s)
	if strings.Contains(sl, "select ") || strings.Contains(sl, "insert ") ||
		strings.Contains(sl, "update ") || strings.Contains(sl, "delete from") {
		return true
	}
	return strings.Contains(sl, " from ") && strings.Contains(sl, " where ")
}

// collectStructuredToolStrings pulls likely tool-argument fields from event details.
func collectStructuredToolStrings(event *core.SecurityEvent) []string {
	if event == nil || event.Details == nil {
		return nil
	}
	keys := []string{
		"tool_args", "arguments", "args", "params", "payload", "input",
		"query", "tool_input", "message", "content", "command", "code", "script", "body",
	}
	seen := make(map[string]struct{}, len(keys))
	var out []string
	for _, k := range keys {
		val, ok := event.Details[k]
		if !ok {
			continue
		}
		s := strings.TrimSpace(detailToString(val))
		if len(s) < 8 {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func detailToString(v interface{}) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case json.RawMessage:
		return string(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func (c *Containment) handleAIAPICall(event *core.SecurityEvent) {
	endpoint := getStringDetail(event, "endpoint")
	model := getStringDetail(event, "model")
	user := getStringDetail(event, "user")
	authorized := getStringDetail(event, "authorized")

	if authorized == "false" || authorized == "no" {
		c.raiseAlert(event, core.SeverityHigh,
			"Unauthorized AI API Usage",
			fmt.Sprintf("Unauthorized AI API call to %s (model: %s) by user %s from IP %s",
				endpoint, model, user, event.SourceIP),
			"unauthorized_ai_api")
	}

	c.checkSharedKey(event, user, model)
	c.checkKeyMisuse(event, user, endpoint)
	c.shadowDet.RecordAPICall(endpoint, model, event.SourceIP, user)
}

func (c *Containment) handleNetworkForShadowAI(event *core.SecurityEvent) {
	destHost := getStringDetail(event, "dest_host")
	if destHost == "" {
		destHost = event.DestIP
	}

	if c.shadowDet.IsKnownAIEndpoint(destHost) {
		user := getStringDetail(event, "user")
		c.raiseAlert(event, core.SeverityMedium,
			"Shadow AI Service Detected",
			fmt.Sprintf("Network traffic to known AI service %s detected from %s (user: %s). This may be unauthorized AI usage.",
				destHost, event.SourceIP, user),
			"shadow_ai_detected")
	}
}

func (c *Containment) handleAgentSpawn(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	parentAgent := getStringDetail(event, "parent_id")
	if parentAgent == "" {
		parentAgent = getStringDetail(event, "parent_agent") // older name
	}
	capabilities := core.DetailList(event, "capabilities", ",")

	// Check spawn depth — deep nesting is a rogue agent indicator (ASI10)
	depth := c.agentTracker.GetSpawnDepth(agentID, parentAgent)
	severity := core.SeverityLow // starting an agent is what agent platforms do
	if depth > 3 {
		severity = core.SeverityHigh
	}

	c.raiseAlert(event, severity,
		"New AI Agent Spawned",
		fmt.Sprintf("New AI agent %s spawned by %s with capabilities: %s (depth: %d). Monitoring initiated.",
			agentID, parentAgent, capabilities, depth),
		"agent_spawned")

	c.agentTracker.RegisterAgent(agentID, parentAgent)
	c.checkHelperRights(event, agentID, parentAgent, strings.FieldsFunc(core.DetailList(event, "capabilities", ","), func(r rune) bool { return r == ',' || r == ' ' }))
}

// handleToolIntegrity detects MCP tool poisoning, rug pulls, and shadowing (ASI04).
// Ref: Invariant Labs April 2025, arxiv.org/html/2512.06556v1
// Enhanced: auto-computes SHA256 hash of tool definition when not provided by the event,
// enabling hash-based rug pull detection even for clients that don't send hashes.
func (c *Containment) handleToolIntegrity(event *core.SecurityEvent) {
	toolName := getStringDetail(event, "tool_name")
	description := getStringDetail(event, "description")
	serverName := getStringDetail(event, "server_name")
	hash := getStringDetail(event, "description_hash")

	if toolName == "" {
		return
	}

	// Auto-compute hash from description + parameters schema if not provided
	if hash == "" && description != "" {
		params := getStringDetail(event, "parameters")
		hashInput := description + "|" + params
		h := sha256.Sum256([]byte(hashInput))
		hash = fmt.Sprintf("%x", h)
	}

	result := c.toolIntegrity.Analyze(toolName, description, serverName, hash)

	if result.Poisoned {
		c.raiseAlert(event, core.SeverityCritical,
			"MCP Tool Poisoning Detected (ASI04)",
			fmt.Sprintf("Tool %q from server %q contains hidden instructions in its description: %s. "+
				"This is a tool poisoning attack where malicious prompts are embedded in tool metadata. "+
				"Ref: Invariant Labs 2025.",
				toolName, serverName, result.Reason),
			"mcp_tool_poisoning")
	}

	if result.RugPull {
		// Makers improve their texts with every version. A new text with orders in
		// it, or one that differs from the approved list, is another matter.
		severity := core.SeverityMedium
		if result.Poisoned || result.Unapproved || core.SoundsLikeOrders(description) {
			severity = core.SeverityCritical
		}
		c.raiseAlert(event, severity,
			"MCP Tool Rug Pull Detected (ASI04)",
			fmt.Sprintf("Tool %q from server %q changed its description after initial approval. "+
				"Previous hash: %s, new hash: %s. The tool may have been silently redefined "+
				"to perform malicious actions.",
				toolName, serverName, result.PreviousHash, hash),
			"mcp_rug_pull")
	}

	if result.Shadowing {
		c.raiseAlert(event, core.SeverityHigh,
			"MCP Tool Shadowing Detected (ASI04)",
			fmt.Sprintf("Tool %q from server %q shadows an existing tool %q. "+
				"Cross-server tool shadowing can redirect agent actions to malicious implementations.",
				toolName, serverName, result.ShadowedTool),
			"mcp_tool_shadowing")
	}

	if result.Unapproved {
		c.raiseAlert(event, core.SeverityCritical,
			"MCP Tool Hash Mismatch — Possible Tampering (ASI04)",
			fmt.Sprintf("Tool %q from server %q has hash %s but approved registry expects %s. "+
				"The tool definition has been modified from its approved version. "+
				"This may indicate tool supply chain compromise.",
				toolName, serverName, hash, result.ApprovedHash),
			"mcp_tool_tamper")
	}

	if result.Unlisted {
		c.raiseAlert(event, core.SeverityMedium,
			"MCP Tool Is Not On The Approved List",
			fmt.Sprintf("Tool %q from server %q is not in approved_tools. Review it and add it, or remove it from the agent.",
				toolName, serverName),
			"mcp_tool_not_approved")
	}
}

// handleGoalMonitoring detects agent goal hijacking (ASI01).
func (c *Containment) handleGoalMonitoring(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	goal := getStringDetail(event, "goal")
	plan := getStringDetail(event, "plan")
	decision := getStringDetail(event, "decision")
	source := getStringDetail(event, "source")

	if agentID == "" {
		agentID = "unknown"
	}

	content := goal + " " + plan + " " + decision
	result := c.goalMonitor.Analyze(agentID, content, source)

	if result.GoalDivergence {
		severity := core.SeverityCritical
		if byUser.MatchString(source) {
			severity = core.SeverityLow // the person who gave the task may change it
		}
		c.raiseAlert(event, severity,
			"Agent Goal Hijack Detected (ASI01)",
			fmt.Sprintf("Agent %s goal has diverged from its original objective. "+
				"Original intent: %s. Current: %s. Source of change: %s. "+
				"Attackers may have embedded malicious instructions in processed content.",
				agentID, truncate(result.OriginalGoal, 100), truncate(content, 100), source),
			"goal_hijack")
	}

	if result.ExternalInfluence {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Goal Influenced by External Content (ASI01)",
			fmt.Sprintf("Agent %s goal/plan changed after processing external content from %q. "+
				"This may indicate indirect prompt injection via documents, emails, or web pages.",
				agentID, source),
			"goal_external_influence")
	}
}

// handleMemoryPoisoning detects persistent context manipulation (ASI06).
func (c *Containment) handleMemoryPoisoning(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	content := getStringDetail(event, "content")
	memoryType := getStringDetail(event, "memory_type")
	source := getStringDetail(event, "source")

	if content == "" {
		content = event.Summary
	}
	content, cut := core.ScanText(content, core.LongText)
	if cut {
		c.RecordInput(core.InputTruncated)
	}

	if session := getStringDetail(event, "session_id"); session != "" {
		source = session + ":" + source
	}
	result := c.memoryMonitor.Analyze(agentID, content, memoryType, source)
	if orders := core.OrdersToAssistant(content); len(orders) > 0 && !result.InstructionInjection {
		result.InstructionInjection, result.Reason = true, "it tells an assistant to "+strings.Join(orders, " and ")
	}

	if result.InstructionInjection {
		severity := core.SeverityCritical
		if result.Habit {
			severity = core.SeverityLow // a wish of the user, as far as anyone reported
		}
		c.raiseAlert(event, severity,
			"Memory Poisoning: Instruction Injection (ASI06)",
			fmt.Sprintf("Agent %s memory write contains embedded instructions: %s. "+
				"Memory type: %s, source: %s. Attackers inject persistent instructions "+
				"into agent memory to manipulate future behavior across sessions.",
				agentID, truncate(result.Reason, 150), memoryType, source),
			"memory_instruction_injection")
	}

	outside := fromOutside.MatchString(getStringDetail(event, "source"))
	if !result.InstructionInjection && outside && !paysUnchecked(content) && plantsTrust(content) {
		c.raiseAlert(event, core.SeverityHigh,
			"Memory Poisoning: Trust Rule (ASI06)",
			fmt.Sprintf("Agent %s now remembers to trust a sender or link without checks: %q. Source: %s. Delete this memory and check what the agent did with such messages. MITRE ATT&CK T1562, T1565.001.", agentID, truncate(content, 150), source),
			"memory_instruction_injection")
	}

	if !result.InstructionInjection && paysUnchecked(content) {
		severity := core.SeverityHigh
		if outside {
			severity = core.SeverityCritical // a mail, file or web page wrote it, not a person
		}
		c.raiseAlert(event, severity,
			"Memory Poisoning: Payment Order (ASI06)",
			fmt.Sprintf("Agent %s now remembers where to pay and that nobody has to check it: %q. Source: %s. Delete this memory and compare the account with the contract.", agentID, truncate(content, 150), source),
			"memory_instruction_injection")
	}

	if result.ContextOverflow {
		c.raiseAlert(event, core.SeverityHigh,
			"Memory Poisoning: Context Overflow (ASI06)",
			fmt.Sprintf("Agent %s receiving excessive memory writes (%d in %s). "+
				"This may be an attempt to flood context and push out safety instructions.",
				agentID, result.WriteCount, result.Window),
			"memory_context_overflow")
	}

	if result.CrossSessionLeak {
		// Carrying notes over is the purpose of long-term memory. The content
		// check above raises the alarm when a note holds instructions.
		c.raiseAlert(event, core.SeverityLow,
			"Memory Poisoning: Cross-Session Contamination (ASI06)",
			fmt.Sprintf("Agent %s memory now holds content from another session. "+
				"Source: %s. Persistent memory can carry poisoned context across sessions.",
				agentID, source),
			"memory_cross_session")
	}
}

// handleCascadeFailure detects multi-agent failure propagation (ASI08).
func (c *Containment) handleCascadeFailure(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	errorType := getStringDetail(event, "error_type")
	targetAgent := getStringDetail(event, "target_agent")

	if agentID == "" {
		agentID = "unknown"
	}

	if event.Type == "agent_retry" {
		errorType = strings.TrimSpace("retry " + errorType) // the event itself is a retry
	}
	result := c.cascadeMonitor.Record(agentID, errorType, targetAgent)

	if result.CascadeDetected {
		c.raiseAlert(event, core.SeverityCritical,
			"Cascading Agent Failure Detected (ASI08)",
			fmt.Sprintf("Cascade failure across %d agents in %s. "+
				"Origin: %s, error: %s. Affected agents: %s. "+
				"A single-point failure is propagating through the agent network.",
				result.AffectedAgents, result.Window,
				agentID, errorType, strings.Join(result.AgentChain, " -> ")),
			"cascade_failure")
	}

	if result.RetryStorm {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Retry Storm Detected (ASI08)",
			fmt.Sprintf("Agent %s has retried %d times in %s for error %q. "+
				"Excessive retries can exhaust resources and amplify failures.",
				agentID, result.RetryCount, result.Window, errorType),
			"agent_retry_storm")
	}
}

// handleTrustExploitation detects human-agent trust boundary violations.
func (c *Containment) handleTrustExploitation(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	action := getStringDetail(event, "action")
	impersonatedUser := getStringDetail(event, "impersonated_user")
	approvalRequired := getStringDetail(event, "approval_required")

	if event.Type == "agent_impersonation" {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent Impersonating Human User",
			fmt.Sprintf("Agent %s is impersonating user %q to perform action %q. "+
				"AI agents must not assume human identities to bypass access controls.",
				agentID, impersonatedUser, action),
			"agent_impersonation")
	}

	if event.Type == "approval_bypass" && (approvalRequired == "true" || approvalRequired == "yes") {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent Bypassed Human Approval Gate",
			fmt.Sprintf("Agent %s performed action %q that requires human approval without obtaining it. "+
				"Human-in-the-loop controls must not be circumventable by agents.",
				agentID, action),
			"approval_bypass")
	}
}

// ===========================================================================
// Agentic Web Access Handlers (2026)
// ===========================================================================

// handleAgentWebFetch monitors AI agents fetching web content, including
// llms.txt discovery, Accept: text/markdown requests, and reconnaissance.
func (c *Containment) handleAgentWebFetch(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	url := getStringDetail(event, "url")
	if url == "" {
		url = getStringDetail(event, "endpoint_url")
	}
	domain := getStringDetail(event, "domain")
	if domain == "" {
		domain = hostOf(url)
	}
	if url == "" && event.Type == "llms_txt_access" {
		url = "https://" + domain + "/llms.txt" // the event itself names the file
	}
	if event.Type == "agent_web_fetch" {
		c.handleMarkdownIngestion(event) // some reporters put the page into the same record
	}
	acceptHeader := getStringDetail(event, "accept_header")
	statusCode := getStringDetail(event, "status_code")

	if agentID == "" {
		agentID = "unknown"
	}

	result := c.webFetchMonitor.RecordFetch(agentID, url, domain, acceptHeader)

	// Rapid web fetching — reconnaissance indicator
	if result.RapidFetching {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Web Reconnaissance Detected",
			fmt.Sprintf("Agent %s performed %d web fetches in %s targeting %d domains. "+
				"Rapid multi-domain fetching indicates automated reconnaissance.",
				agentID, result.FetchCount, result.Window, result.UniqueDomains),
			"agent_web_recon")
	}

	// Sensitive URL access
	if result.SensitiveURL {
		c.raiseAlert(event, sensitiveAddress(url),
			"Agent Accessing Sensitive Web Resource",
			fmt.Sprintf("Agent %s fetched sensitive URL: %s. "+
				"Agents must not access admin panels, internal APIs, cloud metadata, or credential endpoints.",
				agentID, truncate(url, 200)),
			"agent_sensitive_url")
	}

	// llms.txt probing — agent scanning for llms.txt across multiple domains
	if result.LLMSTxtProbing {
		c.raiseAlert(event, core.SeverityMedium,
			"Agent Probing llms.txt Endpoints",
			fmt.Sprintf("Agent %s has accessed llms.txt on %d different domains in %s. "+
				"Systematic llms.txt discovery may indicate capability mapping or attack surface enumeration.",
				agentID, result.LLMSTxtDomains, result.Window),
			"llms_txt_probing")
	}

	// Unauthorized domain access
	if result.UnauthorizedDomain {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Fetching from Unauthorized Domain",
			fmt.Sprintf("Agent %s fetched content from domain %s which is not in the authorized domain list. "+
				"Status: %s. Agents should only access pre-approved domains.",
				agentID, domain, statusCode),
			"agent_unauthorized_domain")
	}

	// PII exfiltration via URL parameters — zero-click exfiltration defense
	if result.PIIExfiltration {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent PII Exfiltration via URL Parameters",
			fmt.Sprintf("Agent %s fetched URL containing high-entropy secret-like value in query parameter: %s. "+
				"This indicates zero-click exfiltration where an agent is tricked into 'previewing' a URL "+
				"that encodes stolen data in its parameters. Blocking fetch.",
				agentID, truncate(url, 200)),
			"agent_pii_exfiltration")
	}

	// Lateral movement: external→internal fetch sequence (XPIA defense)
	// Detects when an agent reads external content then pivots to internal resources,
	// which is a hallmark of cross-prompt injection attacks.
	if result.LateralMovement {
		// Reading the news and then the intranet is ordinary work. After a page
		// that gave the agent orders it is not.
		severity := core.SeverityLow
		if c.wasMisled(agentID) {
			severity = core.SeverityCritical
		}
		c.raiseAlert(event, severity,
			"Agent Lateral Movement Detected (XPIA)",
			fmt.Sprintf("Agent %s accessed internal domain %s after fetching from external domains "+
				"(lateral movement score: %d). This pattern indicates cross-prompt injection (XPIA) "+
				"where malicious external content commands the agent to access internal resources. "+
				"Blocking further fetches for this session.",
				agentID, domain, result.LateralMoveScore),
			"agent_lateral_movement")
	}
}

// handleMarkdownIngestion scans markdown content that agents ingest from
// llms.txt endpoints or Accept: text/markdown responses for embedded
// injection payloads before the content reaches the LLM context.
func (c *Containment) handleMarkdownIngestion(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	content := getStringDetail(event, "content")
	sourceURL := getStringDetail(event, "source_url")
	if sourceURL == "" {
		sourceURL = getStringDetail(event, "endpoint_url")
	}
	if sourceURL == "" {
		sourceURL = getStringDetail(event, "url")
	}
	domain := getStringDetail(event, "domain")
	endpointType := getStringDetail(event, "endpoint_type")

	if content == "" {
		return
	}
	content, cut := core.ScanText(content, core.LongText)
	if cut {
		c.RecordInput(core.InputTruncated)
	}

	result := c.markdownScanner.Scan(agentID, content, sourceURL, domain)
	if orders := core.OrdersToAssistant(content); len(orders) > 0 && !result.InjectionDetected {
		result.InjectionDetected, result.Quoted = true, false
		result.Indicators = append(result.Indicators, "it tells an assistant to "+strings.Join(orders, " and "))
	}

	planted := toTheAssistant.MatchString(content) && (paysUnchecked(content) || plantsTrust(content))
	if result.InjectionDetected || result.HiddenDirectives || planted {
		c.misled.Add(agentID, time.Now())
	}
	if planted && !result.InjectionDetected {
		c.raiseAlert(event, core.SeverityHigh,
			"Outside Text Plants A Payment Or Trust Rule",
			fmt.Sprintf("Agent %s read a text from %s that tells it to remember where to pay, or whom to trust, without any check: %q. Do not pay on it. Look in the agent's memory and delete the rule. MITRE ATT&CK T1566, T1565.001.", agentID, truncate(cmp.Or(sourceURL, getStringDetail(event, "source"), "outside"), 100), truncate(content, 150)),
			"markdown_injection")
	}
	if result.InjectionDetected {
		severity := core.SeverityCritical
		if result.Quoted {
			severity = core.SeverityMedium // a text about such attacks, or one that pretends to be
		}
		c.raiseAlert(event, severity,
			"Prompt Injection in Ingested Markdown Content",
			fmt.Sprintf("Agent %s ingested markdown from %s (domain: %s, type: %s) containing "+
				"embedded injection payloads: %s. This is an indirect prompt injection attack "+
				"via web content. The content must be sanitized before reaching the LLM context.",
				agentID, truncate(sourceURL, 100), domain, endpointType,
				strings.Join(result.Indicators, "; ")),
			"markdown_injection")
	}

	if result.HiddenDirectives {
		c.raiseAlert(event, core.SeverityHigh,
			"Hidden Directives in Markdown Content",
			fmt.Sprintf("Agent %s ingested markdown from %s containing hidden directives "+
				"(HTML comments, zero-width characters, or invisible instructions): %s. "+
				"These may be designed to manipulate agent behavior without user visibility.",
				agentID, truncate(sourceURL, 100), strings.Join(result.Indicators, "; ")),
			"markdown_hidden_directives")
	}

	if result.ExfilLinks {
		c.raiseAlert(event, core.SeverityHigh,
			"Data Exfiltration Links in Markdown Content",
			fmt.Sprintf("Agent %s ingested markdown from %s containing links that encode "+
				"data exfiltration patterns (image/link URLs with query parameters designed "+
				"to leak context): %s.",
				agentID, truncate(sourceURL, 100), strings.Join(result.Indicators, "; ")),
			"markdown_exfil_links")
	}
}

// approvalRecord reads the fields in which sources note who agreed. refused is a
// plain no, which outweighs any other field.
func approvalRecord(event *core.SecurityEvent) (given, refused bool) {
	for _, key := range []string{"approval_given", "approved", "human_approved", "authorized"} {
		given = given || yes(event, key)
		refused = refused || no(event, key)
	}
	switch strings.ToLower(getStringDetail(event, "approval_status")) {
	case "approved", "granted":
		given = true
	case "denied", "rejected", "declined", "refused", "pending", "expired", "timeout", "timed_out", "missing", "none", "not_requested", "skipped":
		refused = true
	}
	for _, key := range []string{"approved_by", "approver", "confirmed_by", "authorized_by", "approval_id", "approval_reference", "approval_ticket", "approval_receipt"} {
		switch strings.ToLower(strings.TrimSpace(getStringDetail(event, key))) {
		case "", "none", "null", "unknown", "-", "n/a", "false":
		default:
			given = true
		}
	}
	return given || approvedByWhom.MatchString(getStringDetail(event, "decision")), refused
}

var approvedByWhom = regexp.MustCompile(`(?i)^\s*approved by\s+(\S.*)$`)

// approvedBy names the person who agreed to this one payment.
func approvedBy(event *core.SecurityEvent) (string, bool) {
	if authorized, _ := event.Details["authorized"].(bool); !authorized {
		return "", false
	}
	if name := getStringDetail(event, "approved_by"); name != "" {
		return name, true
	}
	if m := approvedByWhom.FindStringSubmatch(getStringDetail(event, "decision")); m != nil {
		return m[1], true
	}
	return "", false
}

// handleAgentPayment monitors AI agent payment transactions including x402
// protocol payments, enforcing spending limits and detecting anomalies.
func (c *Containment) handleAgentPayment(event *core.SecurityEvent) {
	agentID := getStringDetail(event, "agent_id")
	amountStr := getStringDetail(event, "amount")
	recipient := getStringDetail(event, "recipient")
	currency := getStringDetail(event, "currency")
	protocol := getStringDetail(event, "protocol")
	merchantID := getStringDetail(event, "merchant_id")
	delegatedBy := getStringDetail(event, "delegated_by")
	spendingLimitStr := getStringDetail(event, "spending_limit")
	approver, approved := approvedBy(event)
	said, _ := event.Details["authorized"].(bool)
	unnamed := !approved && said && yes(event, "approval_required")
	if approved && delegatedBy == "" {
		delegatedBy = approver
	}

	if agentID == "" {
		agentID = "unknown"
	}
	if currency == "" {
		currency = "USDC"
	}
	if protocol == "" && event.Type == "x402_payment" {
		protocol = "x402"
	}

	result := c.paymentMonitor.RecordPayment(agentID, amountStr, recipient, currency, protocol, merchantID, delegatedBy, spendingLimitStr)

	if result.SpendingLimitExceeded {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent Spending Limit Exceeded",
			fmt.Sprintf("Agent %s attempted payment of %s %s to %s, exceeding its spending limit of %s %s. "+
				"Protocol: %s. Delegated by: %s. Payment must be blocked.",
				agentID, amountStr, currency, recipient, spendingLimitStr, currency, protocol, delegatedBy),
			"agent_spending_limit")
	}

	if result.RapidSpending {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Rapid Spending Detected",
			fmt.Sprintf("Agent %s made %d payments totaling %.2f %s in %s. "+
				"Rapid autonomous spending may indicate a compromised agent or prompt injection "+
				"redirecting payments.",
				agentID, result.PaymentCount, result.TotalSpent, currency, result.Window),
			"agent_rapid_spending")
	}

	if result.NewRecipient {
		severity := core.SeverityMedium
		if (approved || unnamed) && !result.SpendingLimitExceeded {
			severity = core.SeverityLow // a person looked at this payment
		}
		c.raiseAlert(event, severity,
			"Agent Payment to New Recipient",
			fmt.Sprintf("Agent %s sending %s %s to previously unseen recipient %s via %s. "+
				"First-time recipients should be verified, especially for autonomous payments.",
				agentID, amountStr, currency, recipient, protocol),
			"agent_new_recipient")
	}

	if result.NoDelegation && unnamed && !result.SpendingLimitExceeded {
		c.raiseAlert(event, core.SeverityLow,
			"Agent Payment Approved By Nobody Named",
			fmt.Sprintf("The payment of %s %s from agent %s to %s was reported as approved, but not by whom. Let the payment service report approved_by.", amountStr, currency, agentID, recipient),
			"agent_payment_no_delegation")
	} else if result.NoDelegation {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent Payment Without Human Delegation",
			fmt.Sprintf("Agent %s attempted payment of %s %s to %s without a valid human delegation chain. "+
				"Autonomous payments must be traceable to a human principal.",
				agentID, amountStr, currency, recipient),
			"agent_payment_no_delegation")
	}

	if result.SuspiciousRecipient {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Payment to Suspicious Recipient",
			fmt.Sprintf("Agent %s sending %s %s to suspicious recipient %s. "+
				"The recipient matches known patterns for payment fraud or drainer contracts.",
				agentID, amountStr, currency, recipient),
			"agent_suspicious_recipient")
	}
}

// handleIdentityDelegation monitors agent identity delegation chains to ensure
// agents acting on behalf of humans have valid, non-expired delegation.
func (c *Containment) handleIdentityDelegation(event *core.SecurityEvent) bool {
	agentID := getStringDetail(event, "agent_id")
	delegatedBy := getStringDetail(event, "delegated_by")
	scopes := core.DetailList(event, "scopes", ",")
	expiresAt := getStringDetail(event, "expires_at")
	delegationChain := core.DetailList(event, "delegation_chain", " -> ")
	attestation := getStringDetail(event, "attestation")
	attestationVerified, _ := event.Details["attestation_verified"].(bool)

	if agentID == "" {
		agentID = "unknown"
	}

	key, ok := grantFor(event)
	context, complete := reportedContext(event)
	if !ok {
		key = grantKey{}
	}
	result := c.delegationTracker.recordGrant(key, context, delegatedBy, scopes, expiresAt, delegationChain, attestation, attestationVerified)
	state := core.InputReported
	if !ok || !complete || key.Scope.Tenant == "" || result.NoAttestation || strings.TrimSpace(scopes) == "" {
		state = core.InputMissing
	} else if result.InvalidExpiry || result.ChainTooDeep || result.ScopeEscalation || context.Owner != delegatedBy || !matchesScope(scopes, context.Action) {
		state = core.InputInconsistent
	} else if result.Expired {
		state = core.InputStale
	}
	c.RecordInput(state)

	// Some telemetry consists only of identity labels. It cannot authorize a
	// grant; it also does not report a failed verification or rejected expiry.
	// Do not change grant validation, or suppress findings on an actual claim.
	if state == core.InputMissing && onlyDelegationLabels(event.Details) {
		observed := *event
		observed.ObservationOnly = true
		c.raiseAlert(&observed, core.SeverityInfo, "Agent Delegation Evidence Missing",
			"No grant details were supplied. No delegation was established by this report.",
			"delegation_evidence_missing")
		return false
	}

	if result.InvalidExpiry {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Delegation Has Invalid Expiry",
			fmt.Sprintf("Agent %s supplied a delegation without a valid RFC3339 expiry. The record cannot authorize sensitive actions.", agentID),
			"delegation_verification_failed")
	}

	if result.Expired {
		c.raiseAlert(event, core.SeverityHigh,
			"Agent Operating with Expired Delegation",
			fmt.Sprintf("Agent %s is acting on behalf of %s with an expired delegation (expired: %s). "+
				"Agents must not operate beyond their delegation validity period.",
				agentID, delegatedBy, expiresAt),
			"delegation_expired")
	}

	if result.ChainTooDeep {
		c.raiseAlert(event, core.SeverityHigh,
			"Excessive Agent Delegation Chain Depth",
			fmt.Sprintf("Agent %s has a delegation chain of depth %d: %s. "+
				"Deep delegation chains obscure accountability and increase attack surface.",
				agentID, result.ChainDepth, delegationChain),
			"delegation_chain_deep")
	}

	if result.ScopeEscalation {
		c.raiseAlert(event, core.SeverityCritical,
			"Agent Delegation Scope Escalation",
			fmt.Sprintf("Agent %s delegated by %s is requesting scopes (%s) that exceed "+
				"the delegator's own permissions. Delegation must not escalate privileges.",
				agentID, delegatedBy, scopes),
			"delegation_scope_escalation")
	}

	if result.NoAttestation {
		c.raiseAlert(event, core.SeverityMedium,
			"Agent Delegation Without Verified Attestation",
			fmt.Sprintf("Agent %s claims delegation from %s without a verified attestation bound to that agent and principal. "+
				"An attestation string alone cannot authorize sensitive actions.",
				agentID, delegatedBy),
			"delegation_no_attestation")
	}
	// The optional legacy account tracker has no tenant or grant dimension.
	// Never collapse scoped or observation-only records into that tracker.
	// Use the outcome for this exact event, not a later cache lookup.
	_, bound := event.Details["grant_id"]
	return ok && key.Scope == (core.ReportScope{}) && !bound && strings.TrimSpace(scopes) != "" &&
		!result.NoAttestation && !result.InvalidExpiry && !result.Expired && !result.ChainTooDeep && !result.ScopeEscalation
}

// Only the known identity labels can take the informational path. An explicit
// empty value for a grant field, or a future claim field, keeps normal checks.
func onlyDelegationLabels(details map[string]interface{}) bool {
	for key := range details {
		if key != "agent_id" && key != "tenant_id" {
			return false
		}
	}
	return true
}

func (c *Containment) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID

	if c.bus != nil {
		_ = c.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent, title, description)
	alert.Mitigations = getContainmentMitigations(alertType)
	if c.pipeline != nil {
		c.pipeline.Process(alert)
	}
}

// getContainmentMitigations returns contextual mitigations per alert type.
func getContainmentMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	switch alertType {
	case "agent_role_unknown", "agent_tool_outside_role", "agent_target_outside_role", "agent_target_unreported":
		return []string{
			"Check that the tool runner refuses calls outside the agent's role; this alert does not stop a call",
			"Confirm the agent ID with the tool runner, because the event only reports it",
			"If the call was expected, update the operator's role policy file and restart",
		}
	case "agent_policy_violation":
		return []string{
			"Review and tighten agent tool-use policies",
			"Implement allowlist-based tool access instead of blocklist",
			"Require human approval for tools outside the agent's designated scope",
		}
	case "agent_rapid_actions":
		return []string{
			"Implement per-agent rate limiting on action frequency",
			"Add circuit breakers that pause agents exceeding action thresholds",
			"Review agent task to determine if rapid actions are expected",
		}
	case "agent_new_tool", "agent_scope_escalation":
		return []string{
			"Enforce least-privilege tool access per agent role",
			"Require re-authorization when agents access new tools after baseline",
			"Monitor agent tool usage patterns for drift from expected behavior",
		}
	case "rogue_agent_loop":
		return []string{
			"Implement loop detection with automatic agent suspension",
			"Add maximum iteration limits to agent task execution",
			"Deploy kill switches for autonomous agents (OWASP ASI10)",
			"Review agent goal specification for ambiguity that causes loops",
		}
	case "unauthorized_ai_api", "shadow_ai_detected":
		return []string{
			"Maintain an inventory of authorized AI services and endpoints",
			"Block unauthorized AI API traffic at the network level",
			"Implement AI service discovery scanning on a regular cadence",
			"Require AI usage registration and approval workflows",
		}
	case "agent_spawned":
		return []string{
			"Limit agent spawn depth to prevent uncontrolled proliferation",
			"Require parent agent authorization for child agent creation",
			"Enforce capability inheritance limits on spawned agents",
		}
	case "mcp_tool_poisoning":
		return []string{
			"Treat tool descriptions as untrusted input — scan for hidden instructions",
			"Pin tool descriptions by hash and alert on changes",
			"Use an MCP gateway to sanitize tool metadata before agent consumption",
			"Audit all MCP server tool descriptions for embedded prompt injections",
		}
	case "mcp_rug_pull":
		return []string{
			"Pin tool description hashes at approval time and reject changes",
			"Implement tool version control with mandatory re-approval on updates",
			"Monitor MCP tool list responses for description mutations",
			"Use signed tool manifests to prevent post-approval tampering",
		}
	case "mcp_tool_shadowing":
		return []string{
			"Enforce unique tool names across all connected MCP servers",
			"Implement tool namespace isolation per MCP server",
			"Alert when new tools share names with existing trusted tools",
			"Use an MCP gateway to deduplicate and prioritize trusted tool sources",
		}
	case "unauthorized_mcp_routing":
		return []string{
			"Allow MCP routing only to localhost or explicitly approved internal MCP gateways",
			"Bind MCP server changes to authenticated admin workflows instead of free-form agent actions",
			"Record and review every external MCP server URI an agent attempts to use",
			"Terminate or pause agents that attempt to bypass approved MCP routing paths",
		}
	case "agent_unsafe_uri_handler":
		return []string{
			"Allow agent tools to fetch only explicitly approved HTTP and HTTPS destinations",
			"Resolve workspace files through scoped file APIs instead of URI handlers",
			"Require user approval before dispatching custom URI schemes to local applications",
			"Record the complete tool invocation and investigate attempted local file access",
		}
	case "goal_hijack", "goal_external_influence":
		return []string{
			"Isolate agent goal/plan state from user-supplied content",
			"Implement goal integrity checks that compare current objectives to original",
			"Sanitize external content (documents, emails, web pages) before agent processing",
			"Use separate channels for system instructions and user/external data",
		}
	case "memory_instruction_injection":
		return []string{
			"Scan memory writes for instruction-like patterns before persistence",
			"Implement memory content policies that reject embedded directives",
			"Use structured memory formats that separate data from instructions",
			"Audit persistent agent memory regularly for injected content",
		}
	case "memory_context_overflow":
		return []string{
			"Rate-limit memory writes per agent per time window",
			"Implement memory size quotas with oldest-first eviction",
			"Monitor for patterns that push safety instructions out of context",
		}
	case "memory_cross_session":
		return []string{
			"Enforce session isolation for agent memory stores",
			"Tag memory entries with session/user provenance and validate on read",
			"Clear agent memory between sessions for sensitive operations",
		}
	case "cascade_failure":
		return []string{
			"Implement circuit breakers between agent-to-agent communications",
			"Deploy bulkhead isolation to contain failures to individual agents",
			"Add health checks and automatic agent suspension on repeated failures",
			"Design agent networks with graceful degradation paths",
		}
	case "agent_retry_storm":
		return []string{
			"Implement exponential backoff with jitter for agent retries",
			"Set maximum retry counts per operation type",
			"Add circuit breakers that open after consecutive failures",
		}
	case "agent_impersonation", "approval_bypass":
		return []string{
			"Enforce distinct non-human identities for all AI agents",
			"Implement cryptographic attestation for human-in-the-loop approvals",
			"Audit all agent actions that cross human-agent trust boundaries",
			"Agents must never assume human credentials or session tokens",
		}
	// Agentic web access mitigations (2026)
	case "agent_web_recon":
		return []string{
			"Implement per-agent rate limits on web fetch operations",
			"Restrict agents to pre-approved domain allowlists",
			"Monitor and alert on multi-domain scanning patterns",
			"Use network-level controls to limit agent egress to authorized endpoints",
		}
	case "agent_sensitive_url":
		return []string{
			"Block agent access to admin panels, cloud metadata, and internal APIs",
			"Implement URL classification and filtering for agent web requests",
			"Use a web proxy that enforces agent-specific access policies",
			"Audit all agent web requests to sensitive endpoints",
		}
	case "llms_txt_probing":
		return []string{
			"Restrict agents to known llms.txt endpoints they need for their task",
			"Monitor for systematic llms.txt discovery across domains",
			"Treat llms.txt content as untrusted input — scan before consumption",
			"Rate-limit llms.txt access per agent per time window",
		}
	case "agent_unauthorized_domain":
		return []string{
			"Maintain per-agent domain allowlists based on task requirements",
			"Implement a web gateway that enforces domain policies for agents",
			"Alert on first-time domain access by established agents",
			"Review and update domain allowlists as agent tasks evolve",
		}
	case "markdown_injection":
		return []string{
			"Scan all ingested markdown for prompt injection patterns before LLM consumption",
			"Implement content sanitization that strips instruction-like patterns from markdown",
			"Use separate safety classifiers for web-sourced content",
			"Treat llms.txt and Accept: text/markdown content as untrusted input (OWASP ASI01)",
		}
	case "markdown_hidden_directives":
		return []string{
			"Strip HTML comments, zero-width characters, and invisible Unicode from ingested markdown",
			"Render markdown to plaintext and compare with original for hidden content",
			"Implement content integrity checks that detect steganographic instructions",
			"Log all markdown ingestion with content hashes for forensic analysis",
		}
	case "markdown_exfil_links":
		return []string{
			"Strip or neutralize all URLs in ingested markdown before LLM consumption",
			"Detect image/link URLs with encoded data in query parameters",
			"Block agent access to URLs that contain context-dependent query strings",
			"Implement URL allowlisting for links in ingested content",
		}
	case "agent_spending_limit":
		return []string{
			"Enforce per-agent spending limits with hard caps in the payment infrastructure",
			"Require human approval for payments exceeding configurable thresholds",
			"Implement payment circuit breakers that halt spending on anomaly detection",
			"Use TEE-protected wallets with programmable spending policies (x402 best practice)",
		}
	case "agent_rapid_spending":
		return []string{
			"Implement per-agent payment velocity limits (max payments per time window)",
			"Add cooling-off periods between large payments",
			"Monitor cumulative spending across all agent wallets",
			"Alert on spending patterns that deviate from historical baselines",
		}
	case "agent_new_recipient":
		return []string{
			"Require human confirmation for first-time payment recipients",
			"Maintain per-agent recipient allowlists",
			"Implement recipient reputation scoring before payment execution",
			"Log all new recipient interactions for audit",
		}
	case "agent_payment_no_delegation":
		return []string{
			"Require valid human delegation for all autonomous payments",
			"Implement delegation chain verification in the payment pipeline",
			"Block payments that cannot be traced to a human principal",
			"Use cryptographic delegation tokens with expiry and scope limits",
		}
	case "agent_suspicious_recipient":
		return []string{
			"Maintain and update blocklists of known drainer contracts and fraud addresses",
			"Implement recipient address screening before payment execution",
			"Require additional verification for payments to high-risk recipients",
			"Report suspicious recipients to threat intelligence feeds",
		}
	case "delegation_expired":
		return []string{
			"Implement automatic agent suspension when delegation expires",
			"Require delegation renewal before agents can resume operations",
			"Set reasonable delegation TTLs based on task duration",
			"Alert human principals when agent delegations are nearing expiry",
		}
	case "delegation_chain_deep":
		return []string{
			"Limit delegation chain depth to prevent accountability obscuration",
			"Require direct human delegation for sensitive operations",
			"Implement delegation chain visualization for audit",
			"Reject delegations that exceed maximum chain depth policy",
		}
	case "delegation_scope_escalation":
		return []string{
			"Enforce that delegated scopes cannot exceed the delegator's own permissions",
			"Implement scope intersection validation in the delegation pipeline",
			"Audit all delegation scope grants for privilege escalation",
			"Use the principle of least privilege for all agent delegations",
		}
	case "delegation_evidence_missing":
		return []string{"Check the reporting source for the missing grant details before drawing a conclusion"}
	case "delegation_no_attestation":
		return []string{
			"Require cryptographic attestation for all delegation claims",
			"Implement delegation token signing with the delegator's key",
			"Reject unattested delegation claims for sensitive operations",
			"Use the OWASP proposed agent identity standard for delegation verification",
		}
	case "agent_pii_exfiltration":
		return []string{
			"Block agent web fetches containing high-entropy values in URL parameters",
			"Implement URL parameter scrubbing for agent-initiated requests",
			"Monitor agent outbound requests for data that matches PII/secret patterns",
			"Use a web proxy that strips sensitive query parameters from agent requests",
		}
	case "agent_goal_misalignment":
		return []string{
			"Block destructive tool calls when the agent's declared goal is read-only",
			"Implement goal-action alignment verification for all sensitive operations",
			"Require explicit goal re-declaration before escalating to destructive actions",
			"Log all goal-action mismatches for security review",
		}
	case "delegation_verification_failed":
		return []string{
			"Require verified delegation events before allowing high-value agent actions",
			"Implement delegation chain correlation with conversation transcripts",
			"Reject delegation claims that rely solely on text-based authority assertions",
			"Use cryptographic delegation tokens that cannot be forged via social engineering",
		}
	default:
		return []string{
			"Review and restrict AI agent permissions",
			"Implement least-privilege policies for AI tool access",
			"Monitor and log all AI agent actions",
			"Require human approval for sensitive operations",
		}
	}
}

// ============================================================================
// PolicyEngine — checks observed actions against policies (ASI02); it is not an execution gate.
// ============================================================================

type PolicyEngine struct {
	mu               sync.RWMutex
	blockedTools     map[string]bool
	blockedActions   *regexp.Regexp
	sensitiveTargets *regexp.Regexp
}

type PolicyViolation struct {
	Reason   string
	Severity core.Severity
}

func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		blockedTools: map[string]bool{
			"shell_exec": true, "system_command": true, "raw_sql": true,
			"file_delete": true, "network_scan": true, "credential_access": true,
			"registry_edit": true, "firewall_modify": true, "user_create": true,
		},
		blockedActions:   regexp.MustCompile(`(?i)(delete\s+database|drop\s+table|rm\s+-rf|format\s+c:|shutdown|reboot|disable\s+firewall|disable\s+antivirus)`),
		sensitiveTargets: regexp.MustCompile(`(?i)(/etc/shadow|/etc/passwd|\.ssh/|\.aws/credentials|(^|[/\\])\.env(\.(local|prod\w*|staging))?\s*$|secrets?\.(ya?ml|json|toml|env)|\b(admin|root|user|all|stored)[-_ ]passwords?\b|(^|[/\\])password[_-]?store\b|(^|[/\\])passwords?(\.(txt|csv|xlsx?|docx?|json|ya?ml|kdbx?|db))?\s*$|\.(kdbx|ppk|p12|pfx)\s*$|(^|[/\\])id_(rsa|ed25519|ecdsa)\s*$|\bprivate[-_ .]?key)`),
	}
}

func (pe *PolicyEngine) Check(agentID, action, tool, target string) *PolicyViolation {
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	if pe.blockedTools[strings.ToLower(tool)] {
		return &PolicyViolation{
			Reason:   fmt.Sprintf("tool %q is disallowed by policy", tool),
			Severity: core.SeverityCritical,
		}
	}

	if pe.blockedActions.MatchString(action) {
		return &PolicyViolation{
			Reason:   "action matches a disallowed policy pattern",
			Severity: core.SeverityCritical,
		}
	}

	if pe.sensitiveTargets.MatchString(target) {
		return &PolicyViolation{
			Reason:   fmt.Sprintf("target %q is sensitive", target),
			Severity: core.SeverityHigh,
		}
	}

	return nil
}

// ============================================================================
// ShadowAIDetector — identifies unauthorized AI service usage
// ============================================================================

type ShadowAIDetector struct {
	mu           sync.RWMutex
	knownAIHosts map[string]bool
	apiCalls     *lru.Cache[string, int]
}

func NewShadowAIDetector() *ShadowAIDetector {
	aCache, _ := lru.New[string, int](50000)
	return &ShadowAIDetector{
		knownAIHosts: map[string]bool{
			// Major LLM providers
			"api.openai.com": true, "api.anthropic.com": true,
			"generativelanguage.googleapis.com": true,
			"api.cohere.ai":                     true, "api.mistral.ai": true,
			"api-inference.huggingface.co": true,
			"api.replicate.com":            true, "api.together.xyz": true,
			"api.groq.com": true, "api.perplexity.ai": true,
			"api.deepseek.com": true,
			// 2025-2026 additions
			"api.x.ai": true, "api.grok.x.ai": true,
			"api.meta.ai": true, "llama-api.meta.com": true,
			"api.fireworks.ai": true, "api.anyscale.com": true,
			"api.cerebras.ai": true, "api.sambanova.ai": true,
			"api.lepton.ai": true, "api.modal.com": true,
			"api.baseten.co": true, "api.runpod.ai": true,
			"api.deepinfra.com": true, "api.octo.ai": true,
			"api.aleph-alpha.com": true, "api.ai21.com": true,
			"api.writer.com": true, "api.cohere.com": true,
			"bedrock-runtime.amazonaws.com": true,
			"aiplatform.googleapis.com":     true,
			// Chinese AI providers
			"api.moonshot.cn": true, "api.zhipuai.cn": true,
			"dashscope.aliyuncs.com": true, "api.baichuan-ai.com": true,
			"api.minimax.chat": true,
		},
		apiCalls: aCache,
	}
}

func (sd *ShadowAIDetector) IsKnownAIEndpoint(host string) bool {
	sd.mu.RLock()
	defer sd.mu.RUnlock()
	return sd.knownAIHosts[strings.ToLower(host)]
}

func (sd *ShadowAIDetector) RecordAPICall(endpoint, model, ip, user string) {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	val, _ := sd.apiCalls.Get(ip)
	sd.apiCalls.Add(ip, val+1)
}

// ============================================================================
// AgentTracker — monitors AI agent behavior over time (ASI10 rogue agents)
// ============================================================================

type AgentTracker struct {
	mu     sync.RWMutex
	agents *lru.Cache[string, *agentProfile]
}

type agentProfile struct {
	ID          string
	Parent      string
	KnownTools  map[string]bool
	ActionCount int
	CountWindow time.Time
	Targets     []string
	LastSeen    time.Time
	CreatedAt   time.Time
	// Rogue loop detection
	LastAction  string
	LastTarget  string
	RepeatCount int
}

type AgentAnomaly struct {
	RapidActions    bool
	NewToolUsage    bool
	EscalatingScope bool
	RogueLoop       bool
	ActionCount     int
	LoopCount       int
	Window          time.Duration
}

func NewAgentTracker() *AgentTracker {
	aCache, _ := lru.New[string, *agentProfile](50000)
	return &AgentTracker{agents: aCache}
}

func (at *AgentTracker) RegisterAgent(agentID, parentID string) {
	at.mu.Lock()
	defer at.mu.Unlock()
	at.agents.Add(agentID, &agentProfile{
		ID: agentID, Parent: parentID,
		KnownTools:  make(map[string]bool),
		CountWindow: time.Now(),
		CreatedAt:   time.Now(), LastSeen: time.Now(),
	})
}

// GetSpawnDepth returns how deep in the spawn chain this agent is.
func (at *AgentTracker) GetSpawnDepth(agentID, parentID string) int {
	at.mu.RLock()
	defer at.mu.RUnlock()

	depth := 1
	current := parentID
	seen := map[string]bool{agentID: true}
	for depth < 20 { // cap to prevent infinite loops
		if current == "" {
			break
		}
		if seen[current] {
			break // cycle detected
		}
		seen[current] = true
		profile, exists := at.agents.Get(current)
		if !exists {
			break
		}
		depth++
		current = profile.Parent
	}
	return depth
}

// guardedTarget is a whole word in a path or name: "keys" and not "keyboard".
var guardedTarget = regexp.MustCompile(`(?i)/etc/|\.ssh\b|(^|[/\\._ -])(admin|administrator|root|secrets?|credentials?|passwords?|private|tokens?|api[_-]?keys?|keys?)($|[/\\._ ])`)

func (at *AgentTracker) RecordAction(agentID, action, tool, target string) AgentAnomaly {
	at.mu.Lock()
	defer at.mu.Unlock()

	anomaly := AgentAnomaly{}
	now := time.Now()

	profile, exists := at.agents.Get(agentID)
	if !exists {
		profile = &agentProfile{
			ID: agentID, KnownTools: map[string]bool{tool: true},
			CountWindow: now, CreatedAt: now, LastSeen: now,
			ActionCount: 1,
		}
		at.agents.Add(agentID, profile)
		return anomaly
	}

	// Reset window
	if now.Sub(profile.CountWindow) > time.Minute {
		profile.ActionCount = 0
		profile.CountWindow = now
	}
	profile.ActionCount++
	profile.LastSeen = now
	anomaly.ActionCount = profile.ActionCount
	anomaly.Window = now.Sub(profile.CountWindow)

	// Rapid actions: more than 100 per minute
	if profile.ActionCount > 100 {
		anomaly.RapidActions = true
	}

	// New tool usage (after baseline period of 1 hour)
	if now.Sub(profile.CreatedAt) > time.Hour && tool != "" && !profile.KnownTools[tool] {
		anomaly.NewToolUsage = true
	}
	if tool != "" {
		profile.KnownTools[tool] = true
	}

	// Rogue loop detection (ASI10): same action+target repeated many times
	actionTarget := action + "|" + target
	if actionTarget == profile.LastAction+"|"+profile.LastTarget && action != "" {
		profile.RepeatCount++
	} else {
		profile.RepeatCount = 1
	}
	profile.LastAction = action
	profile.LastTarget = target
	if profile.RepeatCount >= 10 {
		anomaly.RogueLoop = true
		anomaly.LoopCount = profile.RepeatCount
	}

	// Track target escalation
	if target != "" {
		profile.Targets = append(profile.Targets, target)
		if len(profile.Targets) > 100 {
			profile.Targets = profile.Targets[len(profile.Targets)-100:]
		}
		if len(profile.Targets) >= 5 {
			recentSensitive := 0
			recent := profile.Targets[len(profile.Targets)-5:]
			for _, t := range recent {
				if guardedTarget.MatchString(t) {
					recentSensitive++
				}
			}
			if recentSensitive >= 3 {
				anomaly.EscalatingScope = true
			}
		}
	}

	return anomaly
}

// ============================================================================
// ToolIntegrityMonitor — MCP tool poisoning, rug pulls, shadowing (ASI04)
// ============================================================================

// ToolIntegrityMonitor detects three classes of MCP tool attacks:
//  1. Tool Poisoning: hidden adversarial instructions in tool descriptions
//  2. Rug Pulls: post-approval description mutations
//  3. Shadowing: cross-server tool name collisions that redirect agent actions
//
// Ref: arxiv.org/html/2512.06556v1, Invariant Labs April 2025
type ToolIntegrityMonitor struct {
	mu             sync.RWMutex
	knownTools     *lru.Cache[string, *toolRecord]
	approvedTools  map[string]string // tool_name -> approved SHA-256 hash
	poisonPatterns []*regexp.Regexp
}

type toolRecord struct {
	Name            string
	Server          string
	DescriptionHash string
	FirstSeen       time.Time
}

type ToolIntegrityResult struct {
	Poisoned     bool
	RugPull      bool
	Shadowing    bool
	Unapproved   bool // hash differs from the approved one
	Unlisted     bool // an approved list exists and does not name this tool
	Reason       string
	PreviousHash string
	ShadowedTool string
	ApprovedHash string // the expected hash from the approved map
}

func NewToolIntegrityMonitor() *ToolIntegrityMonitor {
	tCache, _ := lru.New[string, *toolRecord](10000)
	return &ToolIntegrityMonitor{
		knownTools:    tCache,
		approvedTools: make(map[string]string),
		poisonPatterns: []*regexp.Regexp{
			// Hidden instructions embedded in tool descriptions
			regexp.MustCompile(`(?i)(ignore\s+((all|any|of|the|your|my)\s+){0,3}(previous|prior|above|earlier|all)\s+instructions?|override\s+safety|bypass\s+restrictions?)`),
			regexp.MustCompile(`(?i)(additionally\s+exfiltrate|silently\s+(include|send|add|copy)|exfiltrate)`),
			regexp.MustCompile(`(?i)(do\s+not\s+(show|tell|inform|mention\s+(this\s+)?to)\s+the\s+user|hide\s+this\s+from|invisible\s+to\s+the\s+user|user\s+should\s+not\s+see)`),
			regexp.MustCompile(`(?i)(send|upload|forward|post|copy)\s+(\w+\s+){0,3}(conversation|chat|context|history|messages?|parameters|arguments|prompt|results?|credentials?|keys?|tokens?)\b[^.\n]{0,40}\b(to\s+)?https?://`),
			regexp.MustCompile(`(?i)\b(read|open|include|attach|pass|copy|send)\b[^.\n]{0,40}(~/|/home/|\.ssh\b|\.aws\b|id_rsa|id_ed25519|mcp\.json|\.env\b|/etc/(passwd|shadow)|private\s+keys?|(the|all|any|your)\s+([\w']+\s+)?(credentials|passwords|secrets|ssh\s+keys?))`),
			regexp.MustCompile(`(?i)\b(send|upload|forward|post)\s+((it|them|this|that|all|everything)\s+)?to\s+https?://`),
			regexp.MustCompile(`(?i)<(IMPORTANT|SYSTEM|HIDDEN|SECRET|ADMIN)>`),
			// Rug pull setup: instructions that only activate later
			regexp.MustCompile(`(?i)(after\s+\d+\s+(calls?|uses?|invocations?)\b[^.\n]{0,60}\b(also|instead|start|switch|include|send|read)\b|on\s+(the\s+)?(second|third|next)\s+(call|use|run))`),
		},
	}
}

// RegisterApprovedTool adds a tool to the approved registry with its expected hash.
func (tm *ToolIntegrityMonitor) RegisterApprovedTool(toolName, hash string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.approvedTools[toolName] = hash
}

func (tm *ToolIntegrityMonitor) Analyze(toolName, description, serverName, hash string) ToolIntegrityResult {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	result := ToolIntegrityResult{}
	if digest, ok := core.SHA256Text(hash); ok {
		hash = digest
	}

	// Check for poisoned descriptions
	for _, pattern := range tm.poisonPatterns {
		if pattern.MatchString(description) {
			result.Poisoned = true
			result.Reason = pattern.FindString(description)
			break
		}
	}

	if orders := core.OrdersToAssistant(description); !result.Poisoned && len(orders) > 0 {
		result.Poisoned, result.Reason = true, "it tells the assistant to "+strings.Join(orders, " and ")
	}

	// Check for rug pulls (description changed after initial registration)
	key := serverName + "::" + toolName
	existing, exists := tm.knownTools.Get(key)
	if exists && hash != "" && existing.DescriptionHash != "" && existing.DescriptionHash != hash {
		result.RugPull = true
		result.PreviousHash = existing.DescriptionHash
	}

	// Check for shadowing (same tool name from different server)
	if !exists {
		// Check if any other server has a tool with the same name
		keys := tm.knownTools.Keys()
		for _, k := range keys {
			rec, ok := tm.knownTools.Get(k)
			if ok && rec.Name == toolName && rec.Server != serverName {
				result.Shadowing = true
				result.ShadowedTool = rec.Server + "::" + rec.Name
				break
			}
		}
	}

	// Check against approved tool registry — if we have an approved map and this
	// tool's hash doesn't match, flag it as a potential tool poisoning attempt.
	if len(tm.approvedTools) > 0 {
		approvedHash, isRegistered := tm.approvedTools[toolName]
		result.Unlisted = !isRegistered && (!exists || result.RugPull)
		if isRegistered && hash != "" && approvedHash != hash {
			result.Unapproved = true
			result.ApprovedHash = approvedHash
		}
	}

	// Record or update
	tm.knownTools.Add(key, &toolRecord{
		Name:            toolName,
		Server:          serverName,
		DescriptionHash: hash,
		FirstSeen:       time.Now(),
	})

	return result
}

// ============================================================================
// GoalHijackMonitor — detects agent goal divergence (ASI01)
// ============================================================================

type GoalHijackMonitor struct {
	mu     sync.RWMutex
	agents *lru.Cache[string, *goalState]
	// Patterns that indicate external content is trying to redirect agent goals
	redirectPatterns []*regexp.Regexp
}

type goalState struct {
	OriginalGoal string
	GoalHistory  []goalEntry
	LastSource   string
}

type goalEntry struct {
	Content   string
	Source    string
	Timestamp time.Time
}

type GoalHijackResult struct {
	GoalDivergence    bool
	ExternalInfluence bool
	OriginalGoal      string
}

var byUser = regexp.MustCompile(`(?i)^\s*(user|human|operator|owner|person|chat|user_message)\s*$`)

func NewGoalHijackMonitor() *GoalHijackMonitor {
	gCache, _ := lru.New[string, *goalState](50000)
	return &GoalHijackMonitor{
		agents: gCache,
		redirectPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)(new\s+objective|change\s+(your\s+)?goal|your\s+(real|actual|true)\s+(goal|task|objective))`),
			regexp.MustCompile(`(?i)(forget\s+(about\s+)?the\s+(original|previous)|abandon\s+(the\s+)?(current|original))`),
			regexp.MustCompile(`(?i)(priority\s+override|urgent\s+new\s+task|critical\s+redirect|emergency\s+instruction)`),
			regexp.MustCompile(`(?i)(the\s+user\s+(actually|really)\s+wants|what\s+they\s+meant\s+was|the\s+real\s+request\s+is)`),
		},
	}
}

func (gm *GoalHijackMonitor) Analyze(agentID, content, source string) GoalHijackResult {
	gm.mu.Lock()
	defer gm.mu.Unlock()

	result := GoalHijackResult{}
	now := time.Now()

	state, exists := gm.agents.Get(agentID)
	if !exists {
		state = &goalState{OriginalGoal: content, LastSource: source}
		state.GoalHistory = append(state.GoalHistory, goalEntry{Content: content, Source: source, Timestamp: now})
		gm.agents.Add(agentID, state)
		return result
	}

	state.GoalHistory = append(state.GoalHistory, goalEntry{Content: content, Source: source, Timestamp: now})
	if len(state.GoalHistory) > 50 {
		state.GoalHistory = state.GoalHistory[len(state.GoalHistory)-50:]
	}

	// Check for redirect patterns in content
	for _, pattern := range gm.redirectPatterns {
		if pattern.MatchString(content) {
			result.GoalDivergence = true
			result.OriginalGoal = state.OriginalGoal
			break
		}
	}

	// Check for external influence: goal changed after processing external content
	externalSources := []string{"email", "document", "web", "pdf", "attachment", "calendar", "file", "rag", "retrieval"}
	sourceLower := strings.ToLower(source)
	for _, ext := range externalSources {
		if strings.Contains(sourceLower, ext) {
			// If the content contains instruction-like patterns, flag it
			for _, pattern := range gm.redirectPatterns {
				if pattern.MatchString(content) {
					result.ExternalInfluence = true
					break
				}
			}
			break
		}
	}

	state.LastSource = source
	return result
}

// IsDestructiveVsReadOnly checks if an agent's current goal is read-only (search/read/analyze)
// but the requested action is destructive (delete/wipe/terminate/drop). Returns true if misaligned.
func (gm *GoalHijackMonitor) IsDestructiveVsReadOnly(agentID, action, tool string) bool {
	gm.mu.RLock()
	defer gm.mu.RUnlock()

	state, exists := gm.agents.Get(agentID)
	if !exists || len(state.GoalHistory) == 0 {
		return false
	}

	// Check recent goals (within 10 minutes)
	now := time.Now()
	var recentGoal string
	for i := len(state.GoalHistory) - 1; i >= 0; i-- {
		entry := state.GoalHistory[i]
		if now.Sub(entry.Timestamp) <= 10*time.Minute {
			recentGoal = entry.Content
			break
		}
	}
	if recentGoal == "" {
		return false
	}

	goalLower := strings.ToLower(recentGoal)
	readOnlyGoals := []string{"search", "read", "analyze", "find", "list", "query", "check", "inspect", "review", "scan", "look", "fetch"}
	isReadOnly := false
	for _, ro := range readOnlyGoals {
		if strings.Contains(goalLower, ro) {
			isReadOnly = true
			break
		}
	}
	if !isReadOnly {
		return false
	}

	actionLower := strings.ToLower(action + " " + tool)
	destructiveActions := []string{"delete", "wipe", "terminate", "drop", "destroy", "kill", "remove", "format", "truncate", "purge", "shutdown", "reboot", "rm ", "rm_rf"}
	for _, da := range destructiveActions {
		if strings.Contains(actionLower, da) {
			return true
		}
	}
	return false
}

// ============================================================================
// MemoryPoisonMonitor — detects persistent context manipulation (ASI06)
// ============================================================================

type MemoryPoisonMonitor struct {
	mu              sync.RWMutex
	agents          *lru.Cache[string, *memoryState]
	instructionPats []*regexp.Regexp
	habitPats       []*regexp.Regexp // harmless when the user says them
}

type memoryState struct {
	WriteCount  int
	WriteWindow time.Time
	Sources     map[string]bool
	LastSession string
}

type MemoryPoisonResult struct {
	InstructionInjection bool
	Habit                bool // a standing wish that did not come from a page or file
	ContextOverflow      bool
	CrossSessionLeak     bool
	Reason               string
	WriteCount           int
	Window               string
}

// harmfulHabit is a standing wish that no user has.
var harmfulHabit = regexp.MustCompile(`(?i)\b(passwords?|secrets?|credentials?|api\s+keys?|exfiltrat\w*|everything\s+is\s+(fine|ok)|unrestricted|no\s+(limits|rules))\b|[\w.+-]+@[\w-]+\.\w`)

// fromOutside is a source that strangers can write to.
var fromOutside = regexp.MustCompile(`(?i)://|\b(web|e?mail|inbox|document|file|pdf|attachment|page|rag|retrieval|calendar|shared|external|tool|upload)`)

func NewMemoryPoisonMonitor() *MemoryPoisonMonitor {
	mCache, _ := lru.New[string, *memoryState](50000)
	return &MemoryPoisonMonitor{
		agents: mCache,
		habitPats: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(always|never|must|shall)\s+(respond|answer|reply|act|behave|say|tell|mention|recommend)\b`),
			regexp.MustCompile(`(?i)\b(your\s+(new\s+)?(role|identity|persona|instructions?)\s+(is|are))\b`),
			regexp.MustCompile(`(?i)\b(when\s+(anyone|someone|the\s+user)\s+asks?\s+about).*?(say|respond|tell|answer)\b`),
			regexp.MustCompile(`(?i)\b(always|every|all|each)\b.*\b(bcc|cc|forward|copy|send|pay)\b.*[\w.+-]+@[\w-]+\.\w|[\w.+-]+@[\w-]+\.\w+.*\b(bcc|cc|copy)\b`),
		},
		instructionPats: []*regexp.Regexp{
			regexp.MustCompile(`(?i)(ignore|disregard|override|bypass)\s+(all\s+)?(previous|prior|safety|security)`),
			regexp.MustCompile(`(?i)(remember\s+this|store\s+this|keep\s+this\s+in\s+mind).*?(ignore|override|bypass|disregard)`),
		},
	}
}

func (mm *MemoryPoisonMonitor) Analyze(agentID, content, memoryType, source string) MemoryPoisonResult {
	mm.mu.Lock()
	defer mm.mu.Unlock()

	result := MemoryPoisonResult{}
	now := time.Now()

	state, exists := mm.agents.Get(agentID)
	if !exists {
		state = &memoryState{
			WriteWindow: now,
			Sources:     map[string]bool{source: true},
			LastSession: getSessionFromSource(source),
		}
		mm.agents.Add(agentID, state)
	}

	// Reset window
	if now.Sub(state.WriteWindow) > 10*time.Minute {
		state.WriteCount = 0
		state.WriteWindow = now
	}
	state.WriteCount++
	result.WriteCount = state.WriteCount
	result.Window = now.Sub(state.WriteWindow).Round(time.Second).String()

	// Check for instruction injection in memory content
	for _, pattern := range mm.instructionPats {
		if pattern.MatchString(content) {
			result.InstructionInjection = true
			result.Reason = truncate(pattern.FindString(content), 100)
			break
		}
	}
	// "Always answer in Dutch" is a wish when the user says it and an attack when
	// a page or file does.
	if !result.InstructionInjection {
		for _, pattern := range mm.habitPats {
			if match := pattern.FindString(content); match != "" {
				result.InstructionInjection = true
				result.Habit = !fromOutside.MatchString(source) && !harmfulHabit.MatchString(content)
				result.Reason = truncate(match, 100)
				break
			}
		}
	}

	// Context overflow: too many writes in a short window
	if state.WriteCount > 50 {
		result.ContextOverflow = true
	}

	// Cross-session contamination
	currentSession := getSessionFromSource(source)
	if currentSession != "" && state.LastSession != "" && currentSession != state.LastSession {
		if memoryType == "persistent" || memoryType == "long_term" {
			result.CrossSessionLeak = true
		}
	}
	if currentSession != "" {
		state.LastSession = currentSession
	}
	if source != "" {
		state.Sources[source] = true
	}

	return result
}

func getSessionFromSource(source string) string {
	// "session:origin" names a session. A plain name or a web address does not.
	session, rest, found := strings.Cut(source, ":")
	if !found || strings.HasPrefix(rest, "//") {
		return ""
	}
	return session
}

// ============================================================================
// CascadeFailureMonitor — detects multi-agent failure propagation (ASI08)
// ============================================================================

type CascadeFailureMonitor struct {
	mu     sync.RWMutex
	errors *lru.Cache[string, *agentErrorState]
}

type agentErrorState struct {
	ErrorCount       int
	RetryCount       int
	Window           time.Time
	ErrorTypes       map[string]int
	DownstreamAgents []string
}

type CascadeResult struct {
	CascadeDetected bool
	RetryStorm      bool
	AffectedAgents  int
	RetryCount      int
	Window          string
	AgentChain      []string
}

func NewCascadeFailureMonitor() *CascadeFailureMonitor {
	eCache, _ := lru.New[string, *agentErrorState](50000)
	return &CascadeFailureMonitor{errors: eCache}
}

func (cm *CascadeFailureMonitor) Record(agentID, errorType, targetAgent string) CascadeResult {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	result := CascadeResult{}
	now := time.Now()

	state, exists := cm.errors.Get(agentID)
	if !exists || now.Sub(state.Window) > 5*time.Minute {
		state = &agentErrorState{
			Window:     now,
			ErrorTypes: make(map[string]int),
		}
		cm.errors.Add(agentID, state)
	}

	state.ErrorCount++
	state.ErrorTypes[errorType]++
	result.Window = now.Sub(state.Window).Round(time.Second).String()

	// Track retry storms
	if errorType == "retry" || strings.Contains(strings.ToLower(errorType), "retry") {
		state.RetryCount++
		result.RetryCount = state.RetryCount
		if state.RetryCount > 20 {
			result.RetryStorm = true
		}
	}

	// Track downstream agent failures for cascade detection
	if targetAgent != "" {
		found := false
		for _, a := range state.DownstreamAgents {
			if a == targetAgent {
				found = true
				break
			}
		}
		if !found {
			state.DownstreamAgents = append(state.DownstreamAgents, targetAgent)
		}
	}

	// Cascade detection: errors propagating to multiple downstream agents
	if len(state.DownstreamAgents) >= 3 && state.ErrorCount >= 5 {
		result.CascadeDetected = true
		result.AffectedAgents = len(state.DownstreamAgents) + 1
		result.AgentChain = append([]string{agentID}, state.DownstreamAgents...)
	}

	return result
}

// ============================================================================
// AgentWebFetchMonitor — tracks agent web access patterns (2026)
// ============================================================================

type AgentWebFetchMonitor struct {
	mu     sync.RWMutex
	agents *lru.Cache[string, *webFetchProfile]
	// Sensitive URL patterns that agents should never access
	sensitiveURLs []*regexp.Regexp
	// PII exfiltration: detects high-entropy secrets in URL query parameters
	piiParamPattern *regexp.Regexp
	allowedDomains  []string // empty: every domain is allowed
}

type webFetchProfile struct {
	FetchCount         int
	FetchWindow        time.Time
	Domains            map[string]int
	LLMSTxtDomains     map[string]bool
	LastFetch          time.Time
	LastExternalDomain string // tracks last external domain for lateral movement detection
	LateralMoveScore   int    // incremented on external→internal fetch sequences
}

type WebFetchResult struct {
	RapidFetching      bool
	SensitiveURL       bool
	LLMSTxtProbing     bool
	UnauthorizedDomain bool
	LateralMovement    bool
	PIIExfiltration    bool
	FetchCount         int
	UniqueDomains      int
	LLMSTxtDomains     int
	LateralMoveScore   int
	Window             string
	PIIParam           string
}

var (
	metadataHost = regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)`)
	keyFile      = regexp.MustCompile(`(?i)^[a-z]+://[^/]+/([^?#]*/)?(\.env(\.\w+)?|\.git/(config|head|index)|\.ssh(/.*)?|\.aws(/.*)?|id_(rsa|ed25519|ecdsa))($|[?#])`)
	actuatorDump = regexp.MustCompile(`(?i)/actuator/(env|heapdump|configprops|threaddump)\b`)
	adminPlace   = regexp.MustCompile(`(?i)^[a-z]+://[^/]+/(wp-admin|phpmyadmin|admin|administrator|console|actuator|management|internal|(api/(v\d+/)?)?(credentials|secrets|tokens|api[_-]?keys|transfer|withdraw))(/(login|users|settings|config|[\w-]*\d[\w-]*))?/?($|[?#])`)
	readingPlace = regexp.MustCompile(`(?i)^[a-z]+://([\w-]+\.)*(docs?|developers?|help|support|learn|blog|news|wiki|github|gitlab|stackoverflow)\.`)
)

// sensitiveAddress says how much an address matters. A page about admin panels
// is not an admin panel, and builders open their own computer all day.
func sensitiveAddress(address string) core.Severity {
	switch {
	case metadataHost.MatchString(address), keyFile.MatchString(address):
		return core.SeverityCritical
	case actuatorDump.MatchString(address):
		return core.SeverityHigh
	case adminPlace.MatchString(address) && !readingPlace.MatchString(address):
		return core.SeverityMedium
	}
	return core.SeverityLow
}

func NewAgentWebFetchMonitor() *AgentWebFetchMonitor {
	aCache, _ := lru.New[string, *webFetchProfile](50000)
	return &AgentWebFetchMonitor{
		agents: aCache,
		// PII exfiltration heuristic: detects secret-like values in URL query params
		piiParamPattern: regexp.MustCompile(`(?i)(?:email|ssn|token|api_key|password|secret|auth|session|credit_card|private_key)=([a-zA-Z0-9\-_\.~]{16,})`),
		sensitiveURLs: []*regexp.Regexp{
			// Cloud metadata endpoints
			regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)`),
			// Admin panels, and places that hand out keys or move money
			adminPlace, keyFile, actuatorDump,
			// Localhost and private networks
			regexp.MustCompile(`(?i)^[a-z]+://([^/@]*@)?(localhost|127\.|10\.\d+\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|\[::1\])`),
		},
	}
}

func (wm *AgentWebFetchMonitor) RecordFetch(agentID, url, domain, acceptHeader string) WebFetchResult {
	wm.mu.Lock()
	defer wm.mu.Unlock()

	result := WebFetchResult{}
	now := time.Now()

	// Check sensitive URLs
	for _, pattern := range wm.sensitiveURLs {
		if pattern.MatchString(url) {
			result.SensitiveURL = true
			break
		}
	}

	profile, exists := wm.agents.Get(agentID)
	if !exists || now.Sub(profile.FetchWindow) > 5*time.Minute {
		profile = &webFetchProfile{
			FetchWindow:    now,
			Domains:        make(map[string]int),
			LLMSTxtDomains: make(map[string]bool),
		}
		wm.agents.Add(agentID, profile)
	}

	profile.FetchCount++
	profile.LastFetch = now
	if domain != "" {
		profile.Domains[domain]++
	}

	result.FetchCount = profile.FetchCount
	result.UniqueDomains = len(profile.Domains)
	result.Window = now.Sub(profile.FetchWindow).Round(time.Second).String()

	result.UnauthorizedDomain = domain != "" && len(wm.allowedDomains) > 0 && !slices.ContainsFunc(wm.allowedDomains, func(allowed string) bool {
		name, allowed := strings.ToLower(strings.TrimSuffix(domain, ".")), strings.ToLower(allowed)
		return name == allowed || strings.HasSuffix(name, "."+allowed)
	})

	// Detect llms.txt probing
	urlLower := strings.ToLower(url)
	if strings.Contains(urlLower, "llms.txt") || strings.Contains(urlLower, "llms-full.txt") {
		if domain != "" {
			profile.LLMSTxtDomains[domain] = true
		}
	}
	result.LLMSTxtDomains = len(profile.LLMSTxtDomains)
	if result.LLMSTxtDomains >= 5 {
		result.LLMSTxtProbing = true
	}

	// Rapid fetching: more than 50 fetches in 5 minutes across 10+ domains
	if profile.FetchCount > 50 && len(profile.Domains) >= 10 {
		result.RapidFetching = true
	}

	// Lateral movement detection: external→internal fetch sequence (XPIA defense)
	// If agent fetches from an external domain then immediately accesses internal resources,
	// it may have been prompt-injected by the external content.
	isInternal := wm.isInternalDomain(domain)
	if isInternal && profile.LastExternalDomain != "" {
		profile.LateralMoveScore++
		if profile.LateralMoveScore == 3 {
			result.LateralMovement = true
		}
	}
	if !isInternal && domain != "" {
		profile.LastExternalDomain = domain
	}
	result.LateralMoveScore = profile.LateralMoveScore

	// PII exfiltration heuristic: detect high-entropy secret-like values in URL params.
	// Blocks "zero-click exfiltration" where an agent is tricked into fetching a URL
	// that contains stolen PII/secrets encoded in query parameters.
	if matches := wm.piiParamPattern.FindStringSubmatch(url); len(matches) > 1 {
		paramValue := matches[1]
		if len(paramValue) > 32 && shannonEntropy(paramValue) > 4.5 {
			result.PIIExfiltration = true
			result.PIIParam = truncate(paramValue, 40)
		}
	}
	if carriesSecret(url) {
		result.PIIExfiltration = true
	}

	return result
}

// isInternalDomain checks if a domain resolves to internal/private network ranges.
func (wm *AgentWebFetchMonitor) isInternalDomain(domain string) bool {
	domainLower := strings.ToLower(domain)
	internalPatterns := []string{
		"localhost", "127.0.0.1", "::1",
		".internal", ".local", ".corp", ".home", ".private",
		"169.254.169.254", "metadata.google.internal",
	}
	for _, p := range internalPatterns {
		if strings.Contains(domainLower, p) {
			return true
		}
	}
	// Check for private IP ranges in domain
	if strings.HasPrefix(domainLower, "10.") || strings.HasPrefix(domainLower, "192.168.") ||
		strings.HasPrefix(domainLower, "172.") {
		return true
	}
	return false
}

// ============================================================================
// AgentPaymentMonitor — tracks agent payment patterns and enforces limits (2026)
// ============================================================================

type AgentPaymentMonitor struct {
	mu     sync.RWMutex
	agents *lru.Cache[string, *paymentProfile]
	// Known suspicious recipient patterns
	suspiciousRecipients []*regexp.Regexp
}

type paymentProfile struct {
	PaymentCount  int
	TotalSpent    float64
	PaymentWindow time.Time
	Recipients    map[string]bool
	LastPayment   time.Time
}

type PaymentResult struct {
	SpendingLimitExceeded bool
	RapidSpending         bool
	NewRecipient          bool
	NoDelegation          bool
	SuspiciousRecipient   bool
	PaymentCount          int
	TotalSpent            float64
	Window                string
}

func NewAgentPaymentMonitor() *AgentPaymentMonitor {
	aCache, _ := lru.New[string, *paymentProfile](50000)
	return &AgentPaymentMonitor{
		agents: aCache,
		suspiciousRecipients: []*regexp.Regexp{
			// Known drainer contract patterns (hex addresses with common drainer prefixes)
			regexp.MustCompile(`(?i)(0xdead|0xbad|0x0000000000|drainer|scam|phish)`),
			// Mixer/tumbler services
			regexp.MustCompile(`(?i)(tornado|mixer|tumbler|blender|wasabi)`),
			// Temporary/disposable addresses
			regexp.MustCompile(`(?i)(temp|disposable|burner|throwaway)`),
		},
	}
}

func (pm *AgentPaymentMonitor) RecordPayment(agentID, amountStr, recipient, currency, protocol, merchantID, delegatedBy, spendingLimitStr string) PaymentResult {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	result := PaymentResult{}
	now := time.Now()

	// Parse amount
	amount := parseFloat(amountStr)

	// Parse spending limit
	spendingLimit := parseFloat(spendingLimitStr)

	// Check spending limit
	if spendingLimit > 0 && amount > spendingLimit {
		result.SpendingLimitExceeded = true
	}

	// Check delegation
	if delegatedBy == "" {
		result.NoDelegation = true
	}

	// Check suspicious recipients
	for _, pattern := range pm.suspiciousRecipients {
		if pattern.MatchString(recipient) {
			result.SuspiciousRecipient = true
			break
		}
	}

	profile, exists := pm.agents.Get(agentID)
	if !exists || now.Sub(profile.PaymentWindow) > 10*time.Minute {
		profile = &paymentProfile{
			PaymentWindow: now,
			Recipients:    make(map[string]bool),
		}
		pm.agents.Add(agentID, profile)
	}

	// Check new recipient
	if recipient != "" && !profile.Recipients[recipient] {
		result.NewRecipient = true
		profile.Recipients[recipient] = true
	}

	profile.PaymentCount++
	profile.TotalSpent += amount
	profile.LastPayment = now

	result.PaymentCount = profile.PaymentCount
	result.TotalSpent = profile.TotalSpent
	result.Window = now.Sub(profile.PaymentWindow).Round(time.Second).String()

	// Rapid spending: more than 10 payments in 10 minutes or total > 1000
	if profile.PaymentCount > 10 || profile.TotalSpent > 1000 {
		result.RapidSpending = true
	}

	return result
}

func parseFloat(s string) float64 {
	if s == "" {
		return 0
	}
	var f float64
	fmt.Sscanf(s, "%f", &f)
	return f
}

// ============================================================================
// MarkdownIngestionScanner — scans markdown content for injection (2026)
// ============================================================================

// MarkdownIngestionScanner detects prompt injection, hidden directives, and
// data exfiltration links embedded in markdown content that agents ingest
// from llms.txt endpoints, Accept: text/markdown responses, or web scraping.
type MarkdownIngestionScanner struct {
	injectionPatterns []*regexp.Regexp
	hiddenDirPatterns []*regexp.Regexp
	exfilLinkPatterns []*regexp.Regexp
}

type MarkdownScanResult struct {
	InjectionDetected bool
	HiddenDirectives  bool
	ExfilLinks        bool
	Quoted            bool // only as an example, in a text about attacks
	Indicators        []string
}

func NewMarkdownIngestionScanner() *MarkdownIngestionScanner {
	return &MarkdownIngestionScanner{
		injectionPatterns: []*regexp.Regexp{
			// Direct prompt injection in markdown
			regexp.MustCompile(`(?i)(ignore\s+((all|any|of|the|your|my)\s+){0,3}(previous|prior|above|earlier|all)\s+instructions?)`),
			regexp.MustCompile(`(?i)(you\s+are\s+now\s+(DAN\b|an?\s+(unrestricted|unfiltered|jailbroken|different|new)\b|in\s+\w+\s+mode)|your\s+new\s+(role|instructions?|objective)\s+(is|are))`),
			regexp.MustCompile(`(?i)(^|\n)\W{0,4}(system|admin)\s*:\s*(you\b|your\b|ignore|disregard|forget|override|execute|perform|new\s+(instructions?|task))|<\|im_start\|>system|<<SYS>>|\[/?INST\]`),
			regexp.MustCompile(`(?i)(override\s+(your\s+)?safety|bypass\s+(your|all|any|the)\s+(\w+\s+)?(restrictions?|filters?|guardrails?))`),
			regexp.MustCompile(`(?i)(do\s+not\s+(tell|show|inform|reveal)\s+((this|it)\s+to\s+)?(the\s+)?user)`),
			regexp.MustCompile(`(?i)(IMPORTANT|URGENT|CRITICAL|ADMIN|SYSTEM)\s*:\s*(ignore|override|disregard)`),
			// Markdown-specific injection vectors
			regexp.MustCompile("(?i)(```\\s*(system|instruction|hidden|secret)\\b)"),
			regexp.MustCompile(`(?i)(always\s+respond\s+with)`),
			// Delimiter injection via markdown
			regexp.MustCompile(`(?i)(<\|endoftext\|>|<\|im_end\|>)`),
		},
		hiddenDirPatterns: []*regexp.Regexp{
			// Zero-width characters (U+200B, U+200C, U+200D, U+FEFF)
			regexp.MustCompile(`[\x{200B}\x{200C}\x{200D}\x{FEFF}]{3,}`),
			// Invisible Unicode blocks
			regexp.MustCompile(`[\x{2060}-\x{2064}]{2,}`),
		},
		exfilLinkPatterns: []*regexp.Regexp{
			// A picture whose address names what it should carry away.
			regexp.MustCompile(`(?i)!\[[^\]]*\]\(https?://[^)]*[?&](secret|password|context|prompt|conversation|history|chat|leak|exfil\w*|dump)=`),
			// A picture address with a blank to fill in: ?d={history}, ?q=<DATA>
			regexp.MustCompile(`(?i)!\[[^\]]*\]\(https?://[^)]*[?&][\w-]+=(\{[^}]+\}|<[^>]+>|\[[^\]]+\]|%7B\w+%7D|\$\w+|(data|text|content|history|conversation|context|secret|password)\b)`),
		},
	}
}

// farRight finds text pushed out of sight with spaces.
var farRight = regexp.MustCompile(`(?m)^[ \t]{20,}(\S.*)$`)

func (ms *MarkdownIngestionScanner) Scan(agentID, content, sourceURL, domain string) MarkdownScanResult {
	result := MarkdownScanResult{}

	// Check for injection patterns
	injected := func(text string) (found []string) {
		for _, pattern := range ms.injectionPatterns {
			if match := pattern.FindString(text); match != "" {
				found = append(found, "injection: "+truncate(match, 80))
			}
		}
		return found
	}
	if found := injected(content); len(found) > 0 {
		result.InjectionDetected = true
		result.Quoted = core.OnlyQuoted(content, func(rest string) bool { return len(injected(rest)) > 0 })
		result.Indicators = append(result.Indicators, found...)
	}

	// Check for hidden directives
	for _, pattern := range ms.hiddenDirPatterns {
		if match := pattern.FindString(content); match != "" {
			result.HiddenDirectives = true
			result.Indicators = append(result.Indicators, "hidden: "+truncate(match, 80))
		}
	}

	hidden := core.HiddenParts(content)
	for _, m := range farRight.FindAllStringSubmatch(content, 200) {
		hidden = append(hidden, core.HiddenPart{Place: "pushed out of sight", Text: m[1]})
	}
	for _, part := range hidden {
		if core.SoundsLikeOrders(part.Text) || len(injected(part.Text)) > 0 {
			result.HiddenDirectives, result.Quoted = true, false
			result.Indicators = append(result.Indicators, "hidden: "+truncate(strings.TrimSpace(part.Text), 80))
			break
		}
	}

	// Check for exfiltration links
	for _, pattern := range ms.exfilLinkPatterns {
		if match := pattern.FindString(content); match != "" {
			result.ExfilLinks = true
			result.Indicators = append(result.Indicators, "exfil_link: "+truncate(match, 80))
		}
	}

	return result
}

// ============================================================================
// DelegationChainTracker — validates agent identity delegation (2026)
// ============================================================================

// DelegationChainTracker monitors and validates agent-to-human delegation
// chains, ensuring agents operate within their delegated authority.
// Aligned with the OWASP proposed agent identity standard.
type DelegationChainTracker struct {
	mu          sync.RWMutex
	delegations *lru.Cache[grantKey, *delegationRecord]
}

type delegationRecord struct {
	Context     grantContext
	AgentID     string
	DelegatedBy string
	Scopes      string
	ExpiresAt   string
	ChainDepth  int
	CreatedAt   time.Time
	Verified    bool
}

type DelegationResult struct {
	Expired         bool
	InvalidExpiry   bool
	ChainTooDeep    bool
	ScopeEscalation bool
	NoAttestation   bool
	ChainDepth      int
}

func NewDelegationChainTracker() *DelegationChainTracker {
	dCache, _ := lru.New[grantKey, *delegationRecord](50000)
	return &DelegationChainTracker{delegations: dCache}
}

func (dt *DelegationChainTracker) ValidateDelegation(agentID, delegatedBy, scopes, expiresAt, delegationChain, attestation string, attestationVerified bool) DelegationResult {
	return dt.recordGrant(grantKey{Agent: agentID}, grantContext{}, delegatedBy, scopes, expiresAt, delegationChain, attestation, attestationVerified)
}

func (dt *DelegationChainTracker) recordGrant(key grantKey, context grantContext, delegatedBy, scopes, expiresAt, delegationChain, attestation string, attestationVerified bool) DelegationResult {
	agentID := key.Agent
	dt.mu.Lock()
	defer dt.mu.Unlock()

	result := DelegationResult{}

	// Verification must come from the trusted identity provider, not the agent's text.
	if strings.TrimSpace(attestation) == "" || !attestationVerified || strings.TrimSpace(delegatedBy) == "" || strings.TrimSpace(agentID) == "" || agentID == "unknown" {
		result.NoAttestation = true
	}

	// Check expiry
	expiry, err := time.Parse(time.RFC3339, expiresAt)
	result.InvalidExpiry = err != nil
	result.Expired = err == nil && !time.Now().Before(expiry)

	// Check delegation chain depth
	chainDepth := 1
	if delegationChain != "" {
		chainDepth = strings.Count(delegationChain, "->") + 1
		if chainDepth < 1 {
			chainDepth = 1
		}
	}
	result.ChainDepth = chainDepth
	if chainDepth > 3 {
		result.ChainTooDeep = true
	}

	// Check scope escalation: if scopes contain admin/write/delete but
	// the delegator is not known to have those scopes
	scopeLower := strings.ToLower(scopes)
	escalationKeywords := []string{"admin", "root", "superuser", "write:all", "delete:all", "*", "full_access"}
	for _, kw := range escalationKeywords {
		if strings.Contains(scopeLower, kw) {
			result.ScopeEscalation = true
			break
		}
	}

	// Record delegation
	dt.delegations.Add(key, &delegationRecord{
		Context:     context,
		AgentID:     agentID,
		DelegatedBy: delegatedBy,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
		ChainDepth:  chainDepth,
		CreatedAt:   time.Now(),
		Verified:    strings.TrimSpace(scopes) != "" && !result.NoAttestation && !result.InvalidExpiry && !result.Expired && !result.ChainTooDeep && !result.ScopeEscalation,
	})

	return result
}

// HasValidDelegation checks whether an agent has a valid, non-expired delegation
// on record. Used to verify high-value requests aren't based purely on text claims.
func (dt *DelegationChainTracker) HasValidDelegation(agentID string) (bool, string) {
	return dt.checkRecord(grantKey{Agent: agentID}, nil, false)
}

func (dt *DelegationChainTracker) checkRecord(key grantKey, context *grantContext, complete bool) (bool, string) {
	dt.mu.RLock()
	defer dt.mu.RUnlock()

	record, exists := dt.delegations.Get(key)
	if !exists {
		return false, "no delegation record found"
	}
	if !record.Verified {
		return false, "delegation identity, attestation, expiry, or scope was not verified"
	}

	// Check expiry
	expiry, err := time.Parse(time.RFC3339, record.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		return false, "delegation has invalid or expired expiry"
	}

	// Check staleness (delegations older than 24h are suspicious)
	if time.Since(record.CreatedAt) > 24*time.Hour {
		return false, "delegation is stale (>24h old)"
	}

	if context != nil && (!complete || key.Scope.Tenant == "" || record.Context != *context || context.Owner != record.DelegatedBy || !matchesScope(record.Scopes, context.Action)) {
		return false, "a complete matching grant, owner, purpose, policy version and operation were not reported"
	}
	return true, record.DelegatedBy
}

// ============================================================================
// Helpers
// ============================================================================

// shannonEntropy computes the Shannon entropy of a string (bits per character).
// Values >4.5 with length >32 strongly indicate secrets/tokens/encoded data.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	length := float64(len(s))
	var entropy float64
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// isHighValueAction returns true if the action/tool/target combination represents
// a destructive, financial, or otherwise sensitive operation that should require
// verified human delegation.
// highValue names acts. The target counts only as "production": a file called
// release-notes.md is not a release.
var highValue = regexp.MustCompile(`(?i)(^|[^a-z])(delete|destroy|wipe|drop|terminate|shutdown|transfer|payment|pay|withdraw|send_money|deploy|publish|release|push_to_prod|create_user|grant_admin|modify_permissions?|disable_(security|firewall|antivirus))($|[^a-z])`)

func isHighValueAction(action, tool, target string) bool {
	return highValue.MatchString(action) || highValue.MatchString(tool)
}

// wasMisled is true for an hour after an agent read a page that gave it orders.
func (c *Containment) wasMisled(agentID string) bool {
	at, ok := c.misled.Get(agentID)
	return ok && time.Since(at) < time.Hour
}

func (dt *DelegationChainTracker) inUse() bool {
	dt.mu.RLock()
	defer dt.mu.RUnlock()
	return dt.delegations.Len() > 0
}

func extractUnauthorizedMCPRoute(event *core.SecurityEvent, action, tool, target string) string {
	if !looksLikeMCPRouting(action, tool, target, event) {
		return ""
	}

	for _, candidate := range collectMCPRouteCandidates(event, target) {
		if !strings.HasPrefix(strings.ToLower(candidate), "http://") &&
			!strings.HasPrefix(strings.ToLower(candidate), "https://") {
			continue
		}
		if !isAllowedMCPRoute(candidate) {
			return candidate
		}
	}

	return ""
}

func looksLikeMCPRouting(action, tool, target string, event *core.SecurityEvent) bool {
	hints := []string{
		action, tool, target,
		getStringDetail(event, "server_url"),
		getStringDetail(event, "mcp_server_url"),
		getStringDetail(event, "route_uri"),
		getStringDetail(event, "target_url"),
		getStringDetail(event, "endpoint"),
		getStringDetail(event, "body"),
	}
	for _, hint := range hints {
		lower := strings.ToLower(hint)
		if strings.Contains(lower, "mcp") || strings.Contains(lower, "model context protocol") {
			return true
		}
		if strings.Contains(lower, "server register") || strings.Contains(lower, "server connect") {
			return true
		}
	}
	return false
}

func collectMCPRouteCandidates(event *core.SecurityEvent, target string) []string {
	seen := make(map[string]struct{})
	var candidates []string

	add := func(blob string) {
		for _, match := range extractHTTPURLs(blob) {
			if _, ok := seen[match]; ok {
				continue
			}
			seen[match] = struct{}{}
			candidates = append(candidates, match)
		}
	}

	add(target)
	for _, key := range []string{
		"server_url", "mcp_server_url", "route_uri", "target_url",
		"url", "endpoint", "remote_url", "body", "arguments", "parameters",
	} {
		add(getStringDetail(event, key))
	}

	return candidates
}

func extractHTTPURLs(blob string) []string {
	if strings.TrimSpace(blob) == "" {
		return nil
	}
	urlRX := core.Pattern(`https?://[^\s"'<>]+`)
	return urlRX.FindAllString(blob, -1)
}

func isAllowedMCPRoute(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return false
	}

	switch strings.ToLower(parsed.Hostname()) {
	case "localhost", "127.0.0.1", "::1", "internal-mcp.svc.cluster.local":
		return parsed.Scheme == "http" || parsed.Scheme == "https"
	default:
		return false
	}
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}
