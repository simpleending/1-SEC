package aicontainment

// Opt-in tool allowlist per agent role. The role comes only from the operator's
// file, never from the event. This judges reports: a trusted tool runner must
// still enforce the decision. Off until role_policy_file is set.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

const (
	maxRolePolicyBytes  = 1 << 20
	maxRolePolicyRoles  = 1000
	maxRolePolicyAgents = 10000
	maxRolePolicyTools  = 1000 // in one role
	maxRolePolicyScopes = 200  // hosts plus paths for one tool
	maxRolePolicyLabel  = 256
	maxRoleTargetBytes  = 4096
)

type rolePolicyFile struct {
	Default string              `yaml:"default"`
	Agents  map[string]string   `yaml:"agents"`
	Roles   map[string]roleSpec `yaml:"roles"`
}

type roleSpec struct {
	Tools map[string]*toolScope `yaml:"tools"`
}

type toolScope struct {
	Hosts []string `yaml:"hosts"`
	Paths []string `yaml:"paths"`
}

type rolePolicy struct {
	denyUnknown bool
	agents      map[string]string
	roles       map[string]roleSpec
}

type roleChecks struct {
	policy                                                *rolePolicy // nil unless role_policy_file is set
	allowed, violations, unknownObserved, unchecked, seen atomic.Int64
}

// RolePolicyStatus counts reports seen by the opt-in role policy. Unchecked
// reports named no tool, so they are never counted as allowed.
type RolePolicyStatus struct {
	Enabled                                                     bool
	Seen, Allowed, Violations, UnknownAgentsObserved, Unchecked int64
}

func (c *Containment) RolePolicyStatus() RolePolicyStatus {
	r := &c.roleChecks
	return RolePolicyStatus{r.policy != nil, r.seen.Load(), r.allowed.Load(), r.violations.Load(), r.unknownObserved.Load(), r.unchecked.Load()}
}

func loadRolePolicy(settings map[string]interface{}) (*rolePolicy, error) {
	raw, set := settings["role_policy_file"]
	if !set {
		return nil, nil
	}
	name, ok := raw.(string)
	if !ok || strings.TrimSpace(name) == "" {
		return nil, errors.New("role_policy_file must be a file path")
	}
	info, err := os.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("role policy file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("role policy file must be a regular file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("role policy file: %w", err)
	}
	defer f.Close()
	data, err := core.ReadBoundedResponse(f, maxRolePolicyBytes)
	if err != nil {
		return nil, fmt.Errorf("role policy file: %w", err)
	}
	policy, err := parseRolePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("role policy file: %w", err)
	}
	return policy, nil
}

func policyLabel(kind, value string) error {
	if value == "" || len(value) > maxRolePolicyLabel || strings.TrimSpace(value) != value || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("%s name %s is empty, too long, or has stray spaces or control characters", kind, quoteLabel(value))
	}
	return nil
}

// parseRolePolicy reads YAML; JSON is valid YAML. Unknown and repeated keys are
// errors, so a typing mistake cannot widen or drop a rule.
func parseRolePolicy(data []byte) (*rolePolicy, error) {
	var file rolePolicyFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one document is allowed")
	}
	policy := &rolePolicy{agents: file.Agents, roles: file.Roles}
	switch file.Default {
	case "", "deny":
		policy.denyUnknown = true
	case "observe":
	default:
		return nil, errors.New("default must be deny or observe")
	}
	if len(file.Roles) == 0 {
		return nil, errors.New("at least one role is required")
	}
	if len(file.Roles) > maxRolePolicyRoles || len(file.Agents) > maxRolePolicyAgents {
		return nil, fmt.Errorf("limited to %d roles and %d agents", maxRolePolicyRoles, maxRolePolicyAgents)
	}
	for agent, role := range file.Agents {
		if err := policyLabel("agent", agent); err != nil {
			return nil, err
		}
		if _, ok := file.Roles[role]; !ok {
			return nil, fmt.Errorf("agent %s uses role %s, which is not defined", quoteLabel(agent), quoteLabel(role))
		}
	}
	for role, spec := range file.Roles {
		if err := policyLabel("role", role); err != nil {
			return nil, err
		}
		if len(spec.Tools) > maxRolePolicyTools {
			return nil, fmt.Errorf("role %s is limited to %d tools", quoteLabel(role), maxRolePolicyTools)
		}
		for tool, scope := range spec.Tools {
			if err := policyLabel("tool", tool); err != nil {
				return nil, err
			}
			if err := scope.normalize(); err != nil {
				return nil, fmt.Errorf("role %s tool %s: %w", quoteLabel(role), quoteLabel(tool), err)
			}
		}
	}
	return policy, nil
}

func (s *toolScope) normalize() error {
	if s == nil {
		return nil // tool allowed with any target
	}
	if len(s.Hosts)+len(s.Paths) == 0 {
		return errors.New("hosts or paths must not be empty; leave the tool's value out to allow any target")
	}
	if len(s.Hosts)+len(s.Paths) > maxRolePolicyScopes {
		return fmt.Errorf("limited to %d hosts and paths", maxRolePolicyScopes)
	}
	for i, value := range s.Hosts {
		host, ok := cleanHost(value)
		if !ok {
			return fmt.Errorf("host %s must be an exact ASCII host name with an optional port", quoteLabel(value))
		}
		s.Hosts[i] = host
	}
	for i, value := range s.Paths {
		cleaned, ok := cleanAbsolutePath(value)
		if !ok {
			return fmt.Errorf("path %s must be a plain absolute path", quoteLabel(value))
		}
		s.Paths[i] = cleaned
	}
	return nil
}

// cleanHost accepts host or host:port and returns one spelling of it.
func cleanHost(value string) (string, bool) {
	host, port := strings.ToLower(value), ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		number, err := strconv.ParseUint(p, 10, 16)
		if err != nil || number == 0 || h == "" {
			return "", false
		}
		host, port = h, strconv.FormatUint(number, 10)
	}
	host = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		if len(host) > 253 {
			return "", false
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 ||
				strings.ContainsFunc(label, func(r rune) bool {
					return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
				}) {
				return "", false
			}
		}
	}
	if port != "" {
		return net.JoinHostPort(host, port), true
	}
	return host, true
}

// cleanAbsolutePath refuses, rather than resolves, anything that a tool might
// read differently: parent steps, percent-encoded separators, look-alike dots
// and slashes, and names that Windows would trim.
func cleanAbsolutePath(value string) (string, bool) {
	if value == "" || len(value) > maxRoleTargetBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) ||
		strings.ContainsAny(value, "\u2024\u2025\u2026\uFE52\uFF0E\u2044\u2215\u29F8\uFF0F\u2216\u29F9\uFE68\uFF3C") {
		return "", false
	}
	lower := strings.ToLower(value)
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%25", "%00", "%u", "%c0", "%c1"} {
		if strings.Contains(lower, encoded) {
			return "", false
		}
	}
	slashed := strings.ReplaceAll(value, `\`, "/")
	drive := len(slashed) >= 3 && slashed[1] == ':' && slashed[2] == '/' && unicode.IsLetter(rune(slashed[0])) && slashed[0] < utf8.RuneSelf
	if drive {
		slashed = strings.ToUpper(slashed[:1]) + slashed[1:]
		if strings.Contains(slashed[2:], ":") {
			return "", false // alternate data stream
		}
	} else if !strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "//") {
		return "", false
	}
	for _, segment := range strings.Split(slashed, "/") {
		trimmed := strings.TrimRight(segment, ". ")
		if trimmed == "" && segment != "" && segment != "." || drive && trimmed != segment && segment != "." {
			return "", false
		}
	}
	return path.Clean(slashed), true
}

// targetHosts returns the spellings under which a policy may list the target's
// host, or nothing when the target is not one clear HTTP host.
func targetHosts(target string) []string {
	if target == "" || len(target) > maxRoleTargetBytes || strings.ContainsAny(target, "\\ \t\r\n") || strings.ContainsFunc(target, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r)
	}) {
		return nil
	}
	if !strings.Contains(target, "://") {
		if host, ok := cleanHost(target); ok {
			return []string{host}
		}
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Opaque != "" {
		return nil
	}
	standard := map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	if standard == "" {
		return nil
	}
	host, ok := cleanHost(u.Host)
	if !ok {
		return nil
	}
	port := u.Port()
	if port == "" {
		return []string{host, net.JoinHostPort(strings.Trim(host, "[]"), standard)}
	}
	if port == standard {
		if bare, ok := cleanHost(u.Hostname()); ok {
			return []string{bare, host}
		}
	}
	return []string{host}
}

func (s *toolScope) allows(target string) bool {
	for _, host := range targetHosts(target) {
		if slices.Contains(s.Hosts, host) {
			return true
		}
	}
	if cleaned, ok := cleanAbsolutePath(target); ok {
		for _, prefix := range s.Paths {
			if cleaned == prefix || strings.HasPrefix(cleaned, strings.TrimSuffix(prefix, "/")+"/") {
				return true
			}
		}
	}
	return false
}

// quoteLabel shows look-alike letters as escapes, so a disguised name is visible.
func quoteLabel(value string) string {
	if len(value) > 120 {
		value = strings.ToValidUTF8(value[:120], "") + "..."
	}
	return strconv.QuoteToASCII(value)
}

// reportedOutcome repeats what the event says happened. Silence, an approval
// that does not say the call ran, and contradictions are all unknown.
func reportedOutcome(event *core.SecurityEvent) string {
	executed, _ := event.Details["executed"].(bool)
	blocked, _ := event.Details["blocked"].(bool)
	for _, key := range []string{"outcome", "status", "result", "decision"} {
		switch strings.ToLower(strings.TrimSpace(getStringDetail(event, key))) {
		case "executed", "completed", "succeeded", "success":
			executed = true
		case "blocked", "denied", "rejected", "refused":
			blocked = true
		}
	}
	switch {
	case executed && !blocked:
		return "The event reports that the call was already executed."
	case blocked && !executed:
		return "The event reports that the call was blocked."
	}
	return "It is unknown whether the call ran."
}

func (c *Containment) checkRolePolicy(event *core.SecurityEvent) {
	r := &c.roleChecks
	if r.policy == nil {
		return
	}
	r.seen.Add(1)
	tool := getStringDetail(event, "tool")
	if tool == "" {
		r.unchecked.Add(1)
		return
	}
	agent := getStringDetail(event, "agent_id")
	violation := func(severity core.Severity, title, text, alertType string) {
		r.violations.Add(1)
		c.raiseAlert(event, severity, title, text+" "+reportedOutcome(event), alertType)
	}

	role, known := r.policy.agents[agent]
	if !known {
		if !r.policy.denyUnknown {
			r.unknownObserved.Add(1)
			return
		}
		violation(core.SeverityMedium, "Tool Call From an Agent Without a Role",
			fmt.Sprintf("Agent %s used tool %s, but the operator's policy gives this agent no role.", quoteLabel(agent), quoteLabel(tool)),
			"agent_role_unknown")
		return
	}
	scope, listed := r.policy.roles[role].Tools[tool]
	if !listed {
		violation(core.SeverityHigh, "Agent Used a Tool Outside Its Role",
			fmt.Sprintf("Agent %s has role %s, which does not allow tool %s.", quoteLabel(agent), quoteLabel(role), quoteLabel(tool)),
			"agent_tool_outside_role")
		return
	}
	if scope != nil {
		// Every reported target must fit. A second field must not hide behind
		// an allowed first one.
		reported := 0
		for _, key := range []string{"target", "url"} {
			raw, set := event.Details[key]
			target, isText := raw.(string)
			if !set || isText && target == "" {
				continue
			}
			reported++
			if !isText || !scope.allows(target) {
				violation(core.SeverityHigh, "Agent Tool Target Outside Its Role",
					fmt.Sprintf("Agent %s with role %s used tool %s on %s %s, which is outside the allowed hosts and paths or cannot be read clearly.",
						quoteLabel(agent), quoteLabel(role), quoteLabel(tool), key, quoteLabel(safeTarget(target))),
					"agent_target_outside_role")
				return
			}
		}
		if reported == 0 {
			violation(core.SeverityMedium, "Agent Tool Target Not Reported",
				fmt.Sprintf("Agent %s with role %s used tool %s, which is limited to certain targets, but the event names no target.",
					quoteLabel(agent), quoteLabel(role), quoteLabel(tool)),
				"agent_target_unreported")
			return
		}
	}
	r.allowed.Add(1)
}

// safeTarget drops the parts of a URL that often carry secrets.
func safeTarget(target string) string {
	target, _, _ = strings.Cut(target, "?")
	target, _, _ = strings.Cut(target, "#")
	if scheme, rest, ok := strings.Cut(target, "://"); ok {
		authority, _, _ := strings.Cut(rest, "/")
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			target = scheme + "://[credentials removed]@" + rest[at+1:]
		}
	}
	return target
}
