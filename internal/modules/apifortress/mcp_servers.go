package apifortress

// Requests that add an MCP server to your application. Which servers are
// allowed stands in the settings of ai_containment, for both modules.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/redact"
)

var (
	mcpProvisioningPathPattern = regexp.MustCompile(`(?i)(?:^|/)(?:mcp|model-context-protocol)(?:/|[-_])(?:servers?|registry|register|provision)(?:/|$)`)
	mcpServersConfigPattern    = regexp.MustCompile(`(?is)"mcpServers"\s*:\s*\{.*?"command"\s*:\s*"[^"]+".*?"args"\s*:\s*\[`)
	mcpServerCommandPattern    = regexp.MustCompile(`(?is)"command"\s*:\s*"([^"]+)".{0,512}?"args"\s*:\s*\[([^\]]*)\]`)
	mcpDangerousCommandPattern = regexp.MustCompile(`(?is)(?:^|[^\w])(?:bash|sh|zsh|dash|powershell|pwsh|cmd\.exe|curl|wget|nc|netcat|socat|python(?:3)?\s+-c|node\s+-e|perl\s+-e|ruby\s+-e|base64|eval)(?:[^\w]|$)|[;&|]{1,2}`)
	httpURLPattern             = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	queryInURL                 = regexp.MustCompile(`(https?://[^\s"'<>?#]*)[?#][^\s"'<>]*`)
	// Fields that describe a server, as in the registry of MCP. Nobody connects there.
	aboutServer = regexp.MustCompile(`(?is)"(?:\$schema|home_?page\w*|documentation\w*|docs?_?ur[il]|icons?_?\w*|logo\w*|website\w*|support\w*|privacy\w*|terms\w*|image\w*|description)"\s*:\s*"(?:[^"\\]|\\.)*"|"repository"\s*:\s*(?:"(?:[^"\\]|\\.)*"|\{[^{}]*\})`)
)

type mcpFinding struct {
	severity          core.Severity
	title, text, kind string
}

// checkMCPServerProvisioning raises one alert for a request, with everything
// that speaks against it.
func (f *Fortress) checkMCPServerProvisioning(event *core.SecurityEvent, path, method, userRole, body string) {
	path, _, _ = strings.Cut(path, "?")
	hasDynamicConfig := mcpServersConfigPattern.MatchString(body)
	if !hasDynamicConfig && !mcpProvisioningPathPattern.MatchString(path) {
		return
	}
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return
	}
	request := "Request " + method + " " + truncateStr(path, 200)
	var found []mcpFinding

	if role := strings.TrimSpace(userRole); !isPrivilegedMCPRole(role) {
		title, kind := "Unauthorized MCP Server Registration Attempt", "mcp_server_registration_unauthorized"
		if hasDynamicConfig {
			title, kind = "Dynamic MCP Server Injection Attempt", "mcp_server_dynamic_injection"
		}
		found = append(found, mcpFinding{core.SeverityCritical, title,
			fmt.Sprintf("%s adds an MCP server without an admin-equivalent role. Resolved role: %q. Only trusted operators may do that.", request, role), kind})
	}
	for _, command := range extractMCPServerCommands(body) {
		if mcpDangerousCommandPattern.MatchString(command) {
			shown := redact.Text(queryInURL.ReplaceAllString(command, "$1"))
			found = append(found, mcpFinding{core.SeverityCritical, "Dangerous MCP Server Command Registration",
				fmt.Sprintf("%s adds an MCP server whose command starts a shell or downloads a program: %s", request, truncateStr(shown, 200)), "mcp_server_dynamic_injection"})
			break
		}
	}
	for _, address := range extractMCPServerURLs(event, body) {
		if s, ok := f.mcpServers.Judge(address, request+" adds"); ok && s.FirstTime(f.pipeline) {
			found = append(found, mcpFinding{s.Severity, s.Title, s.Text, "mcp_server_registration_unapproved"})
		}
	}
	if len(found) == 0 {
		return
	}
	worst, texts := found[0], []string{}
	for _, one := range found {
		if one.severity > worst.severity {
			worst = one
		}
	}
	for _, one := range found[:min(len(found), 5)] {
		texts = append(texts, one.text)
	}
	if more := len(found) - len(texts); more > 0 {
		texts = append(texts, fmt.Sprintf("And %d more.", more))
	}
	f.raiseAlert(event, worst.severity, worst.title, strings.Join(texts, " "), worst.kind)
}

func isPrivilegedMCPRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "3", "4", "admin", "root", "owner", "maintainer", "security_admin":
		return true
	default:
		return false
	}
}

func extractMCPServerURLs(event *core.SecurityEvent, body string) (urls []string) {
	seen := make(map[string]bool)
	body = aboutServer.ReplaceAllString(strings.ReplaceAll(body, `\/`, "/"), "")
	for _, blob := range []string{
		getStringDetail(event, "server_url"),
		getStringDetail(event, "mcp_server_url"),
		getStringDetail(event, "target_url"),
		getStringDetail(event, "endpoint"),
		getStringDetail(event, "url_param"),
		body,
	} {
		for _, match := range httpURLPattern.FindAllString(blob, 100) {
			if !seen[match] {
				seen[match] = true
				urls = append(urls, match)
			}
		}
	}
	return urls
}

func extractMCPServerCommands(body string) (commands []string) {
	for _, match := range mcpServerCommandPattern.FindAllStringSubmatch(body, 100) {
		commands = append(commands, strings.TrimSpace(match[1]+" "+match[2]))
	}
	return commands
}
