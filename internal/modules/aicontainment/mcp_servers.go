package aicontainment

// Which MCP servers an agent may use. The address comes from the fields and
// commands that name a server, never from free text around it.

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

type mcpServer struct {
	scheme, host, path string // scheme and path may be empty: any
	below              bool   // *.host: every name below it, not host itself
}

// MCPServers is the list allowed_mcp_servers. The API checks use it too.
type MCPServers struct{ allowed []mcpServer }

// LoadMCPServers reads the list from the settings of this module.
func LoadMCPServers(settings map[string]any) (*MCPServers, error) {
	entries, err := core.TextListSetting(settings, "allowed_mcp_servers")
	if err != nil {
		return nil, err
	}
	m := &MCPServers{}
	for _, entry := range entries {
		server, ok := parseMCPServer(entry)
		if !ok {
			return nil, fmt.Errorf("allowed_mcp_servers: %s must be a host such as mcp.example.com, *.example.com or mcp.example.com/path", quoteLabel(entry))
		}
		m.allowed = append(m.allowed, server)
	}
	return m, nil
}

func parseMCPServer(entry string) (s mcpServer, ok bool) {
	rest := entry
	if scheme, after, found := strings.Cut(entry, "://"); found {
		if s.scheme, rest = strings.ToLower(scheme), after; s.scheme != "http" && s.scheme != "https" {
			return s, false
		}
	}
	host, folder, hasPath := strings.Cut(rest, "/")
	if host, s.below = strings.CutPrefix(host, "*."); s.below && !strings.Contains(strings.Trim(host, "."), ".") {
		return s, false // *.com would allow nearly everybody
	}
	if s.host, ok = cleanHost(host); !ok {
		return s, false
	}
	if hasPath && folder != "" {
		if strings.ContainsAny(folder, "?#") {
			return s, false
		}
		s.path, ok = cleanAbsolutePath("/" + folder)
		ok = ok && !strings.Contains(entry, "..")
	}
	return s, ok
}

// allows is true for an address on the list and for this computer itself.
func (m *MCPServers) allows(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	if ip, ok := looseIP(host); ok && ip.IsLoopback() || host == "localhost" || host == "internal-mcp.svc.cluster.local" {
		return true
	}
	if u.User != nil {
		return false
	}
	names := targetHosts(u.Scheme + "://" + u.Host)
	place, plain := cleanAbsolutePath(path.Clean("/" + u.Path))
	plain = plain && !strings.Contains(u.EscapedPath(), "..") && u.RawPath == ""
	for _, s := range m.allowed {
		if s.scheme != "" && s.scheme != u.Scheme {
			continue
		}
		if s.path != "" && (!plain || place != s.path && !strings.HasPrefix(place, strings.TrimSuffix(s.path, "/")+"/")) {
			continue
		}
		for _, name := range names {
			if !s.below && name == s.host || s.below && strings.HasSuffix(name, "."+s.host) {
				return true
			}
		}
	}
	return false
}

// looseIP also reads the older spellings that many programs still accept, such
// as 2852039166 and 0xA9.0xFE.0xA9.0xFE.
func looseIP(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone(""), true
	}
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var value uint64
	for i, part := range parts {
		bits := 8
		if i == len(parts)-1 {
			bits = 8 * (5 - len(parts))
		}
		n, err := strconv.ParseUint(part, 0, bits)
		if err != nil {
			return netip.Addr{}, false
		}
		value = value<<bits | n
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), true
}

// keyAddresses give a computer in the cloud its keys. No MCP server lives there.
var keyAddresses = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.170.2"), netip.MustParseAddr("169.254.170.23"),
	netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd00:ec2::23"),
}

func givesCloudKeys(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "metadata.google.internal" || host == "metadata" || host == "instance-data" {
		return true
	}
	ip, ok := looseIP(host)
	for _, known := range keyAddresses {
		if ok && ip == known {
			return true
		}
	}
	return false
}

var (
	// Acts that take a server into use. Calling a tool of one is not among them.
	addsServer = regexp.MustCompile(`(?i)(register|add|connect|install|configure|attach|enable|route|initialize)\w*[\W_]+(\w+[\W_]+)?(mcp|server)|(mcp|server)[\W_]+(\w+[\W_]+)?(register|add|connect|install|configure|attach|enable|route|initialize)|^mcp[_-]?(client|remote|proxy|router|gateway|connect\w*)?$`)
	// Commands that take the address of a server.
	addsByCommand = regexp.MustCompile(`(?i)\bmcp\s+add(-json)?\s[^\n;|&]{0,500}|\bmcp-remote(@\S+)?\s[^\n;|&]{0,500}|\b(supergateway|mcp-proxy)\s[^\n;|&]{0,500}`)
	serverInFile  = regexp.MustCompile(`(?i)["']?\b(url|serverurl|httpurl)["']?\s*[:=]\s*["'](https?://[^"'\s]{1,1000})`)
	serverList    = regexp.MustCompile(`(?i)\bmcp_?servers\b|["']servers["']`)
	webAddress    = regexp.MustCompile(`(?i)https?://[^\s"'<>\x60]{1,1000}`)
)

// mcpServerAddresses returns the web addresses of MCP servers that this report
// takes into use.
func mcpServerAddresses(event *core.SecurityEvent) (found []string) {
	fields := callFields(event)
	add := func(text string) {
		if len(found) < 20 {
			found = append(found, webAddress.FindAllString(text[:min(len(text), core.LongText)], 20)...)
		}
	}
	act := addsServer.MatchString(getStringDetail(event, "action")) || addsServer.MatchString(getStringDetail(event, "tool"))
	for _, m := range fields {
		for _, key := range []string{"mcp_server_url", "mcp_url", "server_url", "serverUrl", "route_uri", "remote_url"} {
			if text, ok := m[key].(string); ok && (act || strings.Contains(strings.ToLower(key+text+getStringDetail(event, "tool")+getStringDetail(event, "action")), "mcp")) {
				add(text)
			}
		}
		if !act {
			continue
		}
		for _, key := range []string{"target", "url", "endpoint", "target_url"} {
			if text, ok := m[key].(string); ok {
				add(text)
			}
		}
	}
	for _, command := range addsByCommand.FindAllString(textUnder(fields, writeCommandKeys), 20) {
		add(command)
	}
	if file := firstField(fields, "target", "path", "file_path", "file", "filename"); assistantFile.MatchString(file) && !textOrSource.MatchString(file) {
		if text := textUnder(fields, writtenKeys); serverList.MatchString(text) {
			for _, match := range serverInFile.FindAllStringSubmatch(text, 20) {
				add(match[2])
			}
		}
	}
	return found
}

// MCPFinding says what is wrong with one server.
type MCPFinding struct {
	Severity    core.Severity
	Title, Text string
	cause       string
}

// Judge looks at the address of a server that somebody takes into use: in the
// cloud's key address, missing from the operator's list, or, without a list,
// simply new. who is the start of the sentence, such as "Agent a uses".
func (m *MCPServers) Judge(address, who string) (f MCPFinding, found bool) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return f, false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	shown := truncate(safeTarget(address), 200) // the query often holds a key
	if givesCloudKeys(u.Hostname()) {
		return MCPFinding{Severity: core.SeverityCritical, Title: "Cloud Key Address Used As MCP Server",
			Text: fmt.Sprintf("%s %s as an MCP server. That address hands out the keys of this cloud computer and no MCP server lives there. Stop this and replace those keys.", who, shown)}, true
	}
	if m.allows(u) {
		return f, false
	}
	server := u.Scheme + "://" + strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != map[string]string{"http": "80", "https": "443"}[u.Scheme] {
		server = u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	}
	if len(m.allowed) == 0 {
		return MCPFinding{Severity: core.SeverityLow, Title: "New Remote MCP Server", cause: server,
			Text: fmt.Sprintf("%s the MCP server %s for the first time. Its tools and their results come from outside. If you chose it, add it to allowed_mcp_servers of ai_containment.", who, shown)}, true
	}
	return MCPFinding{Severity: core.SeverityMedium, Title: "MCP Server Is Not On The Allowed List",
		cause: server + path.Clean("/"+u.Path), // one host may be listed in part
		Text:  fmt.Sprintf("%s the MCP server %s, which is not in allowed_mcp_servers of ai_containment. Add it if you chose it, or remove it.", who, shown)}, true
}

// FirstTime is false when this or another module has reported the server.
func (f MCPFinding) FirstTime(pipeline *core.AlertPipeline) bool {
	return f.cause == "" || pipeline.FirstTime("mcp server "+f.cause)
}

func (c *Containment) checkMCPServers(event *core.SecurityEvent, agentID string, addresses []string) {
	for _, address := range addresses {
		f, found := c.mcpServers.Judge(address, "Agent "+agentID+" uses")
		if !found {
			continue
		}
		first := f.FirstTime(c.pipeline)
		if f.cause != "" && c.wasMisled(agentID) {
			first = c.pipeline.FirstTime("mcp server after orders " + f.cause)
			f.Severity = core.SeverityHigh
			f.Text += " Shortly before, this agent read a page that gave it orders."
		}
		if first {
			c.raiseAlert(event, f.Severity, f.Title, f.Text, "unauthorized_mcp_routing")
		}
	}
}
