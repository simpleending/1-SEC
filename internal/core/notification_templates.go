package core

import (
	"cmp"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// notification_templates.go — pre-built webhook payload formatters for
// PagerDuty, Slack, Microsoft Teams, Discord, and generic JSON.
//
// SOC teams shouldn't need a translation proxy between 1SEC and their tools.
// Each template produces the exact JSON schema the target service expects.
//
// Usage in enforcement config:
//   actions:
//     - action: webhook
//       params:
//         url: "https://events.pagerduty.com/v2/enqueue"
//         template: "pagerduty"
//         routing_key: "YOUR_PD_ROUTING_KEY"
// ---------------------------------------------------------------------------

// NotificationTemplate formats an alert into a service-specific payload.
type NotificationTemplate interface {
	Format(alert *Alert, rule ResponseRule) map[string]interface{}
	Name() string
}

// GetNotificationTemplate returns a template by name, or nil if unknown.
func GetNotificationTemplate(name string) NotificationTemplate {
	switch strings.ToLower(name) {
	case "pagerduty", "pd":
		return &PagerDutyTemplate{}
	case "slack":
		return &SlackTemplate{}
	case "teams", "msteams":
		return &TeamsTemplate{}
	case "discord":
		return &DiscordTemplate{}
	case "telegram", "tg":
		return &TelegramTemplate{}
	case "generic", "":
		return &GenericTemplate{}
	default:
		return nil
	}
}

// chatTemplate recognizes the address of a chat service, which refuses a plain
// alert. It returns nil for every other receiver.
func chatTemplate(address string) NotificationTemplate {
	u, err := url.Parse(address)
	if err != nil {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "hooks.slack.com" && strings.HasPrefix(u.Path, "/services/"):
		return &SlackTemplate{}
	case (host == "discord.com" || host == "discordapp.com") && strings.HasPrefix(u.Path, "/api/"):
		if strings.HasSuffix(u.Path, "/slack") { // Discord reads Slack messages there
			return &SlackTemplate{}
		}
		return &DiscordTemplate{}
	case strings.HasSuffix(host, ".webhook.office.com"),
		// The Workflows app in Teams, which replaced the addresses above.
		(strings.HasSuffix(host, ".logic.azure.com") || strings.HasSuffix(host, ".api.powerplatform.com")) && strings.Contains(u.Path, "/workflows/"):
		return &TeamsTemplate{}
	}
	return nil
}

// ruleTemplate is the one that the rule names, or else the one its address needs.
func ruleTemplate(rule ResponseRule) NotificationTemplate {
	if rule.Params["template"] == "" {
		if template := chatTemplate(rule.Params["url"]); template != nil {
			return template
		}
	}
	return GetNotificationTemplate(rule.Params["template"])
}

// webhookMessage is what a receiver of alerts.webhook_urls gets.
func webhookMessage(address string, message any) any {
	template := chatTemplate(address)
	if template == nil {
		return message
	}
	switch m := message.(type) {
	case *Alert:
		return template.Format(m, ResponseRule{})
	case *BatchedNotification:
		return template.Format(m.asAlert(), ResponseRule{})
	}
	return message
}

// asAlert lets a chat template show a summary.
func (n *BatchedNotification) asAlert() *Alert {
	var counts []string
	for severity := SeverityCritical; severity >= SeverityInfo; severity-- {
		if c := n.SeverityCounts[severity.String()]; c > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", c, severity))
		}
	}
	return &Alert{ID: n.BatchID, Module: n.Module, Severity: n.HighestSev, Timestamp: n.LastSeen,
		Title: fmt.Sprintf("%d alerts from %s", n.AlertCount, n.Module), Metadata: map[string]interface{}{"source_ip": n.SourceIP},
		Description: fmt.Sprintf("%s between %s and %s. See them with: 1sec alerts", strings.Join(counts, ", "),
			n.FirstSeen.UTC().Format(time.TimeOnly), n.LastSeen.UTC().Format("15:04:05 MST"))}
}

// ValidTemplateNames returns all supported template names.
func ValidTemplateNames() []string {
	return []string{"generic", "pagerduty", "slack", "teams", "discord", "telegram"}
}

// ---------------------------------------------------------------------------
// PagerDuty Events API v2
// ---------------------------------------------------------------------------

type PagerDutyTemplate struct{}

func (t *PagerDutyTemplate) Name() string { return "pagerduty" }

func (t *PagerDutyTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	routingKey := rule.Params["routing_key"]
	if routingKey == "" {
		routingKey = rule.Params["auth_token"]
	}

	pdSeverity := "warning"
	switch alert.Severity {
	case SeverityCritical:
		pdSeverity = "critical"
	case SeverityHigh:
		pdSeverity = "error"
	case SeverityMedium:
		pdSeverity = "warning"
	default:
		pdSeverity = "info"
	}

	sourceIP, _ := alert.Metadata["source_ip"].(string)

	payload := map[string]interface{}{
		"routing_key":  routingKey,
		"event_action": "trigger",
		"dedup_key":    fmt.Sprintf("1sec-%s-%s", alert.Module, shortID(alert.ID, 8)),
		"payload": map[string]interface{}{
			"summary":   fmt.Sprintf("[1SEC] %s — %s", alert.Severity.String(), alert.Title),
			"source":    "1sec-response-engine",
			"severity":  pdSeverity,
			"component": alert.Module,
			"group":     "security",
			"class":     alert.Type,
			"timestamp": alert.Timestamp.Format(time.RFC3339),
			"custom_details": map[string]interface{}{
				"alert_id":    alert.ID,
				"module":      alert.Module,
				"severity":    alert.Severity.String(),
				"description": alert.Description,
				"source_ip":   sourceIP,
				"mitigations": alert.Mitigations,
			},
		},
	}
	return payload
}

// ---------------------------------------------------------------------------
// Slack Block Kit
// ---------------------------------------------------------------------------

type SlackTemplate struct{}

func (t *SlackTemplate) Name() string { return "slack" }

func (t *SlackTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	emoji := "⚠️"
	switch alert.Severity {
	case SeverityCritical:
		emoji = "🚨"
	case SeverityHigh:
		emoji = "🔴"
	case SeverityMedium:
		emoji = "🟠"
	default:
		emoji = "🔵"
	}

	sourceIP, _ := alert.Metadata["source_ip"].(string)
	fields := []map[string]interface{}{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Module:*\n%s", alert.Module)},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Severity:*\n%s", alert.Severity.String())},
	}
	if sourceIP != "" {
		fields = append(fields, map[string]interface{}{"type": "mrkdwn", "text": fmt.Sprintf("*Source IP:*\n`%s`", sourceIP)})
	}

	blocks := []map[string]interface{}{
		{
			"type": "header",
			"text": map[string]interface{}{
				"type": "plain_text",
				"text": truncate(fmt.Sprintf("%s 1SEC Alert: %s", emoji, alert.Title), 140), // Slack allows 150
			},
		},
		{
			"type": "section",
			"text": map[string]interface{}{
				"type": "mrkdwn",
				"text": slackText(truncate(cmp.Or(alert.Description, alert.Title, "No description"), 500)),
			},
		},
		{
			"type":   "section",
			"fields": fields,
		},
		{
			"type": "context",
			"elements": []map[string]interface{}{
				{"type": "mrkdwn", "text": fmt.Sprintf("Alert ID: `%s` | %s", shortID(alert.ID, 12), alert.Timestamp.Format(time.RFC3339))},
			},
		},
	}

	return map[string]interface{}{
		"text":   fmt.Sprintf("1SEC %s: %s", alert.Severity, slackText(alert.Title)), // for phone notifications
		"blocks": blocks,
	}
}

// ---------------------------------------------------------------------------
// Microsoft Teams Adaptive Card
// ---------------------------------------------------------------------------

type TeamsTemplate struct{}

func (t *TeamsTemplate) Name() string { return "teams" }

func (t *TeamsTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	sourceIP, _ := alert.Metadata["source_ip"].(string)

	color := "Warning"
	if alert.Severity >= SeverityHigh {
		color = "Attention"
	}

	facts := []map[string]string{
		{"title": "Module", "value": alert.Module},
		{"title": "Severity", "value": alert.Severity.String()},
		{"title": "Alert ID", "value": shortID(alert.ID, 12)},
		{"title": "Time", "value": alert.Timestamp.Format(time.RFC3339)},
	}
	if sourceIP != "" {
		facts = append(facts, map[string]string{"title": "Source IP", "value": sourceIP})
	}

	return map[string]interface{}{
		"type": "message",
		"attachments": []map[string]interface{}{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]interface{}{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body": []map[string]interface{}{
					{"type": "TextBlock", "text": "1SEC Alert: " + alert.Title, "weight": "Bolder", "color": color, "wrap": true},
					{"type": "TextBlock", "text": truncate(alert.Description, 500), "wrap": true},
					{"type": "FactSet", "facts": facts},
				},
			},
		}},
	}
}

// ---------------------------------------------------------------------------
// Discord Embed
// ---------------------------------------------------------------------------

type DiscordTemplate struct{}

func (t *DiscordTemplate) Name() string { return "discord" }

func (t *DiscordTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	color := 0xFF9800
	switch alert.Severity {
	case SeverityCritical:
		color = 0xD32F2F
	case SeverityHigh:
		color = 0xF44336
	case SeverityMedium:
		color = 0xFF9800
	default:
		color = 0x2196F3
	}

	sourceIP, _ := alert.Metadata["source_ip"].(string)
	fields := []map[string]interface{}{
		{"name": "Module", "value": alert.Module, "inline": true},
		{"name": "Severity", "value": alert.Severity.String(), "inline": true},
	}
	if sourceIP != "" {
		fields = append(fields, map[string]interface{}{"name": "Source IP", "value": fmt.Sprintf("`%s`", sourceIP), "inline": true})
	}

	return map[string]interface{}{
		"embeds": []map[string]interface{}{
			{
				"title":       truncate(fmt.Sprintf("🛡️ 1SEC: %s", alert.Title), 240), // Discord allows 256
				"description": truncate(alert.Description, 500),
				"color":       color,
				"fields":      fields,
				"footer":      map[string]string{"text": fmt.Sprintf("Alert %s", shortID(alert.ID, 12))},
				"timestamp":   alert.Timestamp.Format(time.RFC3339),
			},
		},
	}
}

// ---------------------------------------------------------------------------
// Telegram Bot API (sendMessage with HTML parse_mode)
// ---------------------------------------------------------------------------

type TelegramTemplate struct{}

func (t *TelegramTemplate) Name() string { return "telegram" }

func (t *TelegramTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	chatID := rule.Params["chat_id"]
	emoji := "⚠️"
	switch alert.Severity {
	case SeverityCritical:
		emoji = "🚨"
	case SeverityHigh:
		emoji = "🔴"
	case SeverityMedium:
		emoji = "🟠"
	default:
		emoji = "🔵"
	}

	sourceIP, _ := alert.Metadata["source_ip"].(string)
	lines := []string{
		fmt.Sprintf("%s <b>1SEC Alert: %s</b>", emoji, html.EscapeString(alert.Title)),
		"",
		fmt.Sprintf("<b>Severity:</b> %s", alert.Severity.String()),
		fmt.Sprintf("<b>Module:</b> %s", alert.Module),
	}
	if sourceIP != "" {
		lines = append(lines, fmt.Sprintf("<b>Source IP:</b> <code>%s</code>", html.EscapeString(sourceIP)))
	}
	lines = append(lines, "")
	lines = append(lines, html.EscapeString(truncate(alert.Description, 400)))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("<i>Alert %s · %s</i>", shortID(alert.ID, 12), alert.Timestamp.Format(time.RFC3339)))

	text := ""
	for i, line := range lines {
		if i > 0 {
			text += "\n"
		}
		text += line
	}

	return map[string]interface{}{
		"chat_id":    chatID,
		"text":       text,
		"parse_mode": "HTML",
	}
}

// ---------------------------------------------------------------------------
// Generic JSON (default — the existing behavior)
// ---------------------------------------------------------------------------

type GenericTemplate struct{}

func (t *GenericTemplate) Name() string { return "generic" }

func (t *GenericTemplate) Format(alert *Alert, rule ResponseRule) map[string]interface{} {
	return map[string]interface{}{
		"alert":     alert,
		"action":    string(rule.Action),
		"timestamp": time.Now().UTC(),
		"source":    "1sec-response-engine",
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "..."
}

func shortID(id string, n int) string { return id[:min(n, len(id))] }

// slackText keeps alert text from becoming a link or a mention of the channel.
var slackEscapes = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackText(s string) string { return slackEscapes.Replace(s) }
