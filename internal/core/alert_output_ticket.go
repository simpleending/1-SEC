package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Outputs of type pagerduty, servicenow and jira: each alert calls somebody or opens
// a ticket, so only serious ones go out, and not without end.

const (
	pagerDutyURL          = "https://events.pagerduty.com/v2/enqueue"
	defaultTicketsPerHour = 30
	maxTicketAnswer       = 64 << 10
)

// ticketNote is what waits on disk for a service that does not answer. It holds
// no raw record, and the key of the service is not in it.
type ticketNote struct {
	Action  string    `json:"action"` // trigger, acknowledge or resolve
	Key     string    `json:"key"`    // the same for everything about one alert
	Alert   mailAlert `json:"alert"`
	Kind    string    `json:"kind"`
	Address string    `json:"address"`
	User    string    `json:"user"`
	Engine  string    `json:"engine"`
	Order   int64     `json:"order"` // later for what happened later
}

// mostTickets bounds what is remembered about tickets since the start.
const mostTickets = 10000

type ticketGroup struct {
	lowest  Severity
	perHour int
	closes  bool // the service can close what it opened
	emit    func(map[string]interface{})

	mu   sync.Mutex
	sent map[Severity][]time.Time // of the last hour; a flood of one severity leaves room for a worse one
	told map[Severity]time.Time   // when the limit was told
	held uint64
	last int64
	// Alerts below the lowest severity that a reminder brought here.
	reminded *lru.Cache[string, bool]
}

func newTicketGroup(o OutputConfig, emit func(map[string]interface{})) *ticketGroup {
	g := &ticketGroup{perHour: o.MaxPerHour, closes: o.Type == "pagerduty", emit: emit, sent: map[Severity][]time.Time{}, told: map[Severity]time.Time{}}
	g.lowest, _ = mailSeverity(o.MinSeverity)
	g.reminded, _ = lru.New[string, bool](mostTickets)
	if g.perHour == 0 {
		g.perHour = defaultTicketsPerHour
	}
	return g
}

func (g *ticketGroup) add(alert *Alert) {
	if alert.Severity < g.lowest {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	sent := slices.DeleteFunc(g.sent[alert.Severity], func(at time.Time) bool { return now.Sub(at) >= time.Hour })
	if len(sent) < g.perHour {
		g.sent[alert.Severity] = append(sent, now)
		g.send("trigger", alert)
		return
	}
	g.sent[alert.Severity] = sent
	g.held++
	if at := g.told[alert.Severity]; at.IsZero() || now.Sub(at) >= time.Hour {
		g.told[alert.Severity] = now
		g.send("trigger", &Alert{ID: fmt.Sprintf("limit-%s-%d", strings.ToLower(alert.Severity.String()), now.Unix()), Module: "alert_outputs", Type: "hourly_limit",
			Severity: alert.Severity, Timestamp: now, Title: fmt.Sprintf("More than %d %s alerts within an hour", g.perHour, alert.Severity),
			Description: "Further ones of this severity are not sent here until the hour is over. 1-SEC keeps them all: 1sec alerts"})
	}
}

// changed tells the service what somebody decided about an alert.
func (g *ticketGroup) changed(alert *Alert) {
	action := map[AlertStatus]string{AlertStatusOpen: "trigger", AlertStatusAcknowledged: "acknowledge", AlertStatusResolved: "resolve", AlertStatusFalsePositive: "resolve"}[alert.Status]
	if !g.closes || action == "" || remindsOf(alert) != "" {
		return // the ticket follows the alert, not the reminders about it
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if alert.Severity >= g.lowest || g.reminded.Contains(alert.ID) {
		g.send(action, alert)
	}
}

// remindsOf is the ID of the alert that nobody took in time, for a reminder.
func remindsOf(alert *Alert) string {
	id, _ := alert.Metadata[escalatedAlertKey].(string)
	return id
}

// send needs the lock, so that the order is the one of the events.
func (g *ticketGroup) send(action string, alert *Alert) {
	text := func(key string) string {
		s, _ := alert.Metadata[key].(string)
		return plainText(s, 256)
	}
	engine, _ := os.Hostname()
	about := alert.ID
	if first := remindsOf(alert); first != "" {
		about = first
		g.reminded.Add(first, true)
	}
	g.last = max(g.last+1, time.Now().UnixNano())
	note := ticketNote{Order: g.last, Action: action, Key: "1sec-" + plainText(about, 64), Alert: summarize(alert), Kind: plainText(alert.Type, 64), User: text("username"), Engine: engine}
	if ip := net.ParseIP(text("source_ip")); ip != nil {
		note.Address = ip.String()
	}
	var payload map[string]interface{}
	data, err := json.Marshal(note)
	if err == nil && json.Unmarshal(data, &payload) == nil {
		g.emit(payload)
	}
}

func (g *ticketGroup) heldCount() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held
}

func (n ticketNote) text() string {
	lines := []string{n.Alert.Description, "", "Severity: " + n.Alert.Severity, "Module: " + n.Alert.Module, "Time: " + n.Alert.Time, "Computer: " + n.Alert.Computer}
	for _, row := range [][2]string{{"Address", n.Address}, {"Account", n.User}} {
		if row[1] != "" {
			lines = append(lines, row[0]+": "+row[1])
		}
	}
	if len(n.Alert.NextSteps) > 0 {
		lines = append(lines, "", "Next steps:")
		for _, step := range n.Alert.NextSteps {
			lines = append(lines, "- "+step)
		}
	}
	return strings.Join(append(lines, "", "More: 1sec alerts get "+n.Alert.ID), "\n")
}

// ticket sends one note to PagerDuty, ServiceNow or Jira.
func (s *httpOutput) ticket(ctx context.Context, payload map[string]interface{}) (int, error) {
	var n ticketNote
	data, err := json.Marshal(payload)
	if err == nil {
		err = json.Unmarshal(data, &n)
	}
	if err != nil || n.Key == "" {
		return 0, fmt.Errorf("%w: a stored alert is not readable", errWebhookTarget)
	}
	if s.kind == "servicenow" {
		return s.serviceNow(ctx, n)
	}
	if s.kind == "jira" {
		return s.jira(ctx, n)
	}
	// After an outage, deliveries can arrive in another order. What is older than
	// the last word about this alert must not open it again.
	if newest, ok := s.newest.Get(n.Key); ok && n.Order < newest {
		return http.StatusAccepted, nil
	}
	event := map[string]interface{}{"routing_key": s.key, "event_action": n.Action, "dedup_key": n.Key}
	if n.Action == "trigger" {
		event["payload"] = map[string]interface{}{
			"summary": n.Alert.Title, "source": n.Alert.Computer, "component": n.Alert.Module, "group": "security", "class": n.Kind,
			"severity":       map[string]string{"CRITICAL": "critical", "HIGH": "error", "MEDIUM": "warning"}[n.Alert.Severity],
			"custom_details": map[string]interface{}{"alert_id": n.Alert.ID, "description": n.Alert.Description, "time": n.Alert.Time, "address": n.Address, "account": n.User, "next_steps": n.Alert.NextSteps, "engine": n.Engine},
		}
		if event["payload"].(map[string]interface{})["severity"] == "" {
			event["payload"].(map[string]interface{})["severity"] = "info"
		}
	}
	body, err := json.Marshal(event)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	status, _, err := s.exchange(ctx, http.MethodPost, s.url, body)
	if err == nil && status >= 200 && status < 300 {
		s.newest.Add(n.Key, n.Order)
	}
	return status, err
}

// serviceNow creates one record. An answer that got lost must not make a second
// one, so it first looks for a record of this alert.
func (s *httpOutput) serviceNow(ctx context.Context, n ticketNote) (int, error) {
	query := url.Values{"sysparm_query": {"correlation_id=" + n.Key}, "sysparm_fields": {"correlation_id"}, "sysparm_limit": {"1"}}
	status, data, err := s.exchange(ctx, http.MethodGet, s.url+"?"+query.Encode(), nil)
	var found struct {
		Result []struct {
			Key string `json:"correlation_id"`
		} `json:"result"`
	}
	var refused *outputRefused
	switch {
	case errors.As(err, &refused): // the account may create but not read
	case err != nil:
		return 0, err
	case status == http.StatusNotFound && bytes.Contains(data, []byte("No Record")): // how some versions say "none"
	case status != http.StatusOK: // ask again; to go on could make a second ticket
		return status, nil
	case json.Unmarshal(data, &found) != nil:
		return 0, errNoTicket
	case len(found.Result) > 0 && found.Result[0].Key == n.Key: // a table without this field answers with any record
		return http.StatusOK, nil
	}
	level := map[string][2]string{"CRITICAL": {"1", "1"}, "HIGH": {"2", "1"}, "MEDIUM": {"2", "2"}}[n.Alert.Severity] // impact and urgency
	if level[0] == "" {
		level = [2]string{"3", "3"}
	}
	body, err := json.Marshal(map[string]string{"short_description": "1-SEC: " + n.Alert.Title, "description": n.text(), "impact": level[0], "urgency": level[1],
		"correlation_id": n.Key, "correlation_display": "1-SEC"})
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	status, _, err = s.exchange(ctx, http.MethodPost, s.url, body)
	if err == nil && status >= 200 && status < 300 && status != http.StatusCreated {
		return 0, errNoTicket // a sleeping instance answers every request with a page
	}
	return status, err
}

var errNoTicket = errors.New("the answer does not come from the ServiceNow Table API; check the address, and that the instance is awake")
