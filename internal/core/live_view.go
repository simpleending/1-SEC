package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	liveChecks      = 100 // values shown per module or part; the hosted dashboard refuses more
	liveText        = 200 // characters per value, title or log message
	liveAlerts      = 50
	liveLogs        = 100
	liveWatchedWait = 5 * time.Second
	liveIdleWait    = time.Minute
	maxLiveBody     = 500 << 10 // the hosted dashboard accepts 512 KiB
)

// LiveView is one bounded picture of a running engine. The local dashboard and
// an opted-in hosted dashboard show the same one.
type LiveView struct {
	InstanceID string       `json:"instanceId,omitempty"`
	Version    string       `json:"version"`
	Timestamp  string       `json:"timestamp"`
	UptimeSecs int64        `json:"uptimeSecs"`
	Modules    []LiveModule `json:"modules"`
	Parts      []LivePart   `json:"parts"`
	Alerts     []LiveAlert  `json:"alerts"`
	LogShared  bool         `json:"logShared"`
	Log        []LiveLog    `json:"log"`
}

type LiveCheck struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// LivePart is an engine part outside the modules, such as the archive.
type LivePart struct {
	Name    string      `json:"name"`
	Checks  []LiveCheck `json:"checks"`
	Clipped bool        `json:"clipped"`
}

type LiveModule struct {
	Name      string      `json:"name"`
	Enabled   bool        `json:"enabled"`
	State     string      `json:"state"`
	Handled   uint64      `json:"handled"`
	Failed    uint64      `json:"failed"`
	LastEvent string      `json:"lastEvent,omitempty"`
	Checks    []LiveCheck `json:"checks"`
	Clipped   bool        `json:"clipped"`
}

// LiveAlert leaves out the description, addresses and event details.
type LiveAlert struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Module    string `json:"module"`
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Title     string `json:"title"`
}

type LiveLog struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
}

func liveClean(value string, secrets []string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, RedactString(value, secrets))
	if runes := []rune(value); len(runes) > liveText {
		value = string(runes[:liveText-1]) + "…"
	}
	return value
}

// liveLabel turns names such as NotSeen and file_readers into words.
func liveLabel(name string) string {
	var out strings.Builder
	previous := ' '
	for _, r := range strings.ReplaceAll(name, "_", " ") {
		if unicode.IsUpper(r) && unicode.IsLower(previous) {
			out.WriteByte(' ')
		}
		previous = r
		out.WriteRune(unicode.ToLower(r))
	}
	return out.String()
}

// liveCheckList turns a status value into short label and value pairs.
func liveCheckList(value any, secrets []string) (checks []LiveCheck, clipped bool) {
	checks = []LiveCheck{}
	raw, err := json.Marshal(value)
	if err != nil {
		return checks, true
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var tree any
	if decoder.Decode(&tree) != nil {
		return checks, true
	}
	var walk func(string, any)
	walk = func(label string, node any) {
		if len(checks) >= liveChecks {
			clipped = true
			return
		}
		add := func(text string) {
			if label == "" {
				label = "state"
			}
			checks = append(checks, LiveCheck{liveClean(label, secrets), liveClean(text, secrets)})
		}
		switch v := node.(type) {
		case map[string]any:
			for _, key := range []string{"enabled", "Enabled", "configured", "Configured"} {
				if on, ok := v[key].(bool); ok && !on {
					add("not set up")
					return
				}
			}
			names := make([]string, 0, len(v))
			for name := range v {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				next := liveLabel(name)
				if number, ok := v[name].(json.Number); ok && (name == "Age" || strings.HasSuffix(name, "After")) {
					ns, _ := number.Int64()
					v[name] = time.Duration(ns).Round(time.Second).String()
				}
				if label != "" {
					next = label + " / " + next
				}
				walk(next, v[name])
			}
		case []any:
			if len(v) == 0 {
				add("none")
			}
			for i, item := range v {
				walk(fmt.Sprintf("%s %d", label, i+1), item)
			}
		case nil:
			add("not reported")
		case bool:
			add(map[bool]string{true: "yes", false: "no"}[v])
		default:
			if text := fmt.Sprint(v); strings.HasPrefix(text, "0001-01-01T") {
				add("never")
			} else if text != "" {
				add(text)
			}
		}
	}
	walk("", tree)
	return checks, clipped
}

// LiveView reports modules, their optional checks, engine parts and recent
// alerts. The log is included only when withLog is set.
func (e *Engine) LiveView(withLog bool) LiveView {
	now := time.Now().UTC()
	secrets := ConfiguredSecretValues(e.Config)
	view := LiveView{Version: Version, Timestamp: now.Format(time.RFC3339Nano), Modules: []LiveModule{},
		Parts: []LivePart{}, Alerts: []LiveAlert{}, LogShared: withLog, Log: []LiveLog{}}
	if !e.startTime.IsZero() {
		view.UptimeSecs = int64(now.Sub(e.startTime).Seconds())
	}
	for _, mod := range e.Registry.All() {
		name := mod.Name()
		activity := e.Registry.Activity(name)
		row := LiveModule{Name: name, Enabled: e.Config.IsModuleEnabled(name), State: activity.State,
			Handled: activity.Handled, Failed: activity.Failed, Checks: []LiveCheck{}}
		if activity.LastEvent != nil {
			row.LastEvent = activity.LastEvent.UTC().Format(time.RFC3339)
		}
		if reporter, ok := mod.(EvidenceReporter); ok && row.Enabled {
			row.Checks, row.Clipped = liveCheckList(reporter.Evidence(), secrets)
		}
		view.Modules = append(view.Modules, row)
	}

	parts := map[string]any{"archive": "off", "audit export": "off", "alert webhooks": "off", "escalation": "off", "responses": "off", "exposure inventory": "off", "sensors": "off", "alert reviews": "not saved"}
	for name, on := range map[string]bool{"archive": e.Config.Archive.Enabled, "audit export": e.Config.Audit.Enabled, "escalation": e.Config.Escalation.Enabled,
		"exposure inventory": e.Config.Exposure.Enabled, "sensors": e.Config.Sensors.Enabled} {
		if on {
			parts[name] = "not running" // the part itself replaces this below
		}
	}
	maps.Copy(parts, e.protectionParts())
	if e.Bus != nil {
		parts["event bus"] = map[string]any{"connected": e.Bus.IsConnected(), "counters": e.Bus.GetMetrics()}
	}
	if e.Archiver != nil {
		s := e.Archiver.Status()
		delete(s, "dir") // it can name the user
		if s["last_error"] != "" {
			s["last_error"] = "see 1sec archive status"
		}
		parts["archive"] = s
	}
	if e.Audit != nil {
		parts["audit export"] = e.Audit.Status()
	}
	if e.AlertWebhooks != nil {
		parts["alert webhooks"] = e.AlertWebhooks.Stats()
	}
	if e.Escalation != nil {
		s := e.Escalation.Stats()
		delete(s, "alerts") // the list would push out the other values
		parts["escalation"] = s
	}
	if e.ResponseEngine != nil {
		parts["responses"] = e.ResponseEngine.Stats()
	}
	if e.Exposure != nil {
		parts["exposure inventory"] = e.Exposure.FleetCounts()
	}
	if e.Reviews != nil {
		parts["alert reviews"] = map[string]any{"available": e.Reviews.Available(), "saved": len(e.Reviews.Recent(maxReviewsInUse))}
	}
	if e.Sensors != nil {
		enrolled, revoked, expired := 0, 0, 0
		for _, sensor := range e.Sensors.List() {
			enrolled++
			if sensor.RevokedAt != nil {
				revoked++
			} else if !sensor.ExpiresAt.After(now) {
				expired++
			}
		}
		parts["sensors"] = map[string]any{"enrolled": enrolled, "revoked": revoked, "expired": expired, "ready": e.Sensors.Ready()}
	}
	if extra, ok := e.liveParts.Load().(func() map[string]any); ok {
		for name, value := range extra() {
			parts[name] = value
		}
	}
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if text, ok := parts[name].(string); ok {
			view.Parts = append(view.Parts, LivePart{Name: name, Checks: []LiveCheck{{"state", text}}})
			continue
		}
		checks, clipped := liveCheckList(parts[name], secrets)
		view.Parts = append(view.Parts, LivePart{Name: name, Checks: checks, Clipped: clipped})
	}

	if e.Pipeline != nil {
		for _, kind := range e.Pipeline.newestKinds(liveAlerts) {
			alert, title := kind.newest, liveClean(kind.newest.Title, secrets)
			if kind.count > 1 {
				times := fmt.Sprintf(" (%d times)", kind.count)
				if runes := []rune(title); len(runes)+len(times) > liveText { // the hosted dashboard refuses longer ones
					title = string(runes[:liveText-len(times)-1]) + "…"
				}
				title += times
			}
			view.Alerts = append(view.Alerts, LiveAlert{ID: alert.ID, Timestamp: alert.Timestamp.UTC().Format(time.RFC3339Nano),
				Module: alert.Module, Type: liveClean(alert.Type, secrets), Severity: alert.Severity.String(),
				Status: alert.Status.String(), Title: title})
		}
	}
	if withLog {
		for _, entry := range e.GetLogEntries(liveLogs) {
			// The buffer holds whole log lines. Other fields can carry addresses
			// and paths, so only these four leave it.
			var line struct{ Level, Component, Module, Message string }
			if json.Unmarshal([]byte(entry.Raw), &line) != nil {
				line.Message = "unreadable log line"
			}
			if line.Component == "" {
				line.Component = line.Module
			} else if line.Module != "" && line.Module != line.Component {
				line.Message += " (" + line.Module + ")"
			}
			view.Log = append(view.Log, LiveLog{Timestamp: entry.Timestamp.UTC().Format(time.RFC3339Nano), Level: liveClean(line.Level, secrets),
				Component: liveClean(line.Component, secrets), Message: liveClean(line.Message, secrets)})
		}
	}
	return view
}

// SetLiveParts adds parts that live outside this package, such as collectors.
func (e *Engine) SetLiveParts(parts func() map[string]any) { e.liveParts.Store(parts) }

// liveLoop sends the live view every minute, or every five seconds while the
// hosted dashboard says that somebody is watching.
func (cr *CloudReporter) liveLoop() {
	wait := 5 * time.Second
	for {
		select {
		case <-cr.ctx.Done():
			return
		case <-time.After(wait):
		}
		watched, err := cr.sendLiveView()
		if err != nil {
			cr.logger.Debug().Err(err).Msg("live view send failed")
		}
		wait = liveIdleWait
		if watched && err == nil {
			wait = liveWatchedWait
		}
	}
}

// encode leaves out the bulkiest parts when a view is over limit bytes.
func (v LiveView) encode(limit int) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil || len(body) <= limit {
		return body, err
	}
	v.Log = []LiveLog{}
	v.Modules, v.Parts = slices.Clone(v.Modules), slices.Clone(v.Parts)
	for i := range v.Modules {
		v.Modules[i].Checks, v.Modules[i].Clipped = []LiveCheck{}, true
	}
	for i := range v.Parts {
		v.Parts[i].Checks, v.Parts[i].Clipped = []LiveCheck{}, true
	}
	return json.Marshal(v)
}

func (cr *CloudReporter) sendLiveView() (watched bool, err error) {
	view := cr.engine.LiveView(cr.cfg.Cloud.ShareLiveLog)
	view.InstanceID = cr.cfg.Cloud.InstanceID
	body, err := view.encode(maxLiveBody)
	if err != nil {
		return false, err
	}
	req, err := newAuthRequest(http.MethodPost, strings.TrimRight(cr.cfg.Cloud.APIURL, "/")+"/live", body, cr.cfg.Cloud.APIKey)
	if err != nil {
		return false, err
	}
	resp, err := httpClient.Do(req.WithContext(cr.ctx))
	if err != nil {
		return false, errors.New("live view request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("cloud API returned %d", resp.StatusCode)
	}
	var answer struct {
		Watched bool `json:"watched"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&answer); err != nil {
		return false, errors.New("cloud API sent an unreadable answer")
	}
	return answer.Watched, nil
}
