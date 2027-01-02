package aicontainment

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/aitools"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const (
	assistantChangeEvent = "assistant_settings_change"
	maxAssistantAlerts   = 20 // of one run
	maxAssistantState    = 8 << 20
)

// assistantCheck repeats `1sec check --ai-tools` while the engine runs. It reads
// settings files only. It is off by default.
type assistantCheck struct {
	every time.Duration
	state string // file with what the last run saw
	done  chan struct{}
	scan  func() (report *aitools.Report, allUsers bool, err error) // replaced in tests

	mu     sync.Mutex
	status AssistantCheckStatus
}

// AssistantCheckStatus is the last run.
type AssistantCheckStatus struct {
	LastRun    *time.Time `json:"last_run"`
	AllUsers   bool       `json:"all_users"` // false: only the account of the engine, and settings for everybody
	Assistants int        `json:"assistants"`
	Servers    int        `json:"servers"`
	Hooks      int        `json:"hooks"`
	Additions  int        `json:"additions"`
	NotRead    int        `json:"files_not_read"`
	LeftOut    int        `json:"left_out"`
	Changes    int        `json:"changes"`
	Problem    string     `json:"problem,omitempty"`
}

func newAssistantCheck(settings map[string]any, dataDir string) (*assistantCheck, error) {
	raw, set := settings["assistant_check"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("assistant_check must be a settings block with interval_hours")
	}
	a := &assistantCheck{state: filepath.Join(dataDir, "assistant-check.json"), done: make(chan struct{}), scan: scanAssistants}
	for key, value := range block {
		if key != "interval_hours" {
			return nil, fmt.Errorf("assistant_check has an unknown setting %q", core.PlainText(key, 60))
		}
		hours, ok := core.PositiveSetting(block, key)
		if !ok || hours != float64(int(hours)) || hours > 720 {
			return nil, fmt.Errorf("assistant_check.interval_hours must be a whole number from 1 to 720, not %v", core.PlainText(fmt.Sprint(value), 60))
		}
		a.every = time.Duration(hours) * time.Hour
	}
	if a.every == 0 {
		return nil, errors.New("assistant_check needs interval_hours, from 1 to 720")
	}
	return a, nil
}

// scanAssistants reads the settings of every user if the engine has the rights
// for it, and else those of its own account.
func scanAssistants() (*aitools.Report, bool, error) {
	env, err := aitools.System()
	admin := hostcheck.System().Admin
	if err != nil && admin && runtime.GOOS != "windows" { // a service has no HOME
		env, err = aitools.Env{OS: runtime.GOOS, Home: "/root", Getenv: os.Getenv}, nil
	}
	if err != nil {
		return nil, false, err
	}
	if admin {
		if env.Homes, err = aitools.Homes(env.OS, "", env.Home); err != nil {
			return nil, false, err
		}
	}
	return aitools.Scan(env), admin, nil
}

func (c *Containment) watchAssistants(ctx context.Context) {
	defer close(c.assistants.done)
	ticker := time.NewTicker(c.assistants.every)
	defer ticker.Stop()
	for ctx.Err() == nil {
		c.checkAssistants(ctx)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// checkAssistants compares one scan with the last one. The first run only learns.
func (c *Containment) checkAssistants(ctx context.Context) {
	a := c.assistants
	report, all, err := a.scan()
	if ctx.Err() != nil {
		return // the engine stops, or another one has taken over
	}
	now := time.Now().UTC()
	status := AssistantCheckStatus{LastRun: &now, AllUsers: all}
	defer func() {
		if status.Problem != "" {
			c.logger.Warn().Msg("assistant check: " + status.Problem)
		}
		a.mu.Lock()
		a.status = status
		a.mu.Unlock()
	}()
	if err != nil {
		status.Problem = "the home folders could not be listed, so nothing was compared"
		return
	}
	status.Assistants, status.Servers, status.Additions, status.LeftOut = len(report.Assistants), len(report.Servers), len(report.Additions), report.LeftOut
	for _, one := range report.Assistants {
		status.Hooks += one.Hooks
	}
	for _, file := range report.Files {
		if !file.Read {
			status.NotRead++
		}
	}

	before, err := readAssistantState(a.state)
	if err != nil {
		status.Problem = "the last state could not be read, so changes since then were not compared"
	}
	if before == nil {
		before = aitools.Learn(report)
	} else {
		news := before.Compare(report)
		status.Changes = len(news)
		for i, item := range news[:min(len(news), maxAssistantAlerts)] {
			more := 0
			if i == maxAssistantAlerts-1 {
				more = len(news) - maxAssistantAlerts
			}
			c.publishAssistantChange(item, more)
		}
	}
	data, err := json.Marshal(before)
	if err == nil {
		err = core.WritePrivateFile(a.state, data)
	}
	if err != nil {
		status.Problem = "the state could not be saved, so changes are compared with an older run after a restart"
	}
}

// readAssistantState returns nil before the first run.
func readAssistantState(path string) (*aitools.State, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil && info.Size() > maxAssistantState {
		err = errors.New("the file is too large")
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var state aitools.State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if state.Items == nil {
		return nil, errors.New("the file holds no list")
	}
	return &state, nil
}

func (c *Containment) publishAssistantChange(i aitools.Item, more int) {
	severity := map[string]core.Severity{"": core.SeverityLow, aitools.Low: core.SeverityLow, aitools.Medium: core.SeverityMedium, aitools.High: core.SeverityHigh}[i.Severity]
	if i.Kind == aitools.HookItem && severity < core.SeverityMedium {
		severity = core.SeverityMedium // a hook runs by itself
	}
	event := core.NewSecurityEvent(ModuleName, assistantChangeEvent, severity, "the settings of an AI assistant changed")
	event.ObservationOnly = true // a settings file is no target for a response
	event.Details = map[string]any{"kind": i.Kind, "changed": i.Changed, "assistant": i.Assistant, "file_path": i.File}
	for name, value := range map[string]string{"program": i.Program, "server_url": i.Address, "project": i.Folder, "detail": i.Detail, "fix": i.Fix} {
		if value != "" {
			event.Details[name] = value
		}
	}
	switch i.Kind {
	case aitools.ServerItem:
		event.Details["server_name"] = i.Name
	case aitools.SettingItem:
		event.Details["setting"] = i.Name
	}
	if more > 0 {
		event.Details["more"] = more
	}
	if c.bus != nil {
		_ = c.bus.PublishEvent(event) // for rules and the archive; the engine never sends it back here
	}
	c.handleAssistantChange(event)
}

// handleAssistantChange makes one alert from one change.
func (c *Containment) handleAssistantChange(event *core.SecurityEvent) {
	text := func(field string) string { return core.PlainText(getStringDetail(event, field), 300) }
	kind, assistant, file, detail := text("kind"), cmp.Or(text("assistant"), "an AI assistant"), text("file_path"), text("detail")
	name, program, address, setting := text("server_name"), text("program"), text("server_url"), text("setting")
	severity := min(max(event.Severity, core.SeverityLow), core.SeverityHigh)
	more := core.DetailInt(event, "more") // only this alert tells how many others there are, so it must come
	place := " in " + cmp.Or(file, "an unknown file")
	if project := text("project"); project != "" {
		place += ", for the folder " + project
		event = event.WithNames("resource", project[strings.LastIndexAny(project, `/\`)+1:])
	}
	var title, description, alertType string
	switch kind {
	case aitools.ServerItem:
		title, alertType = "New MCP Server In The Settings Of An AI Assistant", "assistant_mcp_server_changed"
		verb := "There is a new MCP server"
		if yes(event, "changed") {
			title, verb = "Changed MCP Server In The Settings Of An AI Assistant", "There is a changed MCP server"
		}
		what := "It is not clear what it starts."
		switch {
		case program != "":
			what = "It starts the program " + program + "."
		case address != "":
			what = "It calls " + address + "."
			if f, found := c.mcpServers.Judge(getStringDetail(event, "server_url"), "The settings of "+assistant+" name"); found {
				first := f.FirstTime(c.pipeline)
				if !first && more == 0 && detail == "" && !yes(event, "changed") {
					return // an agent used it before, and that alert names it
				}
				severity, what = max(severity, f.Severity), f.Text
			}
		}
		description = fmt.Sprintf("%s %q for %s%s. %s", verb, name, assistant, place, what)
	case aitools.HookItem:
		title, alertType = "New Hook In The Settings Of An AI Assistant", "assistant_new_hook"
		description = fmt.Sprintf("There is a new or changed hook for %s%s. A hook is a command that runs by itself while the assistant works. It starts the program %s.", assistant, place, cmp.Or(program, "of an unknown name"))
	case aitools.SettingItem:
		title, alertType = "Risky Setting Of An AI Assistant", "assistant_setting_risky"
		what := "A setting"
		if strings.HasPrefix(setting, "skill ") {
			title, what = "Orders In A Skill Of An AI Assistant", "A skill"
		}
		description = fmt.Sprintf("%s of %s is riskier than at the last check: %s%s.", what, assistant, setting, place)
	default:
		return
	}
	if detail != "" {
		description += " Worth a look: " + strings.TrimSuffix(detail, ".") + "."
	}
	if !c.contents.Add(strings.Join([]string{alertType, description}, "\x00"), "x") && more == 0 {
		return
	}
	if more > 0 {
		description += fmt.Sprintf(" There are %d more changes. Run 1sec check --ai-tools for the list.", more)
	}
	event.ObservationOnly = true
	c.raiseAlert(event, severity, title, description, alertType)
}

// AssistantCheckStatus returns nil when the check is off.
func (c *Containment) AssistantCheckStatus() *AssistantCheckStatus {
	if c.assistants == nil {
		return nil
	}
	c.assistants.mu.Lock()
	defer c.assistants.mu.Unlock()
	status := c.assistants.status
	return &status
}
