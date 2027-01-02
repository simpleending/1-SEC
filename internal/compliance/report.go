package compliance

import (
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

// Notice is shown with every report.
const Notice = "This is supporting evidence, not proof of compliance. An assessor decides what meets a requirement. " +
	"Requirements that are not listed here are not covered by 1-SEC."

// Module is what the running engine said about one module.
type Module struct {
	Enabled   bool
	Activity  string // not_running, stuck, failing, working or quiet
	Events    uint64 // handled since the engine started
	LastEvent *time.Time
}

// Alert is one alert of the running engine.
type Alert struct {
	Module string
	At     time.Time
	Checks []string // the host checks an alert of the host check is about
}

// Evidence is what is known now. Modules and Alerts are nil when the engine did
// not answer; that is unknown, not zero.
type Evidence struct {
	Modules map[string]Module
	Alerts  []Alert
	Host    []hostcheck.Result

	Settings []Settings // of AWS, clusters, files and GitHub; empty means that nobody checked them
}

// ModuleLine says if a module runs and has received data.
type ModuleLine struct {
	Name      string     `json:"name"`
	State     string     `json:"state"` // receiving_data, no_data_yet, not_running, disabled, stuck, failing or unknown
	Events    uint64     `json:"events_handled"`
	LastEvent *time.Time `json:"last_event_finished,omitempty"`
}

// Line is the evidence for one requirement.
type Line struct {
	ID      string             `json:"id"`
	About   string             `json:"about"`
	Limit   string             `json:"limit,omitempty"`
	Modules []ModuleLine       `json:"modules"`
	Checks  []hostcheck.Result `json:"host_checks"`
	Alerts  *int               `json:"alerts_in_period"` // null when unknown or when a zero would say nothing

	Topics   []string       `json:"setting_topics"` // what the checks of settings are about here
	Settings []SettingsLine `json:"settings"`       // empty means that no check was made, which is no pass
}

// Report is the compliance view of one framework.
type Report struct {
	Framework    string    `json:"framework"`
	Name         string    `json:"name"`
	Notice       string    `json:"notice"`
	Since        time.Time `json:"since"`
	Until        time.Time `json:"until"`
	Requirements []Line    `json:"requirements"`
	NotCovered   []Gap     `json:"not_covered"`
	Notes        []string  `json:"notes"`
}

func moduleLine(name string, modules map[string]Module) ModuleLine {
	line := ModuleLine{Name: name, State: "unknown"}
	m, ok := modules[name]
	if !ok {
		return line
	}
	line.Events, line.LastEvent = m.Events, m.LastEvent
	switch {
	case !m.Enabled:
		line.State = "disabled"
	case m.Activity == "not_running" || m.Activity == "stuck" || m.Activity == "failing":
		line.State = m.Activity
	case m.Activity == "":
		line.State = "unknown"
	case m.Events > 0:
		line.State = "receiving_data"
	default:
		line.State = "no_data_yet"
	}
	return line
}

// Build relates the evidence to the requirements of one framework.
func Build(f Framework, e Evidence, since, until time.Time) Report {
	r := Report{Framework: f.Key, Name: f.Name, Notice: Notice, Since: since, Until: until,
		NotCovered: f.NotCovered, Notes: []string{}, Requirements: make([]Line, 0, len(f.Requirements))}
	for _, q := range f.Requirements {
		line := Line{ID: q.ID, About: q.About, Limit: q.Limit, Modules: []ModuleLine{}, Checks: []hostcheck.Result{}, Topics: slices.Concat([]string{}, q.Topics), Settings: []SettingsLine{}}
		for _, name := range q.Modules {
			line.Modules = append(line.Modules, moduleLine(name, e.Modules))
		}
		// A check that this system does not have is left out.
		for _, result := range e.Host {
			if slices.Contains(q.Checks, result.ID) {
				line.Checks = append(line.Checks, result)
			}
		}
		for _, s := range e.Settings {
			if found, ok := settingsLine(s.tooOld(since), q.Topics); ok {
				line.Settings = append(line.Settings, found)
			}
		}
		if e.Alerts != nil {
			n := 0
			for _, a := range e.Alerts {
				if a.At.Before(since) || a.At.After(until) {
					continue
				}
				if slices.Contains(q.Modules, a.Module) || slices.ContainsFunc(a.Checks, func(id string) bool { return slices.Contains(q.Checks, id) }) {
					n++
				}
			}
			// Without a module, only the scheduled host check raises alerts. It
			// is off by default, so none there says nothing.
			if len(q.Modules) > 0 || n > 0 {
				line.Alerts = &n
			}
		}
		r.Requirements = append(r.Requirements, line)
	}
	return r
}
