package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

// HostCheckConfig repeats `1sec check --host` while the engine runs. It only
// reads, and it is off by default. A change needs a restart.
type HostCheckConfig struct {
	Enabled       bool `yaml:"enabled"`
	IntervalHours int  `yaml:"interval_hours"` // 1 to 720; 0 means 24
}

func (c HostCheckConfig) validate() error {
	if c.IntervalHours < 0 || c.IntervalHours > 720 {
		return fmt.Errorf("host_check.interval_hours %d is out of range (1-720)", c.IntervalHours)
	}
	if c.Enabled && !hostcheck.Supported(runtime.GOOS) {
		return errors.New("host_check is available on Linux, macOS and Windows only")
	}
	return nil
}

// HostCheckStatus is the last scheduled run.
type HostCheckStatus struct {
	LastRun *time.Time `json:"last_run"`
	hostcheck.Summary
	Problem string `json:"problem,omitempty"`
}

// HostCheckStatus returns nil when the schedule is off.
func (e *Engine) HostCheckStatus() *HostCheckStatus {
	if e.Config == nil || !e.Config.HostCheck.Enabled {
		return nil
	}
	if s, ok := e.hostCheckStatus.Load().(HostCheckStatus); ok {
		return &s
	}
	return &HostCheckStatus{}
}

func (e *Engine) watchHost(ctx context.Context, run func(context.Context) []hostcheck.Result) {
	hours := e.Config.HostCheck.IntervalHours
	if hours == 0 {
		hours = 24
	}
	ticker := time.NewTicker(time.Duration(hours) * time.Hour)
	defer ticker.Stop()
	path := filepath.Join(e.Config.Bus.DataDir, "host-check.json")
	for {
		e.checkHostOnce(ctx, path, run)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// checkHostOnce runs the checks and raises one alert for those that passed at
// the last known run and fail now. The state is kept across restarts.
func (e *Engine) checkHostOnce(ctx context.Context, path string, run func(context.Context) []hostcheck.Result) {
	results := run(ctx)
	if ctx.Err() != nil {
		return // a stopped run says nothing
	}
	status := HostCheckStatus{Summary: hostcheck.Summarize(results)}
	now := time.Now().UTC()
	status.LastRun = &now

	before := map[string]string{}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &before)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		status.Problem = "the last state could not be read, so changes since then were not compared"
		e.Logger.Warn().Err(err).Msg("host check: " + status.Problem)
		before = map[string]string{}
	}
	failed, next := hostcheck.Regressions(before, results)
	if len(failed) > 0 {
		e.raiseHostCheckAlert(failed)
	}
	data, err = json.Marshal(next)
	if err == nil {
		err = WritePrivateFile(path, data)
	}
	if err != nil {
		status.Problem = "the state could not be saved"
		e.Logger.Warn().Err(err).Msg("host check: " + status.Problem)
	}
	e.hostCheckStatus.Store(status)
}

func (e *Engine) raiseHostCheckAlert(failed []hostcheck.Result) {
	ids := make([]string, len(failed))
	titles := make([]string, len(failed))
	var fixes []string
	for i, r := range failed {
		ids[i], titles[i] = r.ID, r.Title+" ("+r.Detail+")"
		fixes = append(fixes, r.Fix)
	}
	title := fmt.Sprintf("Host security setting now fails: %s", strings.Join(ids, ", "))
	if len(ids) > 3 {
		title = fmt.Sprintf("%d host security settings now fail", len(ids))
	}
	description := "These checks passed before and fail now: " + strings.Join(titles, "; ")
	event := NewSecurityEvent(hostcheck.AlertModule, "host_check_failed", SeverityMedium, description)
	event.ObservationOnly = true
	alert := NewAlert(event, title, description)
	alert.Metadata["host_checks"] = ids
	alert.Mitigations = fixes
	e.Pipeline.Process(alert)
}
