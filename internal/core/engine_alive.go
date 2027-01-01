package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// An engine writes a small file while it runs and removes it at a clean stop.
// If the next engine finds the file, something ended the last one: a power cut,
// a crash, or somebody who wanted it gone.

const runMarkerFile = "engine-running.json"

type runMarker struct {
	Started   time.Time  `json:"started"`
	LastAlive time.Time  `json:"last_alive"`
	Boot      string     `json:"boot,omitempty"`  // which start of the computer this was
	Told      *time.Time `json:"told,omitempty"`  // the last alert about such a stop
	Count     int        `json:"count,omitempty"` // such stops since then
}

func (e *Engine) markerPath() string { return filepath.Join(e.Config.Bus.DataDir, runMarkerFile) }

// beginRun looks at how the last engine ended and marks this one as running.
func (e *Engine) beginRun(now time.Time, boot string) {
	if e.Config.Bus.DataDir == "" {
		return
	}
	var before runMarker
	data, err := os.ReadFile(e.markerPath())
	found := err == nil
	if found && (json.Unmarshal(data, &before) != nil || before.LastAlive.IsZero()) {
		before = runMarker{} // cut off by the same power loss
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		e.Logger.Warn().Err(err).Msg("it is unknown if the last engine stopped cleanly")
	}
	next := runMarker{Started: now.UTC(), LastAlive: now.UTC(), Boot: boot}
	if found {
		next.Told, next.Count = before.Told, before.Count+1
		e.uncleanStop.Store(true)
		e.Logger.Warn().Time("last_alive", before.LastAlive).Int("count", next.Count).Msg("the last engine did not stop cleanly")
		// A service that crashes at each start would send an alert each time.
		if next.Told == nil || now.Sub(*next.Told) >= time.Hour || now.Before(*next.Told) {
			e.raiseUncleanStop(before, next.Count, now, boot)
			at := now.UTC()
			next.Told, next.Count = &at, 0
		}
	}
	e.runMu.Lock()
	e.run = &next
	e.runMu.Unlock()
	e.markAlive(now)
}

func (e *Engine) raiseUncleanStop(before runMarker, count int, now time.Time, boot string) {
	severity := SeverityLow
	text := "The last 1-SEC engine ended without a clean stop."
	if !before.LastAlive.IsZero() {
		text = fmt.Sprintf("The last 1-SEC engine ended without a clean stop. It last ran on %s and runs again since %s, so nothing was checked for about %s.",
			before.LastAlive.Local().Format("2006-01-02 15:04"), now.Local().Format("2006-01-02 15:04"), roundTime(now.Sub(before.LastAlive)))
	}
	switch {
	case before.Boot == "" || boot == "":
		text += " It is unknown if the computer restarted in between."
	case before.Boot != boot:
		text += " The computer restarted in between, for example after a power cut or an update."
	default:
		severity = SeverityMedium
		text += " The computer itself kept running, so the engine crashed or something ended it by force."
	}
	if count > 1 {
		text += fmt.Sprintf(" This happened %d times since the last alert about it.", count)
	}
	event := NewSecurityEvent("engine", "engine_stopped", severity, text)
	event.ObservationOnly = true
	alert := NewAlert(event, "1-SEC Did Not Stop Cleanly", text)
	alert.Metadata["unclean_stops"] = count
	if !before.LastAlive.IsZero() {
		alert.Metadata["last_alive"] = before.LastAlive.Format(time.RFC3339)
	}
	alert.Mitigations = []string{"Look at the time before the stop in the system log (out of memory, power, updates)", "Check who was signed in at that time", "Read the logs of that time yourself; 1-SEC starts at the end of most logs"}
	e.Pipeline.Process(alert)
}

func (e *Engine) markAlive(now time.Time) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	if e.run == nil {
		return
	}
	e.run.LastAlive = now.UTC()
	data, err := json.Marshal(e.run)
	if err == nil {
		err = WritePrivateFile(e.markerPath(), data)
	}
	if err != nil {
		e.Logger.Warn().Err(err).Msg("the running engine could not be marked")
	}
}

func (e *Engine) endRun() {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	if e.run == nil {
		return // never marked, so the file belongs to another engine
	}
	e.run = nil
	if err := os.Remove(e.markerPath()); err != nil {
		e.Logger.Warn().Err(err).Msg("the clean stop could not be marked")
	}
}

// aliveAddress checks alerts.alive_url. The address often holds a secret name,
// so plain HTTP stays on this computer.
func aliveAddress(text string) (*url.URL, error) {
	u, err := url.Parse(text)
	switch {
	case err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http":
		return nil, errors.New("alerts.alive_url must be an https:// address")
	case u.User != nil || u.Fragment != "":
		return nil, errors.New("alerts.alive_url cannot hold a user, password or fragment")
	case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
		return nil, errors.New("alerts.alive_url must use https; plain http is only for this computer (127.0.0.1)")
	}
	return u, nil
}

func (c AlertConfig) aliveEvery() time.Duration {
	if d, err := ParseLongDuration(c.AliveEvery); err == nil && d > 0 {
		return d
	}
	return 5 * time.Minute
}

func (c AlertConfig) validateAlive() error {
	if c.AliveEvery != "" {
		if d, err := ParseLongDuration(c.AliveEvery); err != nil || d < time.Minute || d > 24*time.Hour {
			return fmt.Errorf("alerts.alive_every %q must be 1m to 24h", c.AliveEvery)
		}
	}
	if c.AliveURL == "" {
		return nil
	}
	_, err := aliveAddress(c.AliveURL)
	return err
}

// AliveStatus says how the calls go, without the address.
type AliveStatus struct {
	Host     string     `json:"host"`
	LastOK   *time.Time `json:"last_ok,omitempty"`
	Failures int        `json:"failures"` // in a row
	Problem  string     `json:"problem,omitempty"`
}

// callAlive tells the user's own monitor that the engine works. It sends
// nothing about this computer. When the engine cannot take events it stays
// silent, so the monitor reports it.
func (e *Engine) callAlive(ctx context.Context) {
	u, err := aliveAddress(e.Config.Alerts.AliveURL)
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	status := AliveStatus{Host: u.Host}
	e.alive.Store(&status)
	for {
		problem := e.aliveOnce(ctx, client, u.String())
		if ctx.Err() != nil {
			return
		}
		next := *e.alive.Load()
		next.Problem = problem
		if problem == "" {
			at := time.Now().UTC()
			next.LastOK, next.Failures = &at, 0
		} else if next.Failures++; next.Failures == 1 {
			e.Logger.Warn().Str("host", u.Host).Str("problem", problem).Msg("the call to alerts.alive_url failed; the engine tries again")
		}
		e.alive.Store(&next)
		wait := e.Config.Alerts.aliveEvery()
		if problem != "" {
			wait = min(wait, time.Minute)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (e *Engine) aliveOnce(ctx context.Context, client *http.Client, address string) string {
	if e.Bus == nil || e.Bus.StorageError() != nil {
		return "not called, because the engine cannot take events now"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "the address cannot be used"
	}
	req.Header.Set("User-Agent", "1sec")
	resp, err := client.Do(req)
	if err != nil {
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err // the full text holds the address
		}
		return PlainText(err.Error(), 200)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Sprintf("the server answered with HTTP %d", resp.StatusCode)
	}
	return ""
}

// AliveStatus is nil without alerts.alive_url.
func (e *Engine) AliveStatus() *AliveStatus { return e.alive.Load() }

// UncleanStop reports whether this engine followed one that did not stop cleanly.
func (e *Engine) UncleanStop() bool { return e.uncleanStop.Load() }
