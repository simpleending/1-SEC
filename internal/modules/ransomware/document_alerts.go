package ransomware

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// switchSetting reads an optional true or false.
func switchSetting(settings map[string]any, key string) (bool, error) {
	raw, set := settings[key]
	if !set || raw == nil {
		return false, nil
	}
	on, ok := raw.(bool)
	if !ok {
		return false, errors.New(key + " must be true or false")
	}
	return on, nil
}

// How far stop_program reaches with the rest of the configuration.
const (
	stopOff     = "off"
	stopNoRule  = "no_rule" // asked for, but no response policy ends programs
	stopDryRun  = "dry_run"
	stopEnabled = "on"
)

func stopMode(cfg *core.Config, asked bool) string {
	e := cfg.Enforcement
	if !asked {
		return stopOff
	}
	if e == nil || !e.Enabled {
		return stopNoRule
	}
	policies := core.GetPresetPolicies(e.Preset)
	if policies == nil {
		policies = map[string]core.ResponsePolicyYAML{}
	}
	for name, p := range e.Policies {
		policies[name] = p
	}
	policy, ok := policies[ModuleName]
	if !ok {
		policy = policies["*"]
	}
	if !policy.Enabled {
		return stopNoRule
	}
	for _, rule := range policy.Actions {
		if rule.Action != string(core.ActionKillProcess) {
			continue
		}
		if e.GetDryRun() || policy.DryRun || rule.DryRun {
			return stopDryRun
		}
		return stopEnabled
	}
	return stopNoRule
}

// ValidateSettings checks the settings of the optional checks without starting
// anything.
func ValidateSettings(settings map[string]any) error {
	_, _, err := documentSettings(settings)
	if err == nil {
		_, err = switchSetting(settings, "stop_program")
	}
	if err == nil {
		_, err = newShareWatch(settings)
	}
	if err == nil {
		_, err = backupSettings(settings)
	}
	if err != nil {
		return fmt.Errorf("modules.%s.settings: %w", ModuleName, err)
	}
	return nil
}

// SettingWarnings names folders in the settings that cannot be read now. The
// engine starts without them and looks again, because a disk can be unplugged.
func SettingWarnings(settings map[string]any) (warnings []string) {
	for _, key := range []string{"watch_documents", "canary_dirs"} {
		dirs, _ := folderList(settings, key)
		for _, dir := range dirs {
			if why := folderAway(dir); why != "" {
				warnings = append(warnings, fmt.Sprintf("modules.%s.settings: %s: %q is not watched: %s. 1-SEC starts without it and looks again every few seconds", ModuleName, key, dir, why))
			}
		}
	}
	return warnings
}

// absentWait leaves time for a disk or share that comes late after a start.
const absentWait = 30 * time.Second

// absentFolders lists the chosen folders that are not watched now, and why.
func (i *Interceptor) absentFolders() (list []string) {
	for _, f := range i.DocumentStatus().Folders {
		if f.State == "unavailable" {
			list = append(list, f.Path+" ("+f.Problem+")")
		}
	}
	for _, dir := range i.CanaryStatus().Away {
		if !slices.Contains(list, dir) {
			list = append(list, dir)
		}
	}
	return list
}

// tellAbsent raises one alert about all folders that are away at the start.
func (i *Interceptor) tellAbsent(wait time.Duration) {
	select {
	case <-i.ctx.Done():
		return
	case <-time.After(wait):
	}
	list := i.absentFolders()
	if len(list) == 0 {
		return
	}
	event := ownEvent("watched_folder_away", core.SeverityMedium, "a folder that should be watched cannot be read")
	event.Details["folders"] = len(list)
	text := "Nothing is watched for ransomware in: " + strings.Join(list[:min(len(list), 10)], "; ")
	if len(list) > 10 {
		text += fmt.Sprintf("; and %d more", len(list)-10)
	}
	text += ". Everything else runs. 1-SEC looks again every few seconds and begins as soon as the folder can be read. If it is on a disk that you unplug, you can ignore this."
	if runtime.GOOS == "linux" && os.Getenv("ONESEC_SERVICE") != "" && os.Geteuid() != 0 {
		text += " The normal Linux service may not look into home folders; \"1sec service install --full\" makes one that may."
	}
	i.raiseAlert(event, core.SeverityMedium, "Watched Folder Cannot Be Read", text, "watched_folder_away")
}

// startDocuments begins to watch the folders that the settings name.
func (i *Interceptor) startDocuments(ctx context.Context, settings map[string]any) error {
	i.documents = nil
	roots, skip, err := documentSettings(settings)
	if err != nil || len(roots) == 0 {
		return err
	}
	w := newDocumentWatch(roots, skip, getIntSetting(settings, "encryption_threshold", 10), i.reportDocuments)
	w.warn = func(text string, err error) { i.logger.Warn().Err(err).Msg(text) }
	w.run = i.background
	i.documents = w
	w.start(ctx)
	i.logger.Info().Int("folders", len(roots)).Msg("document folders are watched for encryption")
	return nil
}

// DocumentStatus is what the watch for document folders knows.
func (i *Interceptor) DocumentStatus() DocumentStatus {
	s := DocumentStatus{Stop: stopMode(i.cfg, i.stopProgram)}
	if i.documents != nil {
		stop := s.Stop
		s = i.documents.status()
		s.Stop = stop
	}
	return s
}

func ownEvent(kind string, severity core.Severity, summary string) *core.SecurityEvent {
	event := core.NewSecurityEvent(ModuleName, kind, severity, summary)
	if host, err := os.Hostname(); err == nil {
		event.Details["hostname"] = host
	}
	return event
}

// fileServers write for other computers.
var fileServers = map[string]bool{"smbd": true, "ksmbd": true, "nfsd": true}

// reportDocuments raises the alert. Files that came over the network were
// changed by the file server, and its log says for whom. That line can come a
// moment later than the change.
func (i *Interceptor) reportDocuments(f docFinding) {
	remote := f.run == nil || fileServers[f.run.Name]
	if !remote || i.shares.snapshot().Changes == 0 {
		i.raiseDocuments(f, nil)
		return
	}
	i.background(func() {
		for range 20 {
			if c, observed, ok := i.shares.who(f.names); ok {
				if !i.shares.news(c, f.severity) {
					return
				}
				i.raiseDocuments(f, func(event *core.SecurityEvent) string {
					i.nameClient(event, c, observed)
					return " It was done over the network by " + c.String() + "."
				})
				return
			}
			select {
			case <-time.After(150 * time.Millisecond):
				continue
			case <-i.ctx.Done(): // the alert itself still goes out
			}
			break
		}
		i.raiseDocuments(f, nil)
	})
}

func (i *Interceptor) raiseDocuments(f docFinding, client func(*core.SecurityEvent) string) {
	event := ownEvent("documents_changed", f.severity, "readable files became random data")
	event.Details["path"] = f.folder
	if f.note != "" {
		event = ownEvent("file_created", f.severity, "the same ransom note is new in many folders")
		event.Details["path"] = f.note
		// Another tool can report the same files by their name.
		i.told.Add("note "+reportingHost(event), strings.ToLower(fileName(f.note)))
	}
	event.Details["files"] = f.files
	event.Details["seconds"] = f.seconds
	if f.endings != "" {
		event.Details["new_endings"] = core.PlainText(f.endings, 80)
	}
	if client != nil {
		f.text += client(event)
	}
	i.raiseAlert(event, f.severity, f.title, f.text, f.kind, func(a *core.Alert) {
		a.Metadata["files"] = f.files
		a.Metadata["seconds"] = f.seconds
		if f.run != nil {
			a.NameProcess(*f.run, i.stopProgram && f.kind == "mass_encryption" && f.severity == core.SeverityCritical)
		}
	})
}

// encryptedDecoy reports whether a changed decoy file holds random data now,
// under its own name or with something added to it. Deleting a decoy is no
// proof: a person may clean up a folder.
func encryptedDecoy(path string) bool {
	names := []string{path}
	if list, err := os.ReadDir(filepath.Dir(path)); err == nil {
		stem := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		for _, d := range list {
			if d.Type().IsRegular() && d.Name() != filepath.Base(path) && strings.HasPrefix(d.Name(), stem) {
				names = append(names, filepath.Join(filepath.Dir(path), d.Name()))
			}
		}
	}
	for _, name := range names {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if kind, err := readSample(name, info.Size()); err == nil && kind == contentRandom {
			return true
		}
	}
	return false
}
