package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var monitorSGR = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Dynamic fields never provide their own colors, control characters, or
// line breaks. Keep complete runes. Budget two cells for non-ASCII text.
func monitorFit(text string, width int) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, monitorSGR.ReplaceAllString(text, ""))
	cells, cut := 0, 0
	for i, r := range text {
		if cells <= width-3 {
			cut = i
		}
		cells++
		if r > 126 {
			cells++
		}
		if cells > width {
			if width < 3 {
				return strings.Repeat(".", max(0, width))
			}
			return strings.TrimRight(text[:cut], " ") + "..."
		}
	}
	return text
}

func (s monitorStatus) mode() string {
	e := s.Enforcement
	switch {
	case e.Enabled == nil:
		return "unknown"
	case !*e.Enabled:
		return "off"
	case e.DryRun == nil:
		return "unknown"
	case *e.DryRun:
		return "DRY RUN"
	default:
		return "LIVE"
	}
}

func (s monitorStatus) moduleCount() string {
	if s.Modules == nil {
		return "unknown"
	}
	enabled := 0
	for _, m := range s.Modules {
		if m.Enabled == nil {
			return "unknown"
		}
		if *m.Enabled {
			enabled++
		}
	}
	return fmt.Sprintf("%d/%d", enabled, len(s.Modules))
}

func (f monitorFrame) render(columns, rows int, opt monitorOptions) string {
	w := min(112, columns-1)
	if columns <= 0 {
		w = 92
	}
	live := opt.terminal
	colored := live && opt.color
	var lines []string
	line := func(code, text string) {
		limit := w
		if opt.full && !live {
			limit = max(limit, 2*len(text))
		}
		lines = append(lines, bannerInk(colored, code, monitorFit(text, limit)))
	}
	const accent = "1;36"
	const warn = "1;33"
	const dimmer = "90"
	now := f.at.UTC().Format("15:04:05 UTC")
	cadence := "snapshot"
	if !opt.once {
		cadence = "poll " + opt.interval.String()
	}
	if w < 32 || (live && rows > 0 && rows < 9) {
		line(warn, "1-SEC | resize to 33x9")
		if rows >= 3 {
			line("", "Ctrl+C to close")
		}
	} else {
		heading := "1-SEC / MONITOR"
		if w >= 58 {
			heading = "/1\\  1-SEC    OPERATIONS"
		}
		line(accent, consolePair(heading, now, w))
		if f.failure != "" {
			line(warn, "STATUS UNAVAILABLE   "+f.failure)
			if f.last.IsZero() {
				line("", "No successful status read yet.")
			} else {
				line(warn, "STALE   last read "+f.at.Sub(f.last).Truncate(time.Second).String()+" ago")
			}
			line("", "No current data. Check access and engine status.")
		} else {
			s := f.status
			bus := "unknown"
			if s.Connected != nil {
				bus = "offline"
				if *s.Connected {
					bus = "online"
				}
			}
			stateCode := "1"
			if bus != "online" || s.Status != "running" {
				stateCode = warn
			}
			engine := strings.ToUpper(s.Status) + "   bus " + bus
			if w >= 58 {
				engine = "\\_/  " + engine
			}
			if w >= 46 {
				line(stateCode, consolePair(engine, "response "+s.mode(), w))
			} else {
				line(stateCode, engine)
				line("", "Response "+s.mode())
			}
			if len(f.issues) > 0 {
				line(warn, "PARTIAL   "+strings.Join(f.issues, "  /  "))
			}
			if w >= 58 {
				up := "unknown"
				if s.Uptime != nil && *s.Uptime >= 0 && *s.Uptime <= 9223372036 {
					up = (time.Duration(*s.Uptime) * time.Second).String()
				}
				line("", fmt.Sprintf("     %s modules enabled   |   up %s   |   Rust %s", s.moduleCount(), up, s.Rust))
			} else {
				line("", s.moduleCount()+" modules enabled")
			}
			line(dimmer, strings.Repeat("-", w))
			if len(s.Holds) > 0 {
				line(warn, holdOverview(s.Holds))
			}
			if files := fileReaderStatus(s.FileReaders, nil); files != "" {
				line("", files)
			}
			if inputs := selectedEvidence(s, f.at, nil); inputs != "" {
				line("", inputs)
			}
			b := f.metrics.Bus
			if w >= 66 {
				line("1", fmt.Sprintf("EVENTS   %-12s  published %-12s  publish failures %s", f.rate, displayCount(b["events_published"]), displayCount(b["events_failed"])))
			} else {
				line("1", "Published "+displayCount(b["events_published"])+"  "+f.rate)
				line("", "Publish failures "+displayCount(b["events_failed"]))
			}
			line("", "Routing  unmatched "+displayCount(f.metrics.Routing.Skipped)+"   drops "+monitorDrops(f.metrics.Routing.Dropped))
			line("", "Receipt errors "+displayCount(b["delivery_errors"])+"   terminated "+displayCount(b["messages_terminated"]))
			if problems := topEventCounts(f.metrics.Routing.Errors); problems != "" {
				line(warn, "Module errors   "+problems)
			}
			if f.trend != "" && w >= 58 {
				line(accent, "Flow     "+f.trend)
			}
			if b["observer_reports_blocked"] != nil && *b["observer_reports_blocked"] == 1 {
				line(warn, "OBSERVER BLOCKED   oldest "+displayCount(b["observer_reports_oldest_seconds"])+"s")
			}
			if w >= 58 {
				if opt.full || b["observer_reports_available"] == nil || *b["observer_reports_available"] != 1 {
					line("", "Observer "+f.queue)
				} else {
					line("", "Observer "+displayCount(b["observer_reports_pending"])+" queued   rejected "+displayCount(b["observer_reports_rejected"])+"   retries "+displayCount(b["observer_reports_retry_errors"]))
				}
			}
			if opt.full {
				line("", fmt.Sprintf("Version %s   preset %s", s.Version, s.Enforcement.Preset))
			}
			line(dimmer, strings.Repeat("-", w))
			retained := "ALERTS   " + displayCount(s.Retained) + " retained"
			if f.alerts == nil {
				line(warn, retained+"   / page unavailable")
			} else {
				urgent := 0
				for _, a := range f.alerts {
					if (a.Severity == "HIGH" || a.Severity == "CRITICAL") && a.Status == "OPEN" {
						urgent++
					}
				}
				counts := fmt.Sprintf("%d high/critical in latest %d (open)", urgent, len(f.alerts))
				if len(counts)+len(retained)+2 <= w {
					line("1", consolePair(retained, counts, w))
				} else {
					line("1", retained)
					line("", counts)
				}
			}
			if f.gap {
				line(warn, "Alert window changed. New count unknown.")
			} else if f.added > 0 {
				line(accent, fmt.Sprintf("+%d since previous page", f.added))
			}
			line("", "Approval queue   "+f.approvals)
			line(dimmer, "Inventory & advisories: dashboard --exposure")
			shown := min(5, len(f.alerts))
			if opt.full {
				shown = len(f.alerts)
			}
			for _, a := range f.alerts[:shown] {
				ink := ""
				if (a.Severity == "CRITICAL" || a.Severity == "HIGH") && a.Status == "OPEN" {
					ink = warn
				}
				if w >= 62 {
					line(ink, fmt.Sprintf("  %-8s  %-14s  %-16s  %s", a.Severity, a.Status, monitorFit(a.Module, 16), a.Title))
				} else {
					line(ink, a.Severity+" "+a.Status+" "+a.Title)
				}
			}
			if opt.full && f.details != "" {
				for _, text := range strings.Split(strings.TrimSpace(f.details), "\n") {
					line("", text)
				}
			}
		}
		if !opt.full && live && rows > 0 && len(lines) > rows-2 {
			lines = lines[:rows-3]
			line(warn, "More data in --once --full")
		}
		footer := fmt.Sprintf("%s  /  read %d ms", cadence, f.elapsed.Milliseconds())
		if !opt.once {
			footer = consolePair(footer, "Ctrl+C", w)
		}
		line(dimmer, footer)
	}
	if live {
		return "\x1b[H" + strings.Join(lines, "\x1b[K\r\n") + "\x1b[K\x1b[J"
	}
	return strings.Join(lines, "\n") + "\n"
}
