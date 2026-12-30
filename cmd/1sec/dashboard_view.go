package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

var monitorSGR = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Dynamic fields never provide their own colors, control characters, or
// line breaks. Keep complete runes. Budget two cells for non-ASCII text.
func monitorFit(text string, width int) string {
	// A fitting printable ASCII label already occupies one cell per byte.
	// Anything else needs the normal control filtering and width handling.
	if len(text) <= width && plainMonitorText(text) {
		return text
	}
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

func plainMonitorText(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return false
		}
	}
	return true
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

// A reported capability is not enough to call blocking live. Older blocks
// can remain during a dry run or after automated responses are disabled.
func blockingText(b *core.BlockingState, enabled, dryRun *bool, width int) (string, bool) {
	if b == nil {
		return "", false
	}
	problem := strings.TrimSpace(monitorFit(b.Problem, 2*len(b.Problem)))
	label := "unknown"
	warn := true
	switch {
	case enabled != nil && !*enabled:
		label = "off"
	case enabled == nil || dryRun == nil:
		// The response setting is incomplete.
	case *dryRun:
		label = "dry run"
	case b.Works && problem == "":
		label, warn = "works", false
	case !b.Works && problem != "":
		label = "off"
	}

	if b.Blocked > 0 {
		count := fmt.Sprintf("   %d blocked now", b.Blocked)
		if width > 0 && len(label)+len(count) > width {
			count = fmt.Sprintf(", %d blocked", b.Blocked)
		}
		if width > 0 && len(label)+len(count) > width {
			count = ", blocks > 0"
		}
		label += count
	} else if b.Blocked < 0 {
		label += ", count unknown"
		warn = true
	}
	// Never let truncating a reason obscure the setting or a count.
	if b.Works && problem != "" {
		problem = "conflicting report"
	} else if enabled == nil || !*enabled || dryRun == nil || *dryRun {
		problem = ""
	}
	if problem != "" {
		if width <= 0 {
			label += ": " + problem
		} else if room := width - len(label) - 2; room > 3 {
			label += ": " + monitorFit(problem, room)
		}
	}
	return label, warn
}

// oncePerAlert shows equal rows of the page once with a count.
func oncePerAlert(alerts []monitorAlert) []monitorAlert {
	var rows []monitorAlert
	times := map[monitorAlert]int{}
	for _, a := range alerts {
		a.ID = ""
		if times[a]++; times[a] == 1 {
			rows = append(rows, a)
		}
	}
	for i, a := range rows {
		if n := times[a]; n > 1 {
			rows[i].Title = fmt.Sprintf("%dx %s", n, a.Title)
		}
	}
	return rows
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

// Summarize only labels on the supplied page; unfamiliar labels cannot establish a zero.
func monitorOpenAlertSummary(page []monitorAlert, width int) (string, string) {
	known, unclear := 0, 0
	for _, a := range page {
		switch {
		case a.Status == "ACKNOWLEDGED" || a.Status == "RESOLVED" || a.Status == "FALSE_POSITIVE":
			// The reported state rules out an open row, regardless of severity.
		case a.Severity == "INFO" || a.Severity == "LOW" || a.Severity == "MEDIUM":
			// The reported severity rules out a high/critical row, regardless of state.
		case a.Status == "OPEN" && (a.Severity == "HIGH" || a.Severity == "CRITICAL"):
			known++
		default:
			unclear++
		}
	}
	if unclear > 0 {
		result := fmt.Sprintf("%d unclassified; %d known open high/critical in latest %d", unclear, known, len(page))
		if len(result) <= width {
			return result, ""
		}
		return fmt.Sprintf("%d unclassified; latest %d", unclear, len(page)), fmt.Sprintf("%d known open high/critical", known)
	}
	result := fmt.Sprintf("%d high/critical in latest %d (open)", known, len(page))
	if len(result) <= width {
		return result, ""
	}
	if len(page) == 0 {
		return "Page empty (0 alerts)", ""
	}
	compact := fmt.Sprintf("%d/%d open high/critical on page", known, len(page))
	if len(compact) <= width {
		return compact, ""
	}
	return fmt.Sprintf("Latest %d", len(page)), fmt.Sprintf("%d open high/critical", known)
}

// Older replies omit both fields. A partial reply can still supply a useful
// count. Never add the counters to decide whether either is worth showing.
func monitorOpenTotals(critical, high *int64, width int) []string {
	if (critical == nil && high == nil) || (critical != nil && high != nil && *critical == 0 && *high == 0) {
		return nil
	}
	const title = "Open in all alerts"
	c, h := displayCount(critical)+" critical", displayCount(high)+" high"
	counts := c + ", " + h
	switch {
	case len(title)+3+len(counts) <= width:
		return []string{title + "   " + counts}
	case len("All open  ")+len(counts) <= width:
		return []string{"All open  " + counts}
	case len(counts) <= width:
		return []string{title, counts}
	default:
		return []string{title, c, h}
	}
}

const monitorMore = "More data in --once --full"

func monitorOverflowHint(critical, high *int64) string {
	c, h := critical != nil && *critical > 0, high != nil && *high > 0
	switch {
	case c && h:
		return "Open critical+high --once --full"
	case c:
		return "Open critical | --once --full"
	case h:
		return "Open high | --once --full"
	default:
		return monitorMore
	}
}

// Keep the value with its label unless even a single field needs a second
// line. The producer supplies the rate as a fixed-point number or a short state.
func (f *monitorFrame) writeEventCounts(w int, full bool, line func(string, string)) {
	b := f.metrics.Bus
	fits := func(s string) bool { return full || len(s) <= w }
	field := func(label, value string) {
		if text := label + " " + value; fits(text) {
			line("", text)
		} else {
			line("", label)
			line("", "  "+value)
		}
	}
	published, failed := displayCount(b["events_published"]), displayCount(b["events_failed"])
	var events string
	if w >= 66 {
		events = fmt.Sprintf("EVENTS   %-12s  published %-12s  publish failures %s", f.rate, published, failed)
		if !fits(events) {
			events = "EVENTS  " + f.rate + "  published " + published + "  publish failures " + failed
		}
	}
	if events != "" && fits(events) {
		line("1", events)
	} else {
		if text := "Published " + published + "  " + f.rate; fits(text) {
			line("1", text)
		} else {
			line("1", "Published "+published)
			line("", f.rate)
		}
		field("Publish failures", failed)
	}

	unmatched := displayCount(f.metrics.Routing.Skipped)
	dropped := monitorDrops(f.metrics.Routing.Dropped)
	if text := "Routing  unmatched " + unmatched + "   drops " + dropped; fits(text) {
		line("", text)
	} else if compact := "Unmatched " + unmatched + "  drops " + dropped; fits(compact) {
		line("", compact)
	} else {
		line("", "Unmatched "+unmatched)
		line("", "Drops "+dropped)
	}
	receiptErrors := displayCount(b["delivery_errors"])
	terminated := displayCount(b["messages_terminated"])
	if text := "Receipt errors " + receiptErrors + "   terminated " + terminated; fits(text) {
		line("", text)
	} else {
		field("Receipt errors", receiptErrors)
		line("", "Terminated "+terminated)
	}
}

func (f monitorFrame) render(columns, rows int, opt monitorOptions) string {
	w := min(112, columns-1)
	if columns <= 0 {
		w = 92
	}
	live := opt.terminal
	colored := live && opt.color
	var lines []string
	var firstTotal, afterTotals int
	noticeRow, readerRow, handlerRow := -1, -1, -1
	var readerLines []string
	unbounded := opt.full && !live
	line := func(code, text string) {
		limit := w
		if unbounded {
			limit = max(limit, 2*len(text))
		}
		lines = append(lines, bannerInk(colored, code, monitorFit(text, limit)))
	}
	const accent = "1;36"
	const warn = "1;33"
	const dimmer = "90"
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
		if opt.once && !live {
			first, second := plainSnapshotHeading(heading, f.at, w)
			line(accent, first)
			if second != "" {
				line("", second)
			}
		} else {
			line(accent, consolePair(heading, f.at.UTC().Format("15:04:05 UTC"), w))
		}
		if f.failure != "" {
			f.writeUnavailable(w, unbounded, line)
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
			if len(opt.windows) > 0 {
				r := summarizeInputs("local", s, opt.windows)
				style := dimmer
				if r.Unknown+r.Overdue > 0 {
					style = warn
				}
				if w < 58 {
					line(style, fmt.Sprintf("Inputs overdue %d | unknown %d", r.Overdue, r.Unknown))
				} else {
					line(style, "Receipt timing   "+r.summary())
				}
				if opt.full || opt.once {
					for _, m := range r.Prioritized() {
						if m.Limit == "" {
							continue
						}
						line(style, fmt.Sprintf("%-9s %s", m.Timing, m.Module))
						line("", fmt.Sprintf("  %s / %s | %s", m.interval(), m.Limit, m.State))
					}
				}
			}
			if b := s.Enforcement.Blocking; b != nil {
				width := w - len("Blocking ")
				if unbounded {
					width = 0
				}
				label, caution := blockingText(b, s.Enforcement.Enabled, s.Enforcement.DryRun, width)
				ink := ""
				if caution {
					ink = warn
				}
				line(ink, "Blocking "+label)
			}
			if len(f.issues) > 0 {
				notices := partialPrefix + strings.Join(f.issues, "  /  ")
				if !unbounded && len(notices) > w {
					noticeRow = len(lines)
					notices = compactNotices(f.issues, w)
				}
				line(warn, notices)
			}
			line("", s.componentSummary(w))
			builtins, inputs := selectedInputLines(s, nil, w)
			line("", builtins)
			if !opt.full {
				handlerRow = len(lines)
			}
			if len(s.Holds) > 0 {
				line(warn, holdOverview(s.Holds))
			}
			readerWidth := w
			if unbounded {
				readerWidth = 0
			}
			if files, expanded := fileReaderRows(s.FileReaders, nil, readerWidth); files != "" {
				if len(expanded) > 0 {
					readerRow, readerLines = len(lines), expanded
				}
				line("", files)
			}
			if inputs != "" {
				for _, part := range strings.Split(inputs, "\n") {
					line("", part)
				}
			}
			f.writeEventCounts(w, unbounded, line)
			b := f.metrics.Bus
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
			width := w
			if unbounded {
				width = 112 // Plain full output does not clip these labels.
			}
			total := displayCount(s.Retained)
			retained := "ALERTS   " + total + " retained"
			if len(retained) > width {
				retained = "Retained " + total
			}
			if f.alerts == nil {
				if unavailable := retained + "   / page unavailable"; len(unavailable) <= width {
					line(warn, unavailable)
				} else {
					line("1", retained)
					line(warn, "Alert page unavailable")
				}
			} else {
				counts, extra := monitorOpenAlertSummary(f.alerts, width)
				if len(counts)+len(retained)+2 <= w {
					line("1", consolePair(retained, counts, w))
				} else {
					line("1", retained)
					line("", counts)
				}
				if extra != "" {
					line("", extra)
				}
			}
			if totals := monitorOpenTotals(s.Open.Critical, s.Open.High, width); len(totals) > 0 {
				firstTotal = len(lines)
				for _, text := range totals {
					line(warn, text)
				}
				afterTotals = len(lines)
			}
			if f.gap {
				gap := "Alert window changed. New count unknown."
				if len(gap) > width {
					gap = "Page changed, new count unknown"
				}
				line(warn, gap)
			} else if f.added > 0 {
				line(accent, fmt.Sprintf("+%d since previous page", f.added))
			}
			line("", "Approval queue   "+f.approvals)
			const inventory = "Inventory & advisories: dashboard --exposure"
			if len(inventory) <= width {
				line(dimmer, inventory)
			} else {
				line(dimmer, "Inventory & advisories")
				line(dimmer, "  dashboard --exposure")
			}
			list := oncePerAlert(f.alerts)
			shown := min(5, len(list))
			if opt.full {
				list, shown = f.alerts, len(f.alerts)
			}
			const wideAlertColumns = "  %-8s  %-14s  %-16s  %s"
			plainRows := opt.once && !live && shown > 0
			if plainRows && shown < len(list) {
				line("", fmt.Sprintf("Loaded rows: %d", len(f.alerts)))
				line("", fmt.Sprintf("Rows shown: %d. See --once --full", shown))
			}
			useTable := w >= 62
			if plainRows && useTable {
				for _, a := range list[:shown] {
					if !plainAlertFitsTable([4]string{a.Severity, a.Status, a.Module, a.Title}, w) {
						useTable = false
						break
					}
				}
			}
			if plainRows && useTable {
				line("", fmt.Sprintf(wideAlertColumns, "Severity", "State", "Module", "Title"))
			}
			for _, a := range list[:shown] {
				if plainRows && !useTable {
					appendPlainAlertFields([4]string{a.Severity, a.Status, a.Module, a.Title}, w,
						func(s string) { line("", s) })
					continue
				}
				ink := ""
				if (a.Severity == "CRITICAL" || a.Severity == "HIGH") && a.Status == "OPEN" {
					ink = warn
				}
				if w >= 62 {
					line(ink, fmt.Sprintf(wideAlertColumns, a.Severity, a.Status, monitorFit(a.Module, 16), a.Title))
				} else {
					line(ink, a.Severity+" "+a.Status+" "+a.Title)
				}
			}
			if opt.full {
				handlerWidth := w
				if unbounded {
					handlerWidth = 0
				}
				for _, text := range s.statusDelivery.view(min(78, w)).details {
					line("", text)
				}
				for _, text := range moduleHandlers(s).lines(handlerWidth) {
					line("", text)
				}
			}
			if opt.full && f.details != "" {
				for _, text := range strings.Split(strings.TrimSpace(f.details), "\n") {
					line("", text)
				}
			}
		}
		if !opt.full && live && rows > 0 && len(lines) > rows-2 {
			keep := rows - 3
			hint := monitorMore
			if keep < afterTotals {
				// Leave room for a complete warning instead of half a pair of counts.
				keep = min(keep, firstTotal)
				hint = monitorOverflowHint(f.status.Open.Critical, f.status.Open.High)
			}
			lines = lines[:keep]
			readerRow, handlerRow = -1, -1
			line(warn, hint)
		} else if noticeRow >= 0 && (opt.once || live) {
			// Expand only if the entire list fits without displacing other rows.
			expanded := expandedNotices(f.issues, w, !live)
			if !live || rows <= 0 || len(lines)-1+len(expanded) <= rows-2 {
				for i, text := range expanded {
					expanded[i] = bannerInk(colored, warn, text)
				}
				lines = slices.Replace(lines, noticeRow, noticeRow+1, expanded...)
				if handlerRow > noticeRow {
					handlerRow += len(expanded) - 1
				}
				if readerRow > noticeRow {
					readerRow += len(expanded) - 1
				}
			}
		}
		// These fixed ASCII labels and decimal counts need no styling. Give
		// existing notices, alert totals and the footer priority on short screens.
		if readerRow >= 0 && (!live || opt.full || rows <= 0 || len(lines)-1+len(readerLines) <= rows-2) {
			lines = slices.Replace(lines, readerRow, readerRow+1, readerLines...)
		}
		// Leave alert totals, partial notices, file readers and the footer intact.
		// The full view has separate per-source details and per-module counts.
		if handlerRow >= 0 && (!live || rows <= 0 || len(lines)+1 <= rows-2) {
			var extra []string
			if f.status.Modules != nil {
				summary, caution := moduleHandlers(f.status).summary(w)
				extra = append(extra, bannerInk(colored && caution, warn, summary))
			}
			for _, warning := range f.status.statusDelivery.view(w).warnings {
				extra = append(extra, bannerInk(colored, warn, warning))
			}
			if live && rows > 0 {
				extra = extra[:min(len(extra), rows-2-len(lines))]
			}
			lines = slices.Insert(lines, handlerRow, extra...)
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
