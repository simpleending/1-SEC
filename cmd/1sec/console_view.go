package main

import (
	"fmt"
	"strings"
)

func consoleFit(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return strings.TrimRight(s[:n-3], " ") + "..."
}

func consolePair(left, right string, n int) string {
	if n < len(right)+8 {
		return consoleFit(left, n)
	}
	left = consoleFit(left, n-len(right)-2)
	return left + strings.Repeat(" ", n-len(left)-len(right)) + right
}

func consoleWrap(text string, width int) []string {
	// Text comes from built-in labels and fixed-format status fields. ASCII
	// widths stay predictable without a specific font or glyph set.
	text = strings.NewReplacer("→", "->", "—", "-").Replace(text)
	text = strings.Map(func(r rune) rune {
		if r == '\n' || (r >= 32 && r <= 126) {
			return r
		}
		return ' '
	}, text)
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		line = strings.TrimSpace(line)
		if before, after, ok := strings.Cut(line, "  "); ok {
			line = before + "  " + strings.TrimSpace(after)
		}
		for len(line) > width {
			i := strings.LastIndexByte(line[:width+1], ' ')
			if i <= 0 {
				i = width
			}
			lines = append(lines, strings.TrimSpace(line[:i]))
			line = strings.TrimSpace(line[i:])
		}
		lines = append(lines, line)
	}
	return lines
}

func (s *consoleState) frame(columns, rows int) string {
	w := min(columns-1, 106)
	var out strings.Builder
	out.WriteString("\x1b[H")
	if w < 31 || rows < 10 {
		out.WriteString(consoleFit("Resize to 32x10  |  Ctrl+C", w))
		out.WriteString("\x1b[J")
		return out.String()
	}
	w -= 2
	color := !s.noColor && s.theme != "mono"
	accent, focus := "\x1b[1;96m", "\x1b[30;106m"
	if s.theme == "paper" {
		accent, focus = "\x1b[1;34m", "\x1b[97;44m"
	}
	line := func(text, style string) {
		out.WriteString(" ")
		if color && style != "" {
			out.WriteString(style)
		}
		out.WriteString(consoleFit(text, w))
		if color && style != "" {
			out.WriteString("\x1b[0m")
		}
		out.WriteString("\x1b[K\r\n")
	}
	current := s.theme
	if s.noColor {
		current = "mono"
	}
	headerExtra := 0
	if !s.noColor && w >= 62 && rows >= 16 {
		line(consolePair("/1\\   1SEC  /  Console", "OFFLINE", w), accent)
		line("\\_/   Read-only command help", "")
		headerExtra = 1
	} else {
		line(consolePair("1SEC   /   Console", "OFFLINE", w), accent)
	}
	tabs := []string{"Commands", "Providers", "Themes"}
	if w < 36 {
		tabs = []string{"Browse", "AI", "Theme"}
	}
	tabs[s.tab] = "[" + tabs[s.tab] + "]"
	if len(s.tabs[providersTab]) == 0 {
		tabs = append(tabs[:1], tabs[2:]...)
	}
	line(consolePair(strings.Join(tabs, "  "), current, w), "")
	line(strings.Repeat("-", w), "")
	if s.doc != "" {
		lines := consoleWrap(s.doc, w)
		count := min(rows-7-headerExtra, len(lines))
		s.scroll = min(s.scroll, len(lines)-count)
		for i := s.scroll; i < s.scroll+count; i++ {
			style := ""
			if i == 0 || (lines[i] != "" && lines[i] == strings.ToUpper(lines[i])) {
				style = accent
			}
			line(lines[i], style)
		}
		line("", "")
		line(consolePair("Up/Down scroll", fmt.Sprintf("%d-%d / %d", s.scroll+1, s.scroll+count, len(lines)), w), "")
		line("Esc back   / search   Ctrl+C", accent)
	} else {
		list := s.matches()
		cursor := s.cursor(list)
		hint := "Type command, topic or flag"
		if w < 38 {
			hint = "Type to search"
		}
		prompt := "/"
		switch s.tab {
		case providersTab:
			hint = "Find a provider or model"
			prompt = ""
		case themesTab:
			hint = "Choose a session theme"
			prompt = ""
		}
		switch {
		case s.query == "":
			prompt = strings.TrimSpace(prompt + " " + hint)
		case len(list) == 0:
			prompt = "No matches"
			if w >= 48 {
				prompt += fmt.Sprintf(" (%d typed)", len(s.query))
			}
		default:
			prompt += s.query + "_"
		}
		count := min(rows-9-headerExtra, 13, len(list))
		start := min(max(0, cursor-count/2), len(list)-count)
		n := 0
		if len(list) > 0 {
			n = cursor + 1
		}
		line(consolePair(prompt, fmt.Sprintf("%d / %d", n, len(list)), w), accent)
		for i := start; i < start+count; i++ {
			r := list[i]
			prefix, style := "  ", ""
			if i == cursor {
				prefix, style = "> ", focus
			}
			label := r.label
			if s.tab == themesTab && r.name == current {
				label += " *"
			}
			text := prefix + label
			if w >= 48 {
				text = fmt.Sprintf("%s%-18s %s", prefix, label, r.hint)
			}
			if style != "" {
				text += strings.Repeat(" ", max(0, w-len(text)))
			}
			line(text, style)
		}
		if count == 0 {
			line("Backspace or Ctrl+U to clear", "")
		}
		line(strings.Repeat("-", w), "")
		note := "Enter opens help"
		switch {
		case s.tab == themesTab && s.noColor:
			note = "Color forced off"
		case s.tab == themesTab:
			note = "Enter applies; * active"
		case s.tab == providersTab && s.providerScope != "":
			note = "Snapshot: " + s.providerScope
		case s.tab == providersTab:
			note = "No settings read"
		}
		if len(list) == 0 && s.tab == commandsTab {
			line("Try: setup, rules-only, help", "")
		} else if w < 48 && len(list) > 0 {
			line(list[cursor].hint, "")
		} else {
			line("", "")
		}
		line(note, "")
		if w >= 60 {
			line("Up/Down select    Tab switch    ? keys    Esc back    Ctrl+C", accent)
		} else {
			line("Tab switch   ? keys   Ctrl+C", accent)
		}
	}
	out.WriteString("\x1b[J")
	return out.String()
}
