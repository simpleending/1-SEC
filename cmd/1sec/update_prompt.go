package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
)

func updateTerminal() bool {
	return os.Getenv("TERM") != "dumb" && os.Getenv("CI") == "" &&
		isatty.IsTerminal(os.Stdin.Fd()) && isatty.IsTerminal(os.Stdout.Fd()) && isatty.IsTerminal(os.Stderr.Fd())
}

// Only a bare, interactive invocation gets an automatic lookup. Cached tags
// can inform a notice, but cannot authorize an installation.
func launchUpdate(tty bool, now time.Time, offer func(string) error) error {
	if !tty || lookupsOff() {
		return nil
	}
	m := readUpdateMemory()
	if !m.Launch && !m.Remind {
		return nil
	}
	if elapsed := now.Sub(m.Checked); elapsed >= -time.Hour && elapsed < 24*time.Hour {
		return nil
	}
	err := m.lookUp(2*time.Second, now)
	newer := err == nil && isNewer(m.Latest, version)
	if newer {
		m.Shown = now
	}
	if m.save() != nil || !newer {
		return nil
	}
	return offer(m.Latest)
}

type updatePrompt struct {
	tag                                string
	automatic, yes, visible, confirmed bool
	archive                            bool
}

func (p *updatePrompt) frame(cols, rows int) string {
	w := min(76, cols-1)
	lines := []string{"1-SEC " + version + " -> " + p.tag}
	question := "This copy needs its original installer or package. Show manual update steps?"
	if p.automatic {
		question = "Download and install? The CLI runs --version and exits. Requires Cosign and a stopped engine."
		if p.archive {
			question += " Also downloads the current version to verify this copy."
		}
	}
	if w >= 31 {
		body := consoleWrap(question, w)
		roomy := len(body)+7 <= rows
		if roomy {
			lines = append(lines, "")
		}
		lines = append(lines, body...)
		if roomy {
			lines = append(lines, "")
		}
		yes, no := "  Yes", "> No"
		if p.yes {
			yes, no = "> Yes", "  No"
		}
		lines = append(lines, yes, no)
		if roomy {
			lines = append(lines, "")
		}
		lines = append(lines, "Up/Down  Enter  Esc to skip")
	}
	p.visible = w >= 31 && len(lines[0]) <= w && len(lines) <= rows
	if !p.visible {
		p.yes = false
		return "\x1b[H" + consoleFit("Resize or Esc to skip", w) + "\x1b[J"
	}
	return "\x1b[H" + strings.Join(lines, "\x1b[K\r\n") + "\x1b[J"
}
func (p *updatePrompt) key(ctx context.Context, k string) bool {
	if ctx.Err() != nil {
		return true
	}
	switch k {
	case "quit", "escape", "q", "n", "N":
		return true
	case "up", "down":
		if p.visible {
			p.yes = !p.yes
		}
	case "enter":
		p.confirmed = p.visible && p.yes
		return true
	}
	return false
}

func offerUpdate(tag string) error {
	if lookupsOff() || !releaseTag.MatchString(tag) || !isNewer(tag, version) {
		return errors.New("no eligible update")
	}
	target := currentUpdateTarget()
	p := updatePrompt{tag: tag, automatic: target != manualSteps, archive: target == standaloneUser}
	err := runInteractiveConsole(p.frame, p.key)
	return p.finish(err, os.Stdout, func(v string) error { return installUpdate(v, target) })
}

func (p updatePrompt) finish(err error, out io.Writer, install func(string) error) error {
	tag := p.tag
	if err != nil && !errors.Is(err, errConsoleTTY) {
		return err
	}
	if err == nil && !p.confirmed {
		fmt.Fprintf(out, "Skipped %s. Run 1sec update to check again.\n", tag)
		return nil
	}
	if err == nil && p.confirmed && p.automatic {
		return install(tag)
	}
	columns, colored := bannerPresentation(out)
	fmt.Fprint(out, renderUpdateCard(version, tag, runtime.GOOS, columns, colored))
	return nil
}

func updatedVersion(out []byte, tag string) bool {
	parts := strings.Fields(string(out))
	return len(parts) >= 2 && parts[0] == "1sec" && parts[1] == tag
}
