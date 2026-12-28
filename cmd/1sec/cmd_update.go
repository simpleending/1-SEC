package main

// ---------------------------------------------------------------------------
// cmd_update.go — is there a newer release, and how to install it
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Launch is separate from opt-in notices on other terminal commands.
// Legacy preferences with reminders off remain opted out.
type updateMemory struct {
	Launch  bool      `json:"launch"`
	Remind  bool      `json:"remind"`
	Latest  string    `json:"latest,omitempty"`
	Checked time.Time `json:"checked,omitzero"`
	Shown   time.Time `json:"shown,omitzero"`
}

var releaseTag = regexp.MustCompile(`^v?\d{1,4}\.\d{1,4}\.\d{1,4}$`)

func updateMemoryPath() (string, error) {
	if path := os.Getenv("ONESEC_UPDATE_FILE"); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "1sec", "updates.json"), nil
}

func readUpdateMemory() (m updateMemory) {
	path, err := updateMemoryPath()
	if err != nil {
		return m
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return updateMemory{Launch: true}
	}
	if err != nil {
		return m
	}
	defer file.Close()
	if json.NewDecoder(io.LimitReader(file, 4096)).Decode(&m) != nil || m.Latest != "" && !releaseTag.MatchString(m.Latest) {
		return updateMemory{}
	}
	return m
}

func (m updateMemory) save() error {
	path, err := updateMemoryPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return core.WritePrivateFile(path, append(data, '\n'))
}

func lookupsOff() bool { return os.Getenv("ONESEC_NO_UPDATE") == "1" }

// lookUp asks GitHub for the newest release and remembers the answer.
func (m *updateMemory) lookUp(limit time.Duration, now time.Time) error {
	m.Checked = now // also after a failure, so that a computer without internet does not wait each time
	release, err := latestReleaseWithin(limit)
	if err != nil {
		return err
	}
	m.Latest = "v" + strings.TrimPrefix(release.TagName, "v")
	return nil
}

func installCommand(goos, tag string) (command, note string) {
	if goos == goruntime.GOOS && currentUpdateTarget() != manualSteps {
		return "1sec update", "Stop 1-SEC and run this in a terminal as the installation owner.\nAccept with Up or Down and Enter. Cosign is required."
	}
	binary := "1sec"
	if goos == "windows" {
		binary += ".exe"
	}
	return "https://github.com/" + githubRepo + "/releases/tag/" + tag, "Stop 1-SEC first. Verify the matching signed archive.\nReplace " + binary + " and its sidecar together if bundled.\nKeep settings and alerts. Use the original manager for packages."
}

// renderUpdateCard draws the notice. It is plain ASCII, so that no terminal or
// log viewer breaks it. A narrow or unknown terminal gets the text alone.
func renderUpdateCard(current, latest, goos string, columns int, colored bool) string {
	art := [...]string{
		`        /\         _   _  ____   ____    _   _____ _____ `,
		`       /  \       | | | ||  _ \ |  _ \  / \ |_   _| ____|`,
		`      / /\ \      | | | || |_) || | | |/ _ \  | | |  _|  `,
		`     /_/||\_\     | |_| ||  __/ | |_| / ___ \ | | | |___ `,
		`        ||         \___/ |_|    |____/_/   \_\|_| |_____|`,
		`        ||`,
	}
	bare := func(tag string) string { return strings.TrimPrefix(tag, "v") }
	var b strings.Builder
	b.WriteByte('\n')
	if columns > len(art[0]) {
		for i, line := range art {
			code := "1;36"
			if i >= 4 {
				code = "38;5;202"
			}
			b.WriteString(bannerInk(colored, code, strings.TrimRight(line, " ")) + "\n")
		}
		b.WriteByte('\n')
	}
	command, note := installCommand(goos, latest)
	fmt.Fprintf(&b, "  %s  You have %s.\n\n", bannerInk(colored, "1", "1-SEC "+bare(latest)+" is available."), bare(current))
	if command == "1sec update" {
		fmt.Fprintf(&b, "  What is new:  https://github.com/%s/releases/tag/%s\n", githubRepo, latest)
	}
	fmt.Fprintf(&b, "  Get it:       %s\n", bannerInk(colored, "1", command))
	fmt.Fprintf(&b, "  %s\n", strings.ReplaceAll(note, "\n", "\n  "))
	b.WriteString("  Afterwards, 1sec up --dry-run checks your settings before you restart.\n\n")
	return b.String()
}

func cmdUpdate(args []string) {
	var offer func(string) error
	if len(args) == 0 && updateTerminal() {
		offer = offerUpdate
	}
	if err := runUpdateWithOffer(args, os.Stdout, time.Now(), offer); err != nil {
		errorf("%v", err)
	}
}

func runUpdate(args []string, out io.Writer, now time.Time) error {
	return runUpdateWithOffer(args, out, now, nil)
}

func runUpdateWithOffer(args []string, out io.Writer, now time.Time, offer func(string) error) error {
	const usage = "use 1sec update, 1sec update --remind on|off or 1sec update --json"
	asJSON, remind := false, ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json" || args[i] == "--format=json":
			asJSON = true
		case args[i] == "--format" && i+1 < len(args) && args[i+1] == "json":
			asJSON = true
			i++
		case args[i] == "--remind" && i+1 < len(args):
			remind = args[i+1]
			if remind == "" {
				return errors.New(usage)
			}
			i++
		case strings.HasPrefix(args[i], "--remind="):
			remind = strings.TrimPrefix(args[i], "--remind=")
			if remind == "" {
				return errors.New(usage)
			}
		default:
			return fmt.Errorf("%q is unknown; %s", args[i], usage)
		}
	}
	if asJSON && remind != "" {
		return errors.New(usage)
	}
	memory := readUpdateMemory()
	if remind != "" {
		if remind != "on" && remind != "off" {
			return errors.New(usage)
		}
		memory.Remind = remind == "on"
		memory.Launch = memory.Remind
		if err := memory.save(); err != nil {
			return fmt.Errorf("saving the reminder: %w", err)
		}
		if memory.Remind {
			fmt.Fprintln(out, "Reminders are on. Once a day, a 1sec command in your terminal asks GitHub for the newest release.")
			if lookupsOff() {
				fmt.Fprintln(out, "ONESEC_NO_UPDATE=1 is set, so nothing is asked until you remove it.")
			}
		} else {
			fmt.Fprintln(out, "Reminders are off. GitHub is asked only when you run 1sec update.")
		}
		return nil
	}
	if lookupsOff() {
		return errors.New("release lookups are turned off by ONESEC_NO_UPDATE=1")
	}
	if err := memory.lookUp(5*time.Second, now); err != nil {
		return fmt.Errorf("asking GitHub for the newest release: %w", err)
	}
	newer := isNewer(memory.Latest, version)
	if asJSON {
		command, _ := installCommand(goruntime.GOOS, memory.Latest)
		return json.NewEncoder(out).Encode(map[string]any{
			"current": version, "latest": strings.TrimPrefix(memory.Latest, "v"), "update_available": newer, "install": command,
		})
	}
	memory.Shown = now
	_ = memory.save() // An explicit check still works without a writable cache.
	if !newer {
		fmt.Fprintf(out, "You have %s. The newest release is %s.\n", version, strings.TrimPrefix(memory.Latest, "v"))
		if !memory.Remind {
			fmt.Fprintln(out, "To be told about the next one: 1sec update --remind on")
		}
		return nil
	}
	if offer != nil && len(args) == 0 {
		return offer(memory.Latest)
	}
	columns, colored := bannerPresentation(out)
	fmt.Fprint(out, renderUpdateCard(version, memory.Latest, goruntime.GOOS, columns, colored))
	return nil
}

// noticeCommands are used by people at a terminal and print a page of text.
var noticeCommands = []string{"up", "status", "doctor", "version", "check", "modules"}

// updateNotice returns the card when a newer release is known, once a day. It
// asks GitHub only if this user turned reminders on.
func updateNotice(command string, args []string, now time.Time, columns int, colored bool) string {
	if command == "modules" && len(args) > 0 && args[0] == "evidence" {
		return ""
	}
	if lookupsOff() || !slices.Contains(noticeCommands, command) {
		return ""
	}
	for _, arg := range args {
		if command == "status" {
			name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if name == "inputs-stdin" || name == "inputs" || name == "expect-input" || name == "by-module" {
				return ""
			}
		}
		if arg == "-q" || strings.HasPrefix(arg, "--quiet") || strings.HasPrefix(arg, "--json") || strings.HasPrefix(arg, "--format") {
			return ""
		}
	}
	memory := readUpdateMemory()
	old := memory
	if since := now.Sub(memory.Checked); memory.Remind && (since > 24*time.Hour || since < -time.Hour) {
		_ = memory.lookUp(2*time.Second, now)
	}
	card := ""
	if since := now.Sub(memory.Shown); (memory.Launch || memory.Remind) && memory.Latest != "" && isNewer(memory.Latest, version) && (since > 24*time.Hour || since < -time.Hour) {
		card = renderUpdateCard(version, memory.Latest, goruntime.GOOS, columns, colored)
		memory.Shown = now
	}
	if memory != old && memory.save() != nil && !old.Checked.IsZero() {
		return "" // it could not remember that it was shown, and would repeat itself
	}
	return card
}

func showUpdateNotice(command string, args []string) {
	if !isTTY(os.Stderr) || !isTTY(os.Stdout) {
		return
	}
	columns, colored := bannerPresentation(os.Stderr)
	fmt.Fprint(os.Stderr, updateNotice(command, args, time.Now(), columns, colored))
}
