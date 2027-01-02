package main

// ---------------------------------------------------------------------------
// helpers.go — TTY detection, color, error helpers, env-based config
// ---------------------------------------------------------------------------

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// ---------------------------------------------------------------------------
// TTY / color helpers
// ---------------------------------------------------------------------------

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func colorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTTY(os.Stderr)
}

func ansi(code, s string) string {
	if !colorEnabled() {
		return s
	}
	return code + s + "\033[0m"
}

func red(s string) string    { return ansi("\033[91m", s) }
func yellow(s string) string { return ansi("\033[93m", s) }
func green(s string) string  { return ansi("\033[32m", s) }
func cyan(s string) string   { return ansi("\033[36m", s) }
func dim(s string) string    { return ansi("\033[90m", s) }
func bold(s string) string   { return ansi("\033[1m", s) }

// ---------------------------------------------------------------------------
// Error / warn helpers (always to stderr)
// ---------------------------------------------------------------------------

func errorf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, red("error: ")+format+"\n", args...)
	beforeExit()
	os.Exit(1)
}

func warnf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, yellow("warn: ")+format+"\n", args...)
}

// ---------------------------------------------------------------------------
// Env-based configuration (Recommendation #7)
//
// Environment variables:
//   ONESEC_CONFIG  — default config file path
//   ONESEC_HOST    — API host override
//   ONESEC_PORT    — API port override
//   ONESEC_API_KEY — API key for authentication
//   ONESEC_PROFILE — named profile to load (see profiles)
// ---------------------------------------------------------------------------

// envConfig returns the config path, preferring flag > env > default.
func envConfig(flagVal string) string {
	file := namedConfig(flagVal)
	startCommand = "1sec up"
	if file != "configs/default.yaml" {
		startCommand = "1sec up --config " + quotedPath(file)
	}
	return file
}

// startCommand starts the engine with the settings this command was given.
// Plain "1sec up" would leave out the settings file of the person.
var startCommand = "1sec up"

// quotedPath writes a file name so that it can be copied into a terminal.
func quotedPath(path string) string {
	if strings.ContainsAny(path, " \t&;()'") {
		return `"` + path + `"`
	}
	return path
}

func namedConfig(flagVal string) string {
	if flagVal != "" && flagVal != "configs/default.yaml" {
		return flagVal
	}
	if e := os.Getenv("ONESEC_CONFIG"); e != "" {
		return e
	}
	return flagVal
}

// envHost returns the host, preferring flag > env.
func envHost(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv("ONESEC_HOST")
}

// envPort returns the port, preferring flag > env.
func envPort(flagVal int) int {
	if flagVal != 0 {
		return flagVal
	}
	if e := os.Getenv("ONESEC_PORT"); e != "" {
		if p, err := strconv.Atoi(e); err == nil {
			return p
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// API helpers — with auth and env support
// ---------------------------------------------------------------------------

func apiBase(configPath, hostOverride string, portOverride int) string {
	host := "127.0.0.1"
	port := 1780
	scheme := "http"

	cfg, err := core.LoadConfig(configPath)
	if err == nil && cfg != nil {
		if configured := strings.Trim(cfg.Server.Host, "[]"); configured != "" && configured != "0.0.0.0" && configured != "::" {
			host = configured
		}
		if cfg.Server.Port != 0 {
			port = cfg.Server.Port
		}
		if cfg.TLSEnabled() {
			scheme = "https"
		}
	}

	if hostOverride != "" {
		host = hostOverride
	}
	if portOverride != 0 {
		port = portOverride
	}

	return scheme + "://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// resolveAPIKey returns the API key from flag, env, or config (in that order).
func resolveAPIKey(flagKey, configPath string) string {
	if flagKey != "" {
		return flagKey
	}
	if envKey := os.Getenv("ONESEC_API_KEY"); envKey != "" {
		return envKey
	}
	cfg, err := core.LoadConfig(configPath)
	if err == nil && cfg != nil && len(cfg.Server.APIKeys) > 0 {
		return cfg.Server.APIKeys[0]
	}
	return ""
}

// ---------------------------------------------------------------------------
// Suggest — typo correction for unknown commands
// ---------------------------------------------------------------------------

func suggest(input string) string {
	cmds := []string{"up", "status", "alerts", "scan", "modules", "config",
		"check", "update", "stop", "docker", "init", "logs", "events", "completions", "compliance", "api",
		"version", "help", "export", "profile", "dashboard", "agent", "protect", "self-test", "service", "console", "correlator",
		"exposure", "rules", "threats", "rust", "enforce", "collect", "archive", "audit-collector", "setup", "doctor",
		"agents", "agent-hook", "mcp-gateway", "mcp", "incidents", "devices", "isolate", "restore", "ask", "usb", "ai"}
	input = strings.ToLower(input)
	if slices.Contains(cmds, input) {
		return input
	}
	if input == "upgrade" {
		return "update"
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, input) || strings.HasPrefix(input, c) {
			return c
		}
	}
	for _, c := range cmds {
		if oneSlip(c, input) {
			return c
		}
	}
	return ""
}

// oneSlip is true if one letter is wrong, missing or extra, or two neighbors
// are swapped.
func oneSlip(a, b string) bool {
	for a != "" && b != "" && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	for a != "" && b != "" && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	return len(a) <= 1 && len(b) <= 1 || len(a) == 2 && len(b) == 2 && a[0] == b[1] && a[1] == b[0]
}

// ---------------------------------------------------------------------------
// parseValue converts a string to the appropriate Go type.
// ---------------------------------------------------------------------------

func parseValue(s string) interface{} {
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	}
	// Only what reads back exactly the same is a number: 10.0.0.1, 45m and 007 are not.
	if i, err := strconv.Atoi(s); err == nil && strconv.Itoa(i) == s {
		return i
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && strings.Contains(s, ".") && strconv.FormatFloat(f, 'f', -1, 64) == s {
		return f
	}
	return s
}
