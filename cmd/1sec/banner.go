package main

// ---------------------------------------------------------------------------
// banner.go — ASCII art banner and version/usage printing
// ---------------------------------------------------------------------------

import (
	"fmt"
	"io"
	"os"
	goruntime "runtime"
	"runtime/debug"
	"strings"
)

const (
	bannerIndent = "    "
	bannerInner  = 58
	bannerWidth  = len(bannerIndent) + bannerInner + 2
)

// These glyphs are deliberately printable ASCII: no ambiguous-width Unicode
// box drawing or full block characters. The right rail shares one width.
var bannerWordmark = [...]string{
	"     ##        #####  #####   ####",
	"    ###        #      #      #",
	"     ##  ----- #####  ####   #",
	"     ##            #  #      #",
	"    ####       #####  #####   ####",
}

func bannerInk(enabled bool, code, text string) string {
	if !enabled || code == "" || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func bannerPresentation(w io.Writer) (columns int, colored bool) {
	file, ok := w.(*os.File)
	if !ok || !isTTY(file) {
		return 0, false
	}
	// The terminal size helper is read-only. If width is unknown, use the
	// stable printable banner rather than guessing at a narrow viewport.
	columns, _ = consoleDimensions()
	return columns, colorEnabled()
}

func bannerText() string {
	columns, colored := bannerPresentation(os.Stderr)
	return renderTerminalBanner(columns, colored)
}

func renderBanner(columns int, colored bool) string {
	if columns > 0 && columns <= bannerWidth {
		// Leave one cell spare at the wrap boundary. Narrow or redirected
		// clients never need color to identify the product.
		head := "\n" + consoleFit("1-SEC", columns-1) + "\n"
		if columns > len("CYBER DEFENSE PLATFORM") {
			head += "CYBER DEFENSE PLATFORM\n"
		}
		return head
	}
	var out strings.Builder
	out.WriteByte('\n')
	edge := bannerIndent + bannerInk(colored, "36", "+"+strings.Repeat("-", bannerInner)+"+") + "\n"
	out.WriteString(edge)
	row := func(text, code string) {
		out.WriteString(bannerIndent)
		out.WriteString(bannerInk(colored, "36", "|"))
		out.WriteString(bannerInk(colored, code, text))
		out.WriteString(strings.Repeat(" ", bannerInner-len(text)))
		out.WriteString(bannerInk(colored, "36", "|"))
		out.WriteByte('\n')
	}
	row("", "")
	// Keep redirected and unknown-width help bytes stable for scripts.
	for _, text := range bannerWordmark {
		row(text, "1")
	}
	row("", "")
	row("    ALL-IN-ONE CYBER DEFENSE PLATFORM", "1")
	row(strings.Repeat(" ", bannerInner-len("Go + Rust")-4)+"Go + Rust", "")
	row("", "")
	out.WriteString(edge)
	return out.String()
}

// Reserve the Optic wordmark for a verified wide terminal. Unknown and
// narrow outputs use the stable fallback without guessing the width.
func renderTerminalBanner(columns int, colored bool) string {
	if columns <= bannerWidth {
		return renderBanner(columns, colored)
	}
	// The two lenses and amber signal follow the site's Optic mark.
	// Keep color out of width calculations, including the last column.
	lens := [...]string{
		`   .------. .------.   `,
		`  / .----. V .----. \  `,
		` | (  <>  ) (  <>  ) | `,
		`  \ '----' ^ '----' /  `,
		`   '-----.\|/.-----'   `,
		`           V           `,
	}
	typeface := [...]string{
		`  __          ____  _____  ____`,
		` /_ |        / ___|| ____|/ ___|`,
		`  | |  ____  \___ \|  _| | |`,
		`  | | |____|  ___) | |___| |___`,
		`  |_|        |____/|_____|\____|`,
		`  1-SEC  /  CYBER DEFENSE`,
	}
	var b strings.Builder
	b.WriteByte('\n')
	for i, glyph := range lens {
		accent, ink := "1;36", "1"
		if i == len(lens)-1 {
			accent, ink = "38;5;202", "90"
		}
		b.WriteString("  " + bannerInk(colored, accent, glyph) + "   " + bannerInk(colored, ink, typeface[i]) + "\n")
	}
	return b.String()

}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "1sec v%s", version)
	if commit != "dev" {
		fmt.Fprintf(w, " (%s)", commit[:min(7, len(commit))])
	}
	if buildDate != "unknown" {
		fmt.Fprintf(w, " built %s", buildDate)
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		fmt.Fprintf(w, " %s", bi.GoVersion)
	}
	fmt.Fprintf(w, " %s/%s", goruntime.GOOS, goruntime.GOARCH)
	fmt.Fprintln(w)
}

type commandSummary struct{ name, description string }

var commandCatalog = []commandSummary{
	{"up", "Start protecting this computer"},
	{"stop", "Gracefully stop a running instance"},
	{"service", "Let the system start 1-SEC and keep it running"},
	{"status", "Show status of a running 1SEC instance"},
	{"alerts", "Fetch, acknowledge, resolve, or clear alerts"},
	{"scan", "Submit a payload for on-demand analysis"},
	{"modules", "List, inspect, enable, or disable defense modules"},
	{"config", "Show, validate, initialize, or set configuration"},
	{"check", "Run pre-flight diagnostics"},
	{"rules", "Check your own detection rules in Sigma format"},
	{"api", "List the routes of your application, check its OpenAPI file, or test it"},
	{"compliance", "Show evidence for PCI, HIPAA, SOC 2, NIST or ISO"},
	{"update", "See if a newer release is available"},
	{"uninstall", "Preview managed Linux or archive removal and keep user data"},
	{"logs", "Fetch recent logs from a running instance"},
	{"events", "Submit or inspect events on the bus"},
	{"ai", "Connect an AI model for a second opinion on chat messages"},
	{"ask", "Search alerts and events with a question in your own words"},
	{"export", "Export alerts (JSON, CSV, SARIF) or events from a compatible reader (JSON, CSV)"},
	{"profile", "Manage named configuration profiles"},
	{"dashboard", "Watch engine status and throughput, or use --once"},
	{"agent", "Print the guide for an AI assistant that looks after 1-SEC"},
	{"agents", "See and pause AI agents that ask 1-SEC before a tool call"},
	{"devices", "See the devices on your network and who talks to the controllers"},
	{"agent-hook", "Ask the engine before each tool call of an assistant"},
	{"mcp-gateway", "Put a gateway in front of an MCP server"},
	{"incidents", "See attack chains with all that belongs to them"},
	{"mcp", "Let an AI assistant read alerts and the engine state (MCP)"},
	{"protect", "Plan log collection and scoped gateway protection"},
	{"self-test", "Check module startup and a sample alert offline"},
	{"console", "Browse commands and themes offline"},
	{"init", "Generate a starter configuration file"},
	{"docker", "Manage the 1SEC Docker deployment"},
	{"exposure", "Read reported inventory and advisory coverage"},
	{"correlator", "Inspect the threat correlator state"},
	{"threats", "Query dynamic IP threat scoring"},
	{"rust", "Check Rust sidecar engine status"},
	{"enforce", "Manage automated threat response / enforcement"},
	{"isolate", "Cut this computer off the network for a limited time"},
	{"usb", "Block new USB storage on Linux, or allow it again"},
	{"restore", "Get files back from copies that the system or a backup has"},
	{"collect", "Start reference collectors (log tailers, GitHub)"},
	{"archive", "Manage cold archive (status, list, restore)"},
	{"audit-collector", "Run a dedicated HTTPS audit receiver"},
	{"setup", "Setup plan or a new rules-only config"},
	{"doctor", "Diagnostics plan or local health check"},
	{"completions", "Generate shell completion scripts"},
	{"version", "Print version and build info"},
	{"help", "Show help for a command"},
}

func printUsage(w io.Writer) {
	columns, colored := bannerPresentation(w)
	bold := func(text string) string { return bannerInk(colored, "1", text) }
	dim := func(text string) string { return bannerInk(colored, "90", text) }
	fmt.Fprint(w, renderTerminalBanner(columns, colored))
	fmt.Fprintf(w, "  %s\n\n", dim("v"+version))
	fmt.Fprintf(w, "%s\n\n", bold("USAGE"))
	fmt.Fprintf(w, "  1sec <command> [flags]\n\n")
	fmt.Fprintf(w, "%s\n\n", bold("COMMANDS"))
	for _, command := range commandCatalog {
		fmt.Fprintf(w, "  %-14s  %s\n", bold(command.name), command.description)
	}
	fmt.Fprintf(w, "\n%s\n\n", bold("GLOBAL FLAGS"))
	fmt.Fprintf(w, "  %-22s  %s\n", "--config <path>", "Config file path (default: configs/default.yaml, env: ONESEC_CONFIG)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--api-key <key>", "API key (env: ONESEC_API_KEY)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--format <fmt>", "Output format: table, json, csv, sarif (default: table)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--json", "Same as --format json, where a command has it")
	fmt.Fprintf(w, "  %-22s  %s\n", "--host <address>", "Address of the running engine (env: ONESEC_HOST)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--port <number>", "Port of the running engine (env: ONESEC_PORT)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--timeout <duration>", "How long to wait for the running engine (default: 5s)")
	fmt.Fprintf(w, "  %-22s  %s\n", "--version, -V", "Print version and exit")
	fmt.Fprintf(w, "  %-22s  %s\n", "--help, -h", "Show help")
	fmt.Fprintf(w, "\n%s\n\n", bold("ENVIRONMENT VARIABLES"))
	fmt.Fprintf(w, "  %-22s  %s\n", "ONESEC_CONFIG", "Default config file path")
	fmt.Fprintf(w, "  %-22s  %s\n", "ONESEC_HOST", "API host override")
	fmt.Fprintf(w, "  %-22s  %s\n", "ONESEC_PORT", "API port override")
	fmt.Fprintf(w, "  %-22s  %s\n", "ONESEC_API_KEY", "API key for authentication")
	fmt.Fprintf(w, "  %-22s  %s\n", "ONESEC_PROFILE", "Named profile to use")
	fmt.Fprintf(w, "\n%s\n\n", bold("EXAMPLES"))
	fmt.Fprintf(w, "  %s\n", dim("# Start with defaults"))
	fmt.Fprintf(w, "  1sec up\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Start only specific modules"))
	fmt.Fprintf(w, "  1sec up --modules injection_shield,auth_fortress,network_guardian\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Check a running instance"))
	fmt.Fprintf(w, "  1sec status --format json\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Fetch critical alerts as SARIF"))
	fmt.Fprintf(w, "  1sec alerts --severity CRITICAL --format sarif --output alerts.sarif\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Export alerts as CSV"))
	fmt.Fprintf(w, "  1sec export --type alerts --format csv --output report.csv\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Tail logs in real-time"))
	fmt.Fprintf(w, "  1sec logs --follow\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Use a named profile"))
	fmt.Fprintf(w, "  1sec status --profile prod\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Launch live dashboard"))
	fmt.Fprintf(w, "  1sec dashboard\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Search offline command help and switch themes"))
	fmt.Fprintf(w, "  1sec console\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Check enforcement status"))
	fmt.Fprintf(w, "  1sec enforce status\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Preview a preset without loading or changing config"))
	fmt.Fprintf(w, "  1sec enforce preset balanced --show\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Generate a dry-run draft at a new path (never overwrites)"))
	fmt.Fprintf(w, "  1sec enforce preset balanced --config ./balanced-dry-run.yaml\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Test what enforcement would do for a module"))
	fmt.Fprintf(w, "  1sec enforce test ransomware --severity CRITICAL\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Plan setup without touching settings"))
	fmt.Fprintf(w, "  1sec setup --plan\n\n")
	fmt.Fprintf(w, "  %s\n", dim("# Describe diagnostics without running them"))
	fmt.Fprintf(w, "  1sec doctor --plan\n\n")
	fmt.Fprintf(w, "Run %s for detailed help on any command.\n\n", bold("1sec help <command>"))
}
