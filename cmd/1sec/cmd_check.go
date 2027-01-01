package main

// ---------------------------------------------------------------------------
// cmd_check.go — pre-flight diagnostics
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

func cmdCheck(args []string) {
	if cryptoCheck(args) || checkThing(args) {
		return
	}
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	format := fs.String("format", "table", "Output format: table, json; csv, html and sarif with some checks")
	jsonOut := fs.Bool("json", false, "Output results as JSON")
	updates := fs.Bool("updates", false, "Check GitHub for a newer published release")
	profileFlag := fs.String("profile", "", "Named profile to use")
	hostSettings := fs.Bool("host", false, "Check the security settings of this computer (changes nothing)")
	accountList := fs.Bool("accounts", false, "List the accounts to review (changes nothing)")
	staff := fs.String("staff", "", "With --accounts: a CSV list of persons and their accounts")
	passwords := fs.String("passwords", "", "Look up a file of password hashes in the list of leaked passwords")
	var fileOpts fileCheckOptions
	fs.StringVar(&fileOpts.files, "files", "", "Check the deployment files in this folder or file (- reads the input)")
	fs.StringVar(&fileOpts.newOnly, "new-only", "", "With --files, --cluster or --github: show only what this saved JSON result does not have")
	fs.StringVar(&fileOpts.failOn, "fail-on", filecheck.Low, "With --files, --cluster or --github: lowest severity that gives exit code 1")
	fs.StringVar(&fileOpts.output, "output", "", "With --files, --cluster or --github: write the result to this file")
	fs.BoolVar(&fileOpts.strict, "strict", false, "With --files, --cluster or --github: exit code 2 when something is unknown or was not read")
	cluster := fs.Bool("cluster", false, "Check the running Kubernetes cluster, read only")
	fs.StringVar(&fileOpts.cluster.Kubeconfig, "kubeconfig", "", "With --cluster: this kubeconfig file")
	fs.StringVar(&fileOpts.cluster.Context, "context", "", "With --cluster: this context of the kubeconfig")
	github := fs.String("github", "", "Check the settings of this GitHub repository (owner/name), read only")
	fs.StringVar(&fileOpts.github.API, "github-api", "", "With --github: API address of a GitHub Enterprise server, such as https://github.example.com/api/v3")
	aws := fs.Bool("aws", false, "Show the last AWS result of the running engine (source aws_posture)")
	aiTools := fs.Bool("ai-tools", false, "List the AI assistants, MCP servers and risky settings on this computer (changes nothing)")
	aiProject := fs.String("project", "", "With --ai-tools: also read the settings in this project folder")
	aiUsers := fs.Bool("all-users", false, "With --ai-tools: also read the settings of other users (root or administrator)")
	parseFlags(fs, args)
	if *jsonOut {
		*format = "json"
	}
	given := flagsGiven(fs)
	if !*cluster && (given["kubeconfig"] || given["context"]) {
		fileCheckError("--kubeconfig and --context need --cluster")
	}
	if given["github-api"] && !given["github"] {
		fileCheckError("--github-api needs --github")
	}
	if given["files"] || *cluster || given["github"] {
		if *aws || given["files"] && *cluster || given["github"] && (given["files"] || *cluster) || given["host"] || given["updates"] || *aiTools || *accountList || given["passwords"] {
			fileCheckError("use only one of --files, --cluster, --github, --aws, --accounts, --passwords, --ai-tools, --host and --updates")
		}
		fileOpts.format = strings.ToLower(strings.TrimSpace(*format))
		if *cluster {
			cmdCheckCluster(fileOpts)
		}
		if given["github"] {
			fileOpts.github.Repository = *github
			cmdCheckGitHub(fileOpts)
		}
		if fileOpts.files == "" {
			fileCheckError("--files needs a folder, a file or -")
		}
		cmdCheckFiles(fileOpts)
	}
	if *aws {
		if given["host"] || given["updates"] || *aiTools || *accountList || given["passwords"] || given["new-only"] || given["fail-on"] || given["strict"] {
			fileCheckError("--aws takes only --format, --json, --output, --config and --profile")
		}
		cmdCheckAWS(resolveProfile(*profileFlag, envConfig(*configPath)), *format, fileOpts.output)
	}
	if given["new-only"] || given["fail-on"] || given["output"] || given["strict"] {
		fileCheckError("--new-only, --fail-on, --output and --strict need --files, --cluster or --github")
	}

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	outFmt := parseFormat(*format)

	if *staff != "" && !*accountList {
		errorf("--staff needs --accounts")
	}
	if *passwords != "" {
		if *updates || *hostSettings || *accountList || *aiTools {
			errorf("--passwords runs alone")
		}
		if !slices.Contains([]string{"table", "json"}, strings.ToLower(strings.TrimSpace(*format))) {
			errorf("--format of --passwords is table or json")
		}
		cmdCheckPasswords(*configPath, *passwords, outFmt)
		return
	}
	if *accountList {
		if *updates || *hostSettings || *aiTools {
			errorf("--accounts runs alone; use --host, --ai-tools and --updates without it")
		}
		if !slices.Contains([]string{"table", "json", "csv"}, strings.ToLower(strings.TrimSpace(*format))) {
			errorf("--format of --accounts is table, json or csv")
		}
		cmdCheckAccounts(*configPath, *staff, outFmt)
		return
	}
	if *aiTools {
		if *updates || *hostSettings || !slices.Contains([]string{"table", "json"}, strings.ToLower(strings.TrimSpace(*format))) {
			errorf("--ai-tools runs alone, with --format table or json")
		}
		cmdCheckAITools(outFmt, *aiProject, *aiUsers)
		return
	}
	if *aiProject != "" || *aiUsers {
		errorf("--project and --all-users need --ai-tools")
	}
	if *hostSettings {
		if *updates {
			errorf("--host checks this computer only; run --updates without it")
		}
		kind := strings.ToLower(strings.TrimSpace(*format))
		if !slices.Contains([]string{"table", "json", "csv", "html"}, kind) {
			errorf("--format of --host is table, json, csv or html")
		}
		cmdCheckHost(kind)
		return
	}

	type checkResult struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail,omitempty"`
	}

	results := make([]checkResult, 0)
	pass := func(name, detail string) { results = append(results, checkResult{name, "pass", detail}) }
	fail := func(name, detail string) { results = append(results, checkResult{name, "fail", detail}) }
	warn := func(name, detail string) { results = append(results, checkResult{name, "warn", detail}) }

	if *updates {
		if os.Getenv("ONESEC_NO_UPDATE") == "1" {
			warn("updates", "release lookup disabled by ONESEC_NO_UPDATE")
		} else if release, err := fetchLatestRelease(); err != nil {
			warn("updates", fmt.Sprintf("release lookup failed: %v", err))
		} else if isNewer(release.TagName, version) {
			warn("updates", fmt.Sprintf("release %q is available. Run 1sec update to see how to install it", release.TagName))
		} else {
			pass("updates", fmt.Sprintf("latest published release is %q", release.TagName))
		}
	}

	cfg, err := core.LoadConfig(*configPath)
	if err != nil {
		fail("config", fmt.Sprintf("failed to load %s: %v", *configPath, err))
	} else {
		pass("config", fmt.Sprintf("loaded %s", *configPath))

		// Run structural validation
		warnings, validationErrs := validateCLIConfig(cfg)
		for _, w := range warnings {
			warn("config_validate", w)
		}
		for _, e := range validationErrs {
			fail("config_validate", e)
		}
		if len(validationErrs) == 0 {
			for _, issue := range optionalFileIssues(cfg) {
				fail("optional_files", issue)
			}
		}
		if len(validationErrs) == 0 && len(warnings) == 0 {
			pass("config_validate", "all config values are valid")
		}
	}

	if cfg != nil {
		apiFree, busFree, running := enginePorts(cfg, apiBase(*configPath, "", 0))
		if running {
			pass("api_port", fmt.Sprintf("1-SEC is running on port %d", cfg.Server.Port))
		} else if !apiFree {
			fail("api_port", fmt.Sprintf("port %d is already in use by another program", cfg.Server.Port))
		} else {
			pass("api_port", fmt.Sprintf("port %d is available", cfg.Server.Port))
		}

		if cfg.Bus.Embedded {
			if !busFree && running {
				pass("nats_port", fmt.Sprintf("the running 1-SEC uses port %d", cfg.Bus.Port))
			} else if !busFree {
				fail("nats_port", fmt.Sprintf("port %d is already in use by another program", cfg.Bus.Port))
			} else {
				pass("nats_port", fmt.Sprintf("port %d is available", cfg.Bus.Port))
			}
		} else {
			pass("nats_port", "external NATS — skipped port check")
		}

		dataDir := cfg.Bus.DataDir
		if err := os.MkdirAll(dataDir, 0755); err != nil {
			fail("data_dir", fmt.Sprintf("cannot create %s: %v", dataDir, err))
		} else {
			testFile := dataDir + "/.1sec-check"
			if err := os.WriteFile(testFile, []byte("ok"), 0644); err != nil {
				fail("data_dir", fmt.Sprintf("cannot write to %s: %v", dataDir, err))
			} else {
				os.Remove(testFile)
				pass("data_dir", fmt.Sprintf("%s is writable", dataDir))
			}
		}

		settings := cfg.GetModuleSettings(aiengine.ModuleName)
		advisoryCheck, advisorySummary, advisoryErr := classifyAdvisoryPreflight(settings)
		if !cfg.IsModuleEnabled(aiengine.ModuleName) {
			pass("ai_keys", "AI engine disabled - key check skipped")
		} else if advisoryErr != nil {
			fail(advisoryCheck, advisoryErr.Error())
		} else {
			pass(advisoryCheck, advisorySummary)
		}

		if cfg.Server.Port == cfg.Bus.Port {
			fail("port_conflict", fmt.Sprintf("API port (%d) and NATS port (%d) are the same", cfg.Server.Port, cfg.Bus.Port))
		} else {
			pass("port_conflict", "API and NATS ports are distinct")
		}

		if cfg.Syslog.Enabled {
			if cfg.Syslog.Port == cfg.Server.Port || cfg.Syslog.Port == cfg.Bus.Port {
				fail("syslog_port", fmt.Sprintf("syslog port %d conflicts with another service", cfg.Syslog.Port))
			} else {
				pass("syslog_port", fmt.Sprintf("syslog port %d does not conflict", cfg.Syslog.Port))
			}
		}

		if cfg.RustEngine.Enabled {
			binary := cfg.RustEngine.Binary
			if binary == "" {
				binary = "1sec-engine"
			}
			if _, err := exec.LookPath(binary); err != nil {
				found := false
				for _, candidate := range []string{
					binary,
					"./1sec-engine",
					"./rust/1sec-engine/target/release/1sec-engine",
				} {
					if _, err := os.Stat(candidate); err == nil {
						found = true
						pass("rust_engine", fmt.Sprintf("binary found at %s", candidate))
						break
					}
				}
				if !found {
					warn("rust_engine", fmt.Sprintf("binary %q not found — build with: cd rust/1sec-engine && cargo build --release", binary))
				}
			} else {
				pass("rust_engine", fmt.Sprintf("binary %q found in PATH", binary))
			}
		} else {
			pass("rust_engine", "disabled — binary check skipped")
		}
	}

	// Output
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(map[string]interface{}{
			"checks": results,
			"total":  len(results),
		}, "", "  ")
		fmt.Println(string(data))
		for _, r := range results {
			if r.Status == "fail" {
				os.Exit(1)
			}
		}
		return
	}

	fmt.Printf("%s Pre-flight Diagnostics\n\n", bold("🔍"))

	tbl := NewTable(os.Stdout, "CHECK", "STATUS", "DETAIL")
	failures := 0
	warnings := 0
	for _, r := range results {
		var statusStr string
		switch r.Status {
		case "pass":
			statusStr = green("PASS")
		case "fail":
			statusStr = red("FAIL")
			failures++
		case "warn":
			statusStr = yellow("WARN")
			warnings++
		}
		tbl.AddRow(r.Name, statusStr, r.Detail)
	}
	tbl.Render()
	fmt.Println()

	if failures > 0 {
		fmt.Fprintf(os.Stderr, "%s %d check(s) failed. Fix issues before running '1sec up'.\n", red("✗"), failures)
		os.Exit(1)
	}
	if warnings > 0 {
		fmt.Printf("%s All checks passed with %d warning(s).\n", yellow("!"), warnings)
	} else {
		fmt.Printf("%s All checks passed. Ready to run '1sec up'.\n", green("✓"))
	}
}

// enginePorts says if the two ports are free, and if a running engine uses the first.
func enginePorts(cfg *core.Config, base string) (apiFree, busFree, running bool) {
	free := func(host string, port int) bool {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			_ = ln.Close()
		}
		return err == nil
	}
	apiFree = free(strings.Trim(cfg.Server.Host, "[]"), cfg.Server.Port)
	return apiFree, free("127.0.0.1", cfg.Bus.Port), !apiFree && engineAnswers(base)
}

// engineAnswers says if the program at this address is a 1-SEC engine.
func engineAnswers(base string) bool {
	body, _ := apiGet(base+"/health", "", 2*time.Second) // an unhealthy one answers with an error status
	var health struct {
		Modules *int `json:"modules_expected"`
	}
	return json.Unmarshal(body, &health) == nil && health.Modules != nil
}
