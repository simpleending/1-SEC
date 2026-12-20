package main

// ---------------------------------------------------------------------------
// cmd_setup_key.go — shortcut commands for key management
//
// Usage:
//   1sec config set-key <gemini-api-key>          # set single AI key
//   1sec config set-key --env                     # import from GEMINI_API_KEY env vars
//   1sec config set-key --show                    # show current key status (masked)
// ---------------------------------------------------------------------------

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

func cmdConfigSetKey(args []string) {
	fs := flag.NewFlagSet("config-set-key", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	fromEnv := fs.Bool("env", false, "Import one Gemini key from the environment")
	show := fs.Bool("show", false, "Show current AI key status (masked)")
	profileFlag := fs.String("profile", "", "Named profile to use")
	fs.Parse(args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	if *show {
		showKeyStatus(*configPath)
		return
	}

	if *fromEnv {
		importKeysFromEnv(*configPath)
		return
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		fmt.Fprintf(os.Stderr, "%s\n\n", bold("1sec config set-key"))
		fmt.Fprintf(os.Stderr, "Store one dedicated Gemini key. This does not enable external analysis.\n\n")
		fmt.Fprintf(os.Stderr, "%s\n\n", bold("USAGE"))
		fmt.Fprintf(os.Stderr, "  1sec config set-key <key>              Set a single key\n")
		fmt.Fprintf(os.Stderr, "  1sec config set-key --env              Import one GEMINI_API_KEY\n")
		fmt.Fprintf(os.Stderr, "  1sec config set-key --show             Show current key status\n\n")
		fmt.Fprintf(os.Stderr, "%s\n\n", bold("GET A KEY"))
		fmt.Fprintf(os.Stderr, "  %s\n\n", cyan("https://aistudio.google.com/apikey"))
		os.Exit(1)
	}

	if len(remaining) != 1 {
		errorf("legacy Gemini accepts one dedicated project credential, not a rotating key list")
	}
	saveLegacyGeminiKey(*configPath, strings.TrimSpace(remaining[0]))
}

func showKeyStatus(configPath string) {
	cfg, err := core.LoadConfig(configPath)
	if err != nil {
		errorf("could not load config; check the format and read permissions")
	}

	settings := cfg.GetModuleSettings("ai_analysis_engine")
	var keys []string

	if single, ok := settings["gemini_api_key"].(string); ok && single != "" {
		keys = append(keys, single)
	}
	if list, ok := settings["gemini_api_keys"].([]interface{}); ok {
		for _, k := range list {
			if s, ok := k.(string); ok && s != "" {
				keys = append(keys, s)
			}
		}
	}

	// Also check env
	envKeys := map[string]string{}
	for _, env := range []string{"GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GEMINI_API_KEY_4"} {
		if v := os.Getenv(env); v != "" {
			envKeys[env] = v
		}
	}

	fmt.Printf("%s AI Key Status\n\n", bold("🔑"))

	if len(keys) == 0 && len(envKeys) == 0 {
		fmt.Printf("  %s No Gemini API keys configured\n\n", yellow("!"))
		fmt.Printf("  %s\n", bold("To add a key:"))
		fmt.Printf("    1sec config set-key <your-key>\n")
		fmt.Printf("    %s or %s\n\n", dim(""), dim("export GEMINI_API_KEY=<your-key>"))
		fmt.Printf("  %s %s\n\n", dim("Google AI Studio:"), cyan("https://aistudio.google.com/apikey"))
	}

	if len(keys) > 0 {
		fmt.Printf("  %s Config file (%s):\n", bold("▸"), configPath)
		for i, k := range keys {
			fmt.Printf("    Key %d: %s\n", i+1, maskKey(k))
		}
		fmt.Println()
	}

	if len(envKeys) > 0 {
		fmt.Printf("  %s Environment variables:\n", bold("▸"))
		for env, v := range envKeys {
			fmt.Printf("    %s = %s\n", env, maskKey(v))
		}
		fmt.Println()
	}

	enabled := cfg.IsModuleEnabled("ai_analysis_engine")
	if !enabled {
		fmt.Printf("  AI engine: %s\n", dim("disabled; rule-based protection remains active"))
		return
	}
	fmt.Printf("  AI engine: %s\n\n", green("enabled"))
	_, notice, err := classifyAdvisoryPreflight(settings)
	if err != nil {
		fmt.Println(err)
	} else {
		fmt.Println(notice)
	}
}

func importKeysFromEnv(configPath string) {
	var key string
	for _, env := range []string{"GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GEMINI_API_KEY_4"} {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			continue
		}
		if key != "" && v != key {
			errorf("multiple Gemini environment keys found; keep one dedicated project credential before importing")
		}
		key = v
	}
	if key == "" {
		errorf("no GEMINI_API_KEY environment credential found")
	}
	saveLegacyGeminiKey(configPath, key)
}

func saveLegacyGeminiKey(configPath, key string) {
	if len(key) < 24 {
		errorf("Gemini key looks too short; check the value in your secret manager")
	}
	if err := writeAIKeyToConfig(configPath, key); err != nil {
		errorf("could not save the Gemini key; check the config format and write permissions")
	}
	fmt.Fprintf(os.Stdout, "%s Dedicated Gemini key saved. Saving a key does not enable external advice. Review data sharing before setting legacy_gemini: true.\n", green("✓"))
}

func maskKey(key string) string {
	if len(key) <= 8 {
		return strings.Repeat("*", len(key))
	}
	return key[:4] + strings.Repeat("*", len(key)-8) + key[len(key)-4:]
}
