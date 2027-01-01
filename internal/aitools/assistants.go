package aitools

import (
	"cmp"
	"path/filepath"
)

// The paths come from the makers' own pages, read in January 2027.
const (
	claudeCode    = "Claude Code"
	claudeDesktop = "Claude Desktop"
	codex         = "Codex"
	cursor        = "Cursor"
	vscode        = "VS Code"
	copilot       = "GitHub Copilot CLI"
	gemini        = "Gemini CLI"
	windsurf      = "Windsurf / Devin Desktop"
)

// Names lists the assistants whose settings are known.
var Names = []string{claudeCode, claudeDesktop, codex, cursor, vscode, copilot, gemini, windsurf}

type source struct{ assistant, scope, path string }

func userFiles(env Env, home string, getenv func(string) string) []source {
	at := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
	app := at(".config") // where desktop programs keep their settings
	switch env.OS {
	case "windows":
		app = cmp.Or(getenv("APPDATA"), at("AppData", "Roaming"))
	case "darwin":
		app = at("Library", "Application Support")
	}
	devin := filepath.Join(cmp.Or(getenv("XDG_CONFIG_HOME"), at(".config")), "devin")
	if env.OS == "windows" {
		devin = filepath.Join(app, "devin")
	}
	claude := cmp.Or(getenv("CLAUDE_CONFIG_DIR"), at(".claude"))
	codexHome := cmp.Or(getenv("CODEX_HOME"), at(".codex"))
	code := filepath.Join(app, "Code", "User")

	files := []source{
		{claudeCode, "user", filepath.Join(claude, "settings.json")},
		{claudeCode, "user", at(".claude.json")},
		{claudeCode, "user", filepath.Join(claude, ".claude.json")},
		{claudeDesktop, "user", filepath.Join(app, "Claude", "claude_desktop_config.json")},
		{codex, "user", filepath.Join(codexHome, "config.toml")},
		{codex, "user", filepath.Join(codexHome, "hooks.json")},
		{cursor, "user", at(".cursor", "mcp.json")},
		{cursor, "user", at(".cursor", "hooks.json")},
		{cursor, "user", at(".cursor", "permissions.json")},
		{cursor, "user", filepath.Join(cmp.Or(getenv("CURSOR_CONFIG_DIR"), at(".cursor")), "cli-config.json")},
		{copilot, "user", filepath.Join(cmp.Or(getenv("COPILOT_HOME"), at(".copilot")), "mcp-config.json")},
		{gemini, "user", at(".gemini", "settings.json")},
		{windsurf, "user", filepath.Join(devin, "mcp_config.json")},
		{windsurf, "user", at(".codeium", "windsurf", "mcp_config.json")},
		{windsurf, "user", at(".codeium", "windsurf-next", "mcp_config.json")},
	}
	for _, name := range []string{"settings.json", "mcp.json"} {
		files = append(files, source{vscode, "user", filepath.Join(code, name)}, source{vscode, "user", filepath.Join(code, "profiles", "*", name)})
	}
	return files
}

func systemFiles(env Env) []source {
	at := func(parts ...string) string { return filepath.Join(append([]string{env.Root}, parts...)...) }
	switch env.OS {
	case "windows":
		programs := at(cmp.Or(env.Getenv("ProgramFiles"), `C:\Program Files`))
		data := at(cmp.Or(env.Getenv("ProgramData"), `C:\ProgramData`))
		return []source{
			{claudeCode, "system", filepath.Join(programs, "ClaudeCode", "managed-settings.json")},
			{claudeCode, "system", filepath.Join(programs, "ClaudeCode", "managed-mcp.json")},
			{codex, "system", filepath.Join(data, "OpenAI", "Codex", "hooks.json")},
			{cursor, "system", filepath.Join(data, "Cursor", "hooks.json")},
			{gemini, "system", filepath.Join(data, "gemini-cli", "settings.json")},
		}
	case "darwin":
		return []source{
			{claudeCode, "system", at("/Library/Application Support/ClaudeCode/managed-settings.json")},
			{claudeCode, "system", at("/Library/Application Support/ClaudeCode/managed-mcp.json")},
			{codex, "system", at("/etc/codex/hooks.json")},
			{cursor, "system", at("/Library/Application Support/Cursor/hooks.json")},
			{gemini, "system", at("/Library/Application Support/GeminiCli/settings.json")},
		}
	}
	return []source{
		{claudeCode, "system", at("/etc/claude-code/managed-settings.json")},
		{claudeCode, "system", at("/etc/claude-code/managed-mcp.json")},
		{codex, "system", at("/etc/codex/hooks.json")},
		{cursor, "system", at("/etc/cursor/hooks.json")},
		{gemini, "system", at("/etc/gemini-cli/settings.json")},
	}
}

func projectFiles(folder string) []source {
	at := func(parts ...string) string { return filepath.Join(append([]string{folder}, parts...)...) }
	return []source{
		{claudeCode, "project", at(".claude", "settings.json")},
		{claudeCode, "project", at(".claude", "settings.local.json")},
		{claudeCode, "project", at(".mcp.json")},
		{codex, "project", at(".codex", "config.toml")},
		{codex, "project", at(".codex", "hooks.json")},
		{cursor, "project", at(".cursor", "mcp.json")},
		{cursor, "project", at(".cursor", "hooks.json")},
		{cursor, "project", at(".cursor", "permissions.json")},
		{vscode, "project", at(".vscode", "mcp.json")},
		{vscode, "project", at(".vscode", "settings.json")},
		{gemini, "project", at(".gemini", "settings.json")},
		{windsurf, "project", at(".devin", "mcp_config.json")},
	}
}
