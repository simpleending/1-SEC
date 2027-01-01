package aitools

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

const maxAdditions = 1000

// Addition is a skill, extension or plug-in of an assistant.
type Addition struct {
	Assistant string `json:"assistant"`
	Kind      string `json:"kind"` // skill, extension or plugin
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	Place     string `json:"place"` // its folder, or the settings file that switches it on
}

// additionFolder holds one folder for each addition, with a file of this name.
type additionFolder struct{ assistant, kind, scope, path, file string }

// Several assistants read the shared folder, each by its own manual.
const shared = "Codex, Cursor, Gemini CLI"

func userAdditions(home string, getenv func(string) string) []additionFolder {
	at := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
	claude := cmp.Or(getenv("CLAUDE_CONFIG_DIR"), at(".claude"))
	return []additionFolder{
		{claudeCode, "skill", "user", filepath.Join(claude, "skills"), "SKILL.md"},
		{claudeCode, "skill", "user", filepath.Join(claude, "skills", "synced"), "SKILL.md"},
		{shared, "skill", "user", at(".agents", "skills"), "SKILL.md"},
		{cursor, "skill", "user", at(".cursor", "skills"), "SKILL.md"},
		{copilot, "skill", "user", at(".copilot", "skills"), "SKILL.md"},
		{gemini, "skill", "user", at(".gemini", "skills"), "SKILL.md"},
		{gemini, "extension", "user", at(".gemini", "extensions"), "gemini-extension.json"},
	}
}

func systemAdditions(env Env) []additionFolder {
	if env.OS == "windows" || env.OS == "darwin" {
		return nil
	}
	return []additionFolder{
		{claudeCode, "skill", "system", filepath.Join(env.Root, "/etc/claude-code/.claude/skills"), "SKILL.md"},
		{codex, "skill", "system", filepath.Join(env.Root, "/etc/codex/skills"), "SKILL.md"},
	}
}

func projectAdditions(folder string) (all []additionFolder) {
	for _, p := range [][2]string{{claudeCode, ".claude"}, {shared, ".agents"}, {cursor, ".cursor"}, {copilot, ".github"}, {gemini, ".gemini"}} {
		all = append(all, additionFolder{p[0], "skill", "project", filepath.Join(folder, p[1], "skills"), "SKILL.md"})
	}
	return all
}

// list adds what lies in these folders. It reads names only. With inside, the
// folders belong to other people, and no link may lead out of it.
func (r *Report) list(folders []additionFolder, inside string) {
	open := os.Open
	if inside != "" {
		open = func(path string) (*os.File, error) { return openIn(inside, path) }
	}
	for _, folder := range folders {
		f, err := open(folder.path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				r.Files = append(r.Files, File{Assistant: folder.assistant, Path: show(folder.path), Scope: folder.scope, Problem: problem(err)})
			}
			continue
		}
		names, _ := f.Readdirnames(maxAdditions + 1)
		f.Close()
		if len(names) > maxAdditions {
			r.LeftOut++
		}
		slices.Sort(names)
		for _, name := range names {
			path := filepath.Join(folder.path, name)
			if _, err := os.Lstat(filepath.Join(path, folder.file)); inside == "" && err != nil {
				continue
			} else if inside != "" {
				mark, err := openIn(inside, filepath.Join(path, folder.file))
				if err != nil && !errors.Is(err, errLeadsOut) { // a link is listed, and not followed
					continue
				}
				if err == nil {
					mark.Close()
				}
			}
			r.add(Addition{folder.assistant, folder.kind, show(name), folder.scope, show(path)})
		}
	}
}

// plugins of Claude Code stand in its settings.
func (r *Report) plugins(s source, settings map[string]any) {
	all := table(settings["enabledPlugins"])
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if on, isSwitch := all[name].(bool); isSwitch && !on {
			continue
		}
		r.add(Addition{s.assistant, "plugin", show(name), s.scope, show(s.path)})
	}
}

func (r *Report) add(a Addition) {
	if len(r.Additions) >= maxAdditions {
		r.LeftOut++
		return
	}
	r.Additions = append(r.Additions, a)
}
