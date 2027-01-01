package exposure

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/plist"
)

// macHost lists the version of macOS, the programs that serve every user, and
// what Homebrew installed. It starts no program and reads no folder of a user.
// Tests use a synthetic root.
type macHost struct {
	root string
	now  func() time.Time
}

type macEntry struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

const maxInfoFile = 1 << 20

func (h macHost) read() (Import, error) {
	system := h.info("System/Library/CoreServices/SystemVersion.plist")
	version := system["ProductVersion"]
	if version == "" {
		return Import{}, errors.New("the version of macOS is unavailable")
	}
	rows := []macEntry{{"macos", "macos", version}}
	seen := map[macEntry]bool{}
	add := func(e macEntry) {
		if !seen[e] && e.Name != "" && len(rows) < maxComponents {
			seen[e] = true
			rows = append(rows, e)
		}
	}
	h.programs("Applications", 0, add)
	for _, cellar := range []string{"opt/homebrew/Cellar", "usr/local/Cellar"} {
		for _, formula := range h.folders(cellar) {
			for _, version := range h.folders(cellar + "/" + formula) {
				add(macEntry{"homebrew", formula, version})
			}
		}
	}
	doc, err := json.Marshal(map[string]any{"platform": "macos " + version, "components": rows})
	// Programs in the folders of users and those without an app folder are missing.
	return Import{Format: FormatComponents, Complete: false, ObservedAt: h.now().UTC(), Document: doc}, err
}

// programs reads the apps in a folder, and those in a folder of their maker below it.
func (h macHost) programs(dir string, depth int, add func(macEntry)) {
	for _, name := range h.folders(dir) {
		path := dir + "/" + name
		if !strings.HasSuffix(name, ".app") {
			if depth < 2 {
				h.programs(path, depth+1, add)
			}
			continue
		}
		info := h.info(path + "/Contents/Info.plist")
		version := info["CFBundleShortVersionString"]
		if version == "" {
			version = info["CFBundleVersion"]
		}
		add(macEntry{"macos", info["CFBundleIdentifier"], version})
	}
}

// folders names the real folders in a folder. Links are left out: what they
// lead to has a place of its own.
func (h macHost) folders(dir string) (out []string) {
	entries, err := os.ReadDir(filepath.Join(h.root, filepath.FromSlash(dir)))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.Type()&fs.ModeType == fs.ModeDir && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

// info gives the texts of a property list, and nothing for one that cannot be read.
func (h macHost) info(path string) map[string]string {
	full := filepath.Join(h.root, filepath.FromSlash(path))
	if info, err := os.Stat(full); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	data, err := readBounded(full, maxInfoFile)
	if err != nil {
		return nil
	}
	value, _ := plist.Parse(data)
	dict, _ := value.(map[string]any)
	out := map[string]string{}
	for key, v := range dict {
		if text, ok := v.(string); ok {
			out[key] = strings.TrimSpace(text)
		}
	}
	return out
}
