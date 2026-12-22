package exposure

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	"golang.org/x/sys/windows/registry"
)

func newHostReader(string) hostReader { return windowsHost{machineUninstall, time.Now} }

type installedProduct struct{ name, publisher, version, arch string }

// windowsHost lists machine-wide installed products from the registry. It does
// not read per-user entries, paths, licence data or update history.
type windowsHost struct {
	list func() ([]installedProduct, error)
	now  func() time.Time
}

func (h windowsHost) read() (Import, error) {
	products, err := h.list()
	if err != nil {
		return Import{}, errors.New("the installed product list is unavailable")
	}
	type entry struct {
		Type    string `json:"type"`
		Vendor  string `json:"vendor"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Arch    string `json:"arch"`
	}
	rows := []entry{}
	for _, p := range products {
		rows = append(rows, entry{"windows", p.publisher, p.name, p.version, p.arch})
	}
	doc, err := json.Marshal(map[string]any{"platform": "windows", "components": rows})
	// Portable programs, Store apps and Windows updates are outside this list.
	return Import{Format: FormatComponents, Complete: false, ObservedAt: h.now().UTC(), Document: doc}, err
}

func machineUninstall() ([]installedProduct, error) {
	var out []installedProduct
	for arch, view := range map[string]uint32{"64-bit": registry.WOW64_64KEY, "32-bit": registry.WOW64_32KEY} {
		access := registry.READ | view
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, access)
		if err != nil {
			return nil, err
		}
		names, err := root.ReadSubKeyNames(maxComponents)
		_ = root.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, name := range names {
			key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+name, access)
			if err != nil {
				continue
			}
			p := installedProduct{arch: arch}
			p.name, _, _ = key.GetStringValue("DisplayName")
			p.publisher, _, _ = key.GetStringValue("Publisher")
			p.version, _, _ = key.GetStringValue("DisplayVersion")
			_ = key.Close()
			if p.name != "" {
				out = append(out, p)
			}
		}
	}
	return out, nil
}
