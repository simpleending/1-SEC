package iot

// Links inventory devices to local CSAF 2.0 advisories by exact vendor, product
// and version names. Anything else, including version ranges and combined
// products, is left unknown because guessing could hide an affected device.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxAdvisoryFiles      = 1000
	maxAdvisoryBytes      = 32 << 20
	maxAdvisoryTotalBytes = 256 << 20
	maxBranchDepth        = 32
	maxDeviceLinks        = 50

	statusAffected    = "affected"
	statusFixed       = "fixed"
	statusNotAffected = "not_affected"
	statusUnknown     = "unknown"
)

// AdvisoryLink is one vulnerability statement about a device's exact version.
type AdvisoryLink struct {
	Advisory      string // publisher's tracking ID
	Vulnerability string // CVE, or the advisory's own ID when no CVE is given
	Status        string
}

type advisoryLinks struct {
	rows    []AdvisoryLink // affected entries are kept first
	omitted int
	counts  map[string]int
}

func (l *advisoryLinks) add(link AdvisoryLink) {
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[link.Status]++
	if len(l.rows) < maxDeviceLinks {
		l.rows = append(l.rows, link)
		return
	}
	l.omitted++
	if link.Status == statusAffected {
		for i := range l.rows {
			if l.rows[i].Status != statusAffected {
				l.rows[i] = link
				return
			}
		}
	}
}

func (l *advisoryLinks) state() string {
	for _, status := range []string{statusAffected, statusUnknown, statusFixed, statusNotAffected} {
		if l.counts[status] > 0 {
			return status
		}
	}
	return statusUnknown
}

type advisorySet struct {
	loaded, drafts int
	skipped        int
	problem        string // the first reason a file was skipped
}

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Branches []csafBranch `json:"branches"`
	Product  *struct {
		ID string `json:"product_id"`
	} `json:"product"`
}

type csafDocument struct {
	Document struct {
		CSAFVersion string `json:"csaf_version"`
		Publisher   struct {
			Namespace string `json:"namespace"`
		} `json:"publisher"`
		Tracking struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches []csafBranch `json:"branches"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
		IDs []struct {
			Text string `json:"text"`
		} `json:"ids"`
		ProductStatus map[string][]string `json:"product_status"`
	} `json:"vulnerabilities"`
}

type productKey struct{ vendor, product, version string }

func advisoryFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	const maxEntries = 10 * maxAdvisoryFiles
	entries, err := dir.ReadDir(maxEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			files = append(files, filepath.Join(path, entry.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("folder %s has no .json advisories", path)
	}
	if len(files) > maxAdvisoryFiles || len(entries) > maxEntries {
		return nil, fmt.Errorf("folder %s has too many files (limit %d advisories)", path, maxAdvisoryFiles)
	}
	sort.Strings(files)
	return files, nil
}

func (s *advisorySet) skip(format string, args ...any) {
	s.skipped++
	if s.problem == "" {
		s.problem = fmt.Sprintf(format, args...)
	}
}

func linkAdvisories(path string, devices []*declaredDevice) (*advisorySet, error) {
	files, err := advisoryFiles(path)
	if err != nil {
		return nil, err
	}
	wanted := map[productKey][]*declaredDevice{}
	for _, d := range devices {
		if d.Vendor != "" && d.Model != "" && d.Firmware != "" {
			key := productKey{d.Vendor, d.Model, d.Firmware}
			wanted[key] = append(wanted[key], d)
		}
	}
	// One bad file, such as a cut-off download, must not stop the engine. It is
	// skipped, counted and reported.
	set := &advisorySet{}
	copies := map[[sha256.Size]byte]bool{}
	revisions := map[[2]string]string{} // first file of each advisory
	remaining := int64(maxAdvisoryTotalBytes)
	for i, file := range files {
		data, err := readBounded(file, maxAdvisoryBytes)
		if err != nil {
			set.skip("%s could not be read", file)
			continue
		}
		if remaining -= int64(len(data)); remaining < 0 {
			set.skipped += len(files) - i
			set.problem = fmt.Sprintf("%d advisories were not read because the folder is over the total limit of %d MiB", len(files)-i, maxAdvisoryTotalBytes>>20)
			break
		}
		if sum := sha256.Sum256(data); copies[sum] {
			continue // the same download twice says nothing new
		} else {
			copies[sum] = true
		}
		doc := &csafDocument{}
		if err := json.Unmarshal(data, doc); err != nil {
			set.skip("%s is not valid CSAF JSON", file)
			continue
		}
		tracking := doc.Document.Tracking
		if doc.Document.CSAFVersion != "2.0" || tracking.ID == "" {
			set.skip("%s is not a CSAF 2.0 document with a tracking ID", file)
			continue
		}
		switch tracking.Status {
		case "final", "interim":
		case "draft":
			set.drafts++
			continue
		default:
			set.skip("%s has an invalid tracking status", file)
			continue
		}
		identity := [2]string{doc.Document.Publisher.Namespace, tracking.ID}
		if err := doc.link(wanted); err != nil {
			set.skip("%s has an unusable product tree", file)
			continue
		}
		// Revisions can contradict each other. Both count, so "affected" in either one
		// stays visible until only the latest file is left.
		if first, found := revisions[identity]; found {
			set.skip("%s and %s are the same advisory; keep only the latest revision", first, file)
			continue
		}
		revisions[identity] = file
		set.loaded++
	}
	return set, nil
}

func (doc *csafDocument) link(wanted map[productKey][]*declaredDevice) error {
	products := map[string][]*declaredDevice{} // product ID to matching devices
	if err := walkBranches(doc.ProductTree.Branches, productKey{}, true, 0, wanted, products); err != nil {
		return err
	}
	if len(products) == 0 {
		return nil
	}
	for _, vuln := range doc.Vulnerabilities {
		statuses := map[*declaredDevice]string{}
		for group, ids := range vuln.ProductStatus {
			status := ""
			switch group {
			case "known_affected", "first_affected", "last_affected":
				status = statusAffected
			case "fixed", "first_fixed":
				status = statusFixed
			case "known_not_affected":
				status = statusNotAffected
			case "under_investigation":
				status = statusUnknown
			default: // "recommended" says nothing about whether a version is affected
				continue
			}
			for _, id := range ids {
				for _, d := range products[id] {
					previous, exists := statuses[d]
					switch {
					case !exists || status == statusAffected:
						statuses[d] = status
					case previous != status && previous != statusAffected:
						statuses[d] = statusUnknown // the advisory contradicts itself
					}
				}
			}
		}
		name := vuln.CVE
		if name == "" && len(vuln.IDs) > 0 {
			name = vuln.IDs[0].Text
		}
		if name == "" {
			name = "unnamed vulnerability"
		}
		for d, status := range statuses {
			d.links.add(AdvisoryLink{Advisory: truncate(doc.Document.Tracking.ID, 128), Vulnerability: truncate(name, 128), Status: status})
		}
	}
	return nil
}

// walkBranches records product IDs whose path is exactly vendor, product name
// and version. Any other qualifier (architecture, patch level and so on) narrows
// the product in a way the inventory cannot confirm, so that path is not matched.
func walkBranches(branches []csafBranch, at productKey, exact bool, depth int, wanted map[productKey][]*declaredDevice, products map[string][]*declaredDevice) error {
	if depth > maxBranchDepth {
		return errors.New("product tree is nested too deeply")
	}
	for _, b := range branches {
		next, stillExact := at, exact
		switch b.Category {
		case "vendor":
			stillExact = exact && at.vendor == ""
			next.vendor = b.Name
		case "product_name":
			stillExact = exact && at.product == ""
			next.product = b.Name
		case "product_version":
			stillExact = exact && at.version == ""
			next.version = b.Name
		case "product_family":
		default:
			stillExact = false
		}
		if b.Product != nil && b.Product.ID != "" && stillExact {
			if devices := wanted[next]; devices != nil {
				if products[b.Product.ID] != nil {
					return errors.New("product tree repeats a product ID")
				}
				products[b.Product.ID] = devices
			}
		}
		if err := walkBranches(b.Branches, next, stillExact, depth+1, wanted, products); err != nil {
			return err
		}
	}
	return nil
}

// reportAdvisoryLinks raises one summary at start for devices the advisories
// list as affected.
func (s *Shield) reportAdvisoryLinks() {
	if s.declared == nil || s.declared.advisories == nil {
		return
	}
	var names []string
	affected := 0
	for _, d := range s.declared.devices {
		if d.links.state() == statusAffected {
			if affected++; len(names) < 10 {
				names = append(names, fmt.Sprintf("%q", d.ID))
			}
		}
	}
	s.logger.Info().Int("devices", len(s.declared.devices)).Int("advisories", s.declared.advisories.loaded).Int("affected", affected).Msg("device inventory linked to advisories")
	if affected == 0 {
		return
	}
	more := ""
	if affected > len(names) {
		more = fmt.Sprintf(" and %d more", affected-len(names))
	}
	event := core.NewSecurityEvent(ModuleName, "device_advisory_match", core.SeverityHigh, "inventory devices listed as affected")
	event.ObservationOnly = true
	s.raiseAlert(event, core.SeverityHigh, "Inventory Devices Listed as Affected",
		fmt.Sprintf("%d of %d inventory devices run a version that a supplied vendor advisory lists as affected: %s%s. The match uses the inventory file, not a check of the device.",
			affected, len(s.declared.devices), strings.Join(names, ", "), more), "device_advisory_match")
}
