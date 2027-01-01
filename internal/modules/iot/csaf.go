package iot

// Links inventory devices to local CSAF 2.0 advisories by exact vendor and
// product name. Versions are compared as versions.go describes. Anything else,
// including combined products, is left unknown because guessing could hide an
// affected device.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxAdvisoryFiles      = 5000
	maxAdvisoryBytes      = 32 << 20
	maxAdvisoryTotalBytes = 256 << 20
	maxBranchDepth        = 32
	maxDeviceLinks        = 50
	maxSimilarNames       = 3
	maxNameComparisons    = 5_000_000
	advisoryInterval      = 3 * time.Hour

	statusAffected    = "affected"
	statusFixed       = "fixed"
	statusNotAffected = "not_affected"
	statusUnknown     = "unknown"
	// The advisory lists affected versions of this product, and this is none of
	// them. It does not say that the version is fixed.
	statusNotListed = "version_not_listed"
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
	similar []string // names in the advisories that are close to this device
	named   bool     // an advisory has exactly this maker and product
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
	for _, status := range []string{statusAffected, statusUnknown, statusFixed, statusNotAffected, statusNotListed} {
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
	folder         string // what the folder looked like, to notice new files
	read           time.Time
	namesCut       bool // too many names to look for similar ones

	links map[*declaredDevice]*advisoryLinks
	names map[[2]string]bool // each maker and product in the files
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
		Branches      []csafBranch `json:"branches"`
		Relationships []struct {
			Product   string `json:"product_reference"`
			RelatesTo string `json:"relates_to_product_reference"`
			FullName  struct {
				ID string `json:"product_id"`
			} `json:"full_product_name"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
		IDs []struct {
			Text string `json:"text"`
		} `json:"ids"`
		ProductStatus map[string][]string `json:"product_status"`
	} `json:"vulnerabilities"`
}

type productKey struct{ vendor, product string }

// productMatch is one device and how an entry of the product tree fits it.
type productMatch struct {
	device *declaredDevice
	fits   versionMatch
}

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

func folderLook(files []string) string {
	sum := sha256.New()
	for _, file := range files {
		if info, err := os.Stat(file); err == nil {
			fmt.Fprintf(sum, "%q %d %d\n", file, info.Size(), info.ModTime().UnixNano())
		}
	}
	return string(sum.Sum(nil))
}

func linkAdvisories(path string, devices []*declaredDevice) (*advisorySet, error) {
	set, err := readAdvisories(path, devices)
	if err == nil {
		set.attach(devices)
	}
	return set, err
}

// attach gives each device its links. The caller holds the lock of the inventory.
func (s *advisorySet) attach(devices []*declaredDevice) {
	for _, d := range devices {
		d.links = advisoryLinks{}
		if l := s.links[d]; l != nil {
			d.links = *l
		}
	}
	s.links, s.names = nil, nil
}

func (s *advisorySet) linksOf(d *declaredDevice) *advisoryLinks {
	l := s.links[d]
	if l == nil {
		l = &advisoryLinks{}
		s.links[d] = l
	}
	return l
}

func readAdvisories(path string, devices []*declaredDevice) (*advisorySet, error) {
	files, err := advisoryFiles(path)
	if err != nil {
		return nil, err
	}
	wanted := map[productKey][]*declaredDevice{}
	for _, d := range devices {
		if d.Vendor != "" && d.Model != "" && d.Firmware != "" {
			key := productKey{d.Vendor, d.Model}
			wanted[key] = append(wanted[key], d)
		}
	}
	// One bad file, such as a cut-off download, must not stop the engine. It is
	// skipped, counted and reported.
	set := &advisorySet{folder: folderLook(files), read: time.Now(), links: map[*declaredDevice]*advisoryLinks{}, names: map[[2]string]bool{}}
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
		if err := doc.link(set, wanted); err != nil {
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
	set.findSimilar(devices)
	return set, nil
}

func (doc *csafDocument) link(set *advisorySet, wanted map[productKey][]*declaredDevice) error {
	products := map[string][]productMatch{}
	if err := walkBranches(doc.ProductTree.Branches, productKey{}, nil, true, 0, set, wanted, products); err != nil {
		return err
	}
	if len(products) == 0 {
		return nil
	}
	// A product inside another one has its own ID. The inventory cannot confirm
	// such a pair, so every statement about it is unsure.
	for _, pair := range doc.ProductTree.Relationships {
		if products[pair.FullName.ID] != nil {
			continue
		}
		for _, part := range []string{pair.Product, pair.RelatesTo} {
			for _, m := range products[part] {
				products[pair.FullName.ID] = append(products[pair.FullName.ID], productMatch{m.device, matchUnsure})
			}
		}
	}
	for _, vuln := range doc.Vulnerabilities {
		said := map[*declaredDevice]*statements{}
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
				for _, m := range products[id] {
					if m.fits == matchNo && (group == "first_affected" || group == "last_affected") {
						m.fits = matchUnsure // one end of a range; the versions between are not listed
					}
					if said[m.device] == nil {
						said[m.device] = &statements{}
					}
					said[m.device].add(status, m.fits)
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
		for d, all := range said {
			set.linksOf(d).add(AdvisoryLink{Advisory: truncate(doc.Document.Tracking.ID, 128), Vulnerability: truncate(name, 128), Status: all.status()})
		}
	}
	return nil
}

// statements are all that one advisory says about one vulnerability in a device.
type statements struct {
	best        versionMatch
	said        string // by the closest statements
	maybe       bool   // affected, if the version could be compared
	outside     bool   // affected versions are listed, and this is none of them
	otherUnsure bool
}

func (s *statements) add(status string, fits versionMatch) {
	switch {
	case fits == matchUnsure && status == statusAffected:
		s.maybe = true
	case fits == matchUnsure:
		s.otherUnsure = true
	case fits == matchNo:
		s.outside = s.outside || status == statusAffected
	case fits > s.best:
		s.best, s.said = fits, status
	case fits == s.best && status != s.said && s.said != statusAffected:
		s.said = statusUnknown // the advisory contradicts itself
		if status == statusAffected {
			s.said = status
		}
	}
}

func (s *statements) status() string {
	switch {
	case s.best == matchExact, s.said == statusAffected:
		return s.said
	case s.maybe:
		return statusUnknown
	case s.said != "":
		return s.said
	case s.outside && !s.otherUnsure:
		return statusNotListed
	}
	return statusUnknown
}

// walkBranches compares each product of the tree with the devices of that maker
// and name. Any other qualifier (architecture, patch level and so on) narrows the
// product in a way the inventory cannot confirm, so that path is unsure.
func walkBranches(branches []csafBranch, at productKey, version *csafBranch, exact bool, depth int, set *advisorySet, wanted map[productKey][]*declaredDevice, products map[string][]productMatch) error {
	if depth > maxBranchDepth {
		return errors.New("product tree is nested too deeply")
	}
	for i := range branches {
		b := &branches[i]
		next, nextVersion, stillExact := at, version, exact
		switch b.Category {
		case "vendor":
			stillExact = exact && at.vendor == ""
			next.vendor = b.Name
		case "product_name":
			stillExact = exact && at.product == ""
			next.product = b.Name
		case "product_version", "product_version_range":
			stillExact = exact && version == nil
			nextVersion = b
		case "product_family":
		default:
			stillExact = false
		}
		if b.Product != nil && b.Product.ID != "" && next.vendor != "" && next.product != "" {
			devices := wanted[next]
			if len(set.names) < 100_000 {
				set.names[[2]string{next.vendor, next.product}] = true
			} else {
				set.namesCut = true
			}
			if len(devices) > 0 && products[b.Product.ID] != nil {
				return errors.New("product tree repeats a product ID")
			}
			for _, d := range devices {
				fits := matchUnsure
				switch {
				case !stillExact || nextVersion == nil:
				// Some advisories put a range there: ICSA-26-260-04 has vers:all/*.
				case nextVersion.Category == "product_version" && !strings.HasPrefix(strings.TrimSpace(nextVersion.Name), "vers:"):
					fits = sameVersion(d.Firmware, nextVersion.Name)
				default:
					fits = inVersionRange(nextVersion.Name, d.Firmware)
				}
				products[b.Product.ID] = append(products[b.Product.ID], productMatch{d, fits})
				set.linksOf(d).named = true
			}
		}
		if err := walkBranches(b.Branches, next, nextVersion, stillExact, depth+1, set, wanted, products); err != nil {
			return err
		}
	}
	return nil
}

var companyWords = map[string]bool{"ag": true, "gmbh": true, "kg": true, "inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true, "co": true,
	"corp": true, "corporation": true, "company": true, "sa": true, "se": true, "spa": true, "bv": true, "ab": true, "oy": true, "the": true}

func nameWords(text string) []string {
	return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r < 0x80 })
}

func plainMaker(text string) string {
	return strings.Join(slices.DeleteFunc(nameWords(text), func(w string) bool { return companyWords[w] }), "")
}

// orderNumber finds a part number such as 6ES7211-1BE40-0XB0 in a name.
func orderNumber(text string) string {
	for _, word := range strings.FieldsFunc(strings.ToUpper(text), func(r rune) bool { return strings.ContainsRune(" (),;/", r) }) {
		if len(word) >= 10 && strings.Contains(word, "-") && strings.ContainsAny(word, "0123456789") {
			return word
		}
	}
	return ""
}

// findSimilar names products that may be this device under another spelling. It
// is a hint to correct the inventory, never a result.
func (s *advisorySet) findSimilar(devices []*declaredDevice) {
	type product struct{ shown, plain, order string }
	byMaker := map[string][]product{}
	names := make([][2]string, 0, len(s.names))
	for name := range s.names {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	for _, name := range names {
		if maker := plainMaker(name[0]); maker != "" {
			byMaker[maker] = append(byMaker[maker], product{truncate(name[0], 80) + ": " + truncate(name[1], 120), strings.Join(nameWords(name[1]), ""), orderNumber(name[1])})
		}
	}
	found, left := map[productKey][]string{}, maxNameComparisons
	for _, d := range devices {
		key := productKey{d.Vendor, d.Model}
		model := strings.Join(nameWords(d.Model), "")
		if model == "" || s.links[d] != nil && s.links[d].named {
			continue
		}
		similar, done := found[key]
		if !done {
			order, list := orderNumber(d.Model), byMaker[plainMaker(d.Vendor)]
			if left -= len(list); left < 0 {
				s.namesCut = true
				return
			}
			for _, p := range list {
				if order != "" && order == p.order || p.plain == model ||
					min(len(p.plain), len(model)) >= 5 && (strings.Contains(p.plain, model) || strings.Contains(model, p.plain)) {
					if similar = append(similar, p.shown); len(similar) == maxSimilarNames {
						break
					}
				}
			}
			found[key] = similar
		}
		if len(similar) > 0 {
			s.linksOf(d).similar = similar
		}
	}
}

// watchAdvisories looks at the folder again, so that new advisories count
// without a restart.
func (s *Shield) watchAdvisories(ctx context.Context, path string) {
	ticker := time.NewTicker(advisoryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.rereadAdvisories(path)
		}
	}
}

func (s *Shield) rereadAdvisories(path string) {
	inv := s.declared
	inv.mu.Lock()
	old := inv.advisories
	inv.mu.Unlock()
	files, err := advisoryFiles(path)
	if err == nil && folderLook(files) == old.folder {
		return
	}
	var set *advisorySet
	if err == nil {
		set, err = readAdvisories(path, inv.devices)
	}
	if err != nil {
		if old.problem != err.Error() {
			s.logger.Warn().Err(err).Msg("the advisories could not be read again; the results of the last reading stay")
		}
		kept := *old // the results stay, and the status says why they are old
		kept.problem = err.Error()
		inv.mu.Lock()
		inv.advisories = &kept
		inv.mu.Unlock()
		return
	}
	known := map[string]bool{}
	inv.mu.Lock()
	for _, d := range inv.devices {
		known[d.ID] = d.links.state() == statusAffected
	}
	set.attach(inv.devices)
	inv.advisories = set
	inv.mu.Unlock()
	s.reportAdvisoryLinks(known)
	if set.skipped > 0 && set.problem != old.problem {
		s.reportUnusableAdvisories()
	}
}

func (s *Shield) reportUnusableAdvisories() {
	a := s.declared.advisories
	event := core.NewSecurityEvent(ModuleName, "csaf_advisories_unusable", core.SeverityMedium, "Some security advisories could not be used")
	event.ObservationOnly = true
	s.raiseAlert(event, core.SeverityMedium, "Some Security Advisories Could Not Be Used",
		fmt.Sprintf("%d advisory files were skipped, so device results can be incomplete. First problem: %s.", a.skipped, a.problem),
		"csaf_advisories_unusable")
}

// reportAdvisoryLinks raises one summary for devices the advisories list as
// affected: all at start, and later only those that were not known before.
func (s *Shield) reportAdvisoryLinks(known map[string]bool) {
	if s.declared == nil || s.declared.advisories == nil {
		return
	}
	var names, ids []string
	affected := 0
	for _, d := range s.declared.devices {
		if d.links.state() == statusAffected && !known[d.ID] {
			if affected++; len(names) < 10 {
				names = append(names, fmt.Sprintf("%q", d.ID))
				ids = append(ids, d.ID)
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
	s.raiseAlert(event.WithNames("host", ids...), core.SeverityHigh, "Inventory Devices Listed as Affected",
		fmt.Sprintf("%d of %d inventory devices run a version that a supplied vendor advisory lists as affected: %s%s. The match uses the inventory file, not a check of the device.",
			affected, len(s.declared.devices), strings.Join(names, ", "), more), "device_advisory_match")
}
