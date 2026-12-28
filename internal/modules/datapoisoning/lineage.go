package datapoisoning

// Opt-in signed dataset lineage. An operator folder holds one DSSE-signed
// manifest per dataset version. Each manifest names the SHA-256 of its parent's
// signed payload, so history is a chain that can only grow. The module never
// reads the dataset: it compares the hash an event reports with the signed one.

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dsse"
)

const (
	LineagePayloadType = "application/vnd.1sec.dataset-lineage+json"

	maxLineageManifests  = 10000 // signed versions
	maxLineageEntries    = 20000 // files of any kind that are read
	maxLineageRejects    = 20    // reported one by one
	maxLineageTotalBytes = 64 << 20
	lineageEventWait     = 500 * time.Millisecond
	lineageCheckLimit    = 30 * time.Second // then waiting events are reported as undecided
	maxLineageWaiting    = 1000
	maxLineageFiles      = 20000
	maxLineageStateBytes = 4 << 20
)

// LineageManifest is the signed payload for one dataset version.
type LineageManifest struct {
	DatasetID    string        `json:"dataset_id"`
	Version      int64         `json:"version"`
	ParentSHA256 string        `json:"parent_sha256,omitempty"` // SHA-256 of the parent's signed payload; empty for the first version
	CreatedAt    time.Time     `json:"created_at"`
	Source       string        `json:"source"`
	Files        []LineageFile `json:"files"`
	// DatasetSHA256 is the hash the pipeline reports for this version. When
	// empty it is the only file's hash or, for several files, the SHA-256 of
	// their "hash  path\n" lines sorted by path.
	DatasetSHA256 string `json:"dataset_sha256,omitempty"`
}

type LineageFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type lineageVersion struct {
	LineageManifest
	digest  string // SHA-256 of the signed payload
	dataset string // expected dataset hash
}

type lineageMark struct {
	Version int64  `json:"version"`
	SHA256  string `json:"sha256"`
}

type lineageFinding struct {
	kind, dataset, text string
}

type lineageGuard struct {
	keys          []crypto.PublicKey
	dir           string
	stateFile     string // empty: the highest version is remembered only while running
	requireSigned bool
	interval      time.Duration
	report        func(lineageFinding)
	warn          func(msg string, err error)

	refreshing sync.Mutex // one check of the folder at a time; taken before mu

	waitMu   sync.Mutex
	checking bool                  // an event started a check
	waiting  []*core.SecurityEvent // judged with the result of that check

	mu          sync.Mutex
	chains      map[string][]lineageVersion // trusted history, oldest first
	broken      map[string]bool             // named by a signed manifest or the state, but not trusted
	accepted    map[string]lineageMark      // highest version ever accepted
	reported    map[lineageFinding]bool
	unsaved     bool      // accepted is newer than the state file
	nextRefresh time.Time // earliest recheck an event may cause
	stats       LineageStats
}

// LineageStats counts dataset events checked against signed lineage.
// Unverifiable is kept apart so that missing evidence never reads as a pass.
type LineageStats struct {
	Enabled                                    bool
	CheckedAt                                  time.Time // the last complete check of the folder
	LastError                                  string    // why the newest check failed; older results stay in use
	TrustedDatasets, UntrustedDatasets         int
	Verified, Mismatch, Rollback, Unverifiable int64
}

func (g *Guard) LineageStats() LineageStats {
	l := g.lineage.Load()
	if l == nil {
		return LineageStats{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	stats := l.stats
	stats.Enabled = true
	stats.TrustedDatasets, stats.UntrustedDatasets = len(l.chains), len(l.broken)
	return stats
}

func newLineageGuard(settings map[string]interface{}) (*lineageGuard, error) {
	raw, configured := settings["dataset_lineage"]
	if !configured {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("dataset_lineage must be a settings block")
	}
	l := &lineageGuard{interval: time.Minute, accepted: map[string]lineageMark{}, reported: map[lineageFinding]bool{}}
	var keyFiles []string
	for name, value := range block {
		ok := false
		switch name {
		case "public_keys":
			list, _ := value.([]interface{})
			for _, entry := range list {
				path, isText := entry.(string)
				if !isText || path == "" {
					return nil, errors.New("dataset_lineage.public_keys entries must be file paths")
				}
				keyFiles = append(keyFiles, path)
			}
			ok = len(keyFiles) > 0
		case "manifest_dir":
			l.dir, ok = value.(string)
		case "state_file":
			l.stateFile, ok = value.(string)
			ok = ok && l.stateFile != ""
		case "require_signed":
			l.requireSigned, ok = value.(bool)
		case "check_seconds":
			var seconds int
			seconds, ok = value.(int)
			ok = ok && seconds >= 1 && seconds <= 3600
			l.interval = time.Duration(seconds) * time.Second
		}
		if !ok {
			return nil, fmt.Errorf("dataset_lineage setting %q is unknown or invalid", name)
		}
	}
	if len(keyFiles) == 0 || l.dir == "" {
		return nil, errors.New("dataset_lineage requires public_keys and manifest_dir")
	}
	var err error
	if l.keys, err = dsse.LoadKeys(keyFiles); err != nil {
		return nil, fmt.Errorf("dataset_lineage: %w", err)
	}
	if err := l.loadState(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *lineageGuard) loadState() error {
	if l.stateFile == "" {
		return nil
	}
	data, err := dsse.ReadFile(l.stateFile, maxLineageStateBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read dataset lineage state: %w", err)
	}
	if json.Unmarshal(data, &l.accepted) != nil || l.accepted == nil {
		return errors.New("dataset lineage state file is not valid; restore it from a backup, or remove it only if you accept losing rollback history")
	}
	for id, mark := range l.accepted {
		if !referenceID(id) || mark.Version < 1 || lineageHash(mark.SHA256) != mark.SHA256 || mark.SHA256 == "" {
			return errors.New("dataset lineage state file has an invalid entry")
		}
	}
	return nil
}

func (l *lineageGuard) saveState() error {
	if l.stateFile == "" {
		return nil
	}
	data, err := json.MarshalIndent(l.accepted, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.stateFile), 0o700); err != nil {
		return err
	}
	temp := l.stateFile + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, l.stateFile)
}

// lineageHash returns the bare lower-case SHA-256, or "" when value is not one.
func lineageHash(value string) string {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "sha256:")
	if raw, err := hex.DecodeString(value); err != nil || len(raw) != sha256.Size {
		return ""
	}
	return value
}

func parseLineageManifest(payload []byte) (lineageVersion, error) {
	var v lineageVersion
	if json.Unmarshal(payload, &v.LineageManifest) != nil {
		return v, errors.New("the signed manifest is not readable")
	}
	if !referenceID(v.DatasetID) || v.Version < 1 || v.CreatedAt.IsZero() || v.Source == "" || len(v.Source) > 512 {
		return v, errors.New("the signed manifest needs a valid dataset_id, version, created_at and source")
	}
	if v.ParentSHA256 != "" {
		if v.ParentSHA256 = lineageHash(v.ParentSHA256); v.ParentSHA256 == "" {
			return v, errors.New("the signed manifest has an invalid parent_sha256")
		}
	}
	if len(v.Files) == 0 || len(v.Files) > maxLineageFiles {
		return v, fmt.Errorf("the signed manifest must list 1 to %d files", maxLineageFiles)
	}
	sort.Slice(v.Files, func(i, j int) bool { return v.Files[i].Path < v.Files[j].Path })
	combined := sha256.New()
	for i, file := range v.Files {
		hash := lineageHash(file.SHA256)
		if hash == "" || file.Path == "" || len(file.Path) > 4096 || strings.ContainsAny(file.Path, "\r\n\x00") ||
			(i > 0 && v.Files[i-1].Path == file.Path) {
			return v, errors.New("the signed manifest has an invalid or repeated file entry")
		}
		fmt.Fprintf(combined, "%s  %s\n", hash, file.Path)
	}
	switch {
	case v.DatasetSHA256 != "":
		if v.dataset = lineageHash(v.DatasetSHA256); v.dataset == "" {
			return v, errors.New("the signed manifest has an invalid dataset_sha256")
		}
	case len(v.Files) == 1:
		v.dataset = lineageHash(v.Files[0].SHA256)
	default:
		v.dataset = hex.EncodeToString(combined.Sum(nil))
	}
	v.Files = nil // only the hashes above are needed after this point
	sum := sha256.Sum256(payload)
	v.digest = hex.EncodeToString(sum[:])
	return v, nil
}

// readManifests returns verified manifests by dataset. A file that fails is
// reported and ignored: its contents, including the dataset it names, cannot be
// trusted, so it must not be able to discredit a good chain.
func (l *lineageGuard) readManifests() (map[string][]lineageVersion, []lineageFinding, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read dataset lineage folder: %w", err)
	}
	byDataset := map[string][]lineageVersion{}
	var findings []lineageFinding
	seen := map[string]bool{}
	files, signed, rejected, total := 0, 0, 0, 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		if files++; files > maxLineageEntries {
			return nil, nil, fmt.Errorf("dataset lineage folder has more than %d files", maxLineageEntries)
		}
		var version lineageVersion
		data, err := dsse.ReadFile(filepath.Join(l.dir, entry.Name()), dsse.MaxEnvelopeBytes)
		if total += len(data); total > maxLineageTotalBytes {
			return nil, nil, fmt.Errorf("dataset lineage manifests are larger than %d bytes in total", maxLineageTotalBytes)
		}
		kind := "dataset_lineage_unverifiable"
		if err == nil {
			var envelope *dsse.Envelope
			if envelope, err = dsse.Parse(data); err == nil {
				if err = envelope.Verify(l.keys); errors.Is(err, dsse.ErrSignature) {
					kind = "dataset_lineage_signature_invalid"
				} else if err == nil && envelope.PayloadType != LineagePayloadType {
					err = errors.New("the signed payload is not a dataset lineage manifest")
				} else if err == nil {
					version, err = parseLineageManifest(envelope.Payload)
				}
			}
		}
		if err != nil {
			if rejected++; rejected <= maxLineageRejects {
				findings = append(findings, lineageFinding{kind: kind, text: fmt.Sprintf("Lineage manifest %q was not accepted: %s.", truncate(entry.Name(), 200), err)})
			}
			continue
		}
		if signed++; signed > maxLineageManifests {
			return nil, nil, fmt.Errorf("dataset lineage folder has more than %d signed manifests", maxLineageManifests)
		}
		if !seen[version.digest] { // the same signed manifest may be stored twice
			seen[version.digest] = true
			byDataset[version.DatasetID] = append(byDataset[version.DatasetID], version)
		}
	}
	if rejected > maxLineageRejects {
		findings = append(findings, lineageFinding{kind: "dataset_lineage_unverifiable", text: fmt.Sprintf("More than %d files in the lineage folder were not accepted.", maxLineageRejects)})
	}
	return byDataset, findings, nil
}

// checkChain accepts one unbroken, forward-only line of versions. The versions
// are sorted oldest first.
func checkChain(versions []lineageVersion, mark lineageMark, marked bool) (kind, problem string) {
	const fork, broken, rollback = "dataset_lineage_fork", "dataset_lineage_broken", "dataset_lineage_rollback"
	if len(versions) == 0 {
		return rollback, fmt.Sprintf("version %d was accepted earlier, but no signed manifest for this dataset remains", mark.Version)
	}
	byDigest := map[string]lineageVersion{}
	children := map[string]int64{}
	for _, v := range versions {
		if other, taken := children[v.ParentSHA256]; taken {
			return fork, fmt.Sprintf("signed versions %d and %d share the same parent", other, v.Version)
		}
		children[v.ParentSHA256] = v.Version
		byDigest[v.digest] = v
	}
	for i, v := range versions {
		if v.ParentSHA256 == "" {
			if i > 0 { // also when the first version was removed from the folder
				return fork, fmt.Sprintf("version %d starts a second history", v.Version)
			}
			continue
		}
		parent, ok := byDigest[v.ParentSHA256]
		if !ok {
			// Old versions may be removed once a newer one was accepted: that one,
			// which must still be here, vouches for the history before it.
			if i == 0 && marked && v.Version <= mark.Version {
				continue
			}
			return broken, fmt.Sprintf("the parent of version %d is missing", v.Version)
		}
		if v.Version <= parent.Version || v.CreatedAt.Before(parent.CreatedAt) {
			return broken, fmt.Sprintf("version %d does not come after its parent, version %d", v.Version, parent.Version)
		}
	}
	if !marked {
		return "", ""
	}
	head := versions[len(versions)-1]
	if head.Version < mark.Version {
		return rollback, fmt.Sprintf("the newest signed version is %d, but version %d was accepted earlier", head.Version, mark.Version)
	}
	if v, ok := byDigest[mark.SHA256]; !ok || v.Version != mark.Version {
		return fork, fmt.Sprintf("the signed history no longer contains the version %d that was accepted earlier", mark.Version)
	}
	return "", ""
}

// refresh installs what readManifests found. Callers hold l.mu.
func (l *lineageGuard) refresh(manifests map[string][]lineageVersion, findings []lineageFinding) []lineageFinding {
	for id := range l.accepted {
		if _, present := manifests[id]; !present {
			manifests[id] = nil
		}
	}
	ids := make([]string, 0, len(manifests))
	for id := range manifests {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	l.chains, l.broken = map[string][]lineageVersion{}, map[string]bool{}
	for _, id := range ids {
		versions := manifests[id]
		sort.Slice(versions, func(i, j int) bool {
			a, b := versions[i], versions[j]
			return a.Version < b.Version || (a.Version == b.Version && a.digest < b.digest)
		})
		mark, marked := l.accepted[id]
		if kind, problem := checkChain(versions, mark, marked); kind != "" {
			l.broken[id] = true
			findings = append(findings, lineageFinding{kind, id, fmt.Sprintf("Signed lineage for dataset %s is not trusted: %s.", id, problem)})
			continue
		}
		l.chains[id] = versions
		head := versions[len(versions)-1]
		if next := (lineageMark{head.Version, head.digest}); next != mark {
			l.accepted[id] = next
			l.unsaved = true
		}
	}
	return findings
}

// update refreshes and reports each problem once for as long as it lasts.
func (l *lineageGuard) update() error {
	l.refreshing.Lock()
	defer l.refreshing.Unlock()
	started := time.Now()
	manifests, findings, err := l.readManifests() // slow, so events are not made to wait
	l.mu.Lock()
	// Events cannot keep the engine rechecking for more than about a tenth of the time.
	l.nextRefresh = time.Now().Add(max(time.Second, 10*time.Since(started)))
	var fresh []lineageFinding
	if err != nil {
		if l.stats.LastError == "" {
			fresh = []lineageFinding{{kind: "dataset_lineage_check_failed", text: fmt.Sprintf(
				"The dataset lineage folder could not be checked: %s. New versions are not known, and earlier results stay in use.", err)}}
		}
		l.stats.LastError = err.Error()
	} else {
		findings = l.refresh(manifests, findings)
		l.stats.LastError, l.stats.CheckedAt = "", time.Now().UTC()
		current := make(map[lineageFinding]bool, len(findings))
		for _, f := range findings {
			if !l.reported[f] {
				fresh = append(fresh, f)
			}
			current[f] = true
		}
		l.reported = current
		if l.unsaved {
			if err = l.saveState(); err != nil {
				err = fmt.Errorf("save dataset lineage state: %w", err)
			}
			l.unsaved = err != nil
		}
	}
	l.mu.Unlock()
	for _, f := range fresh {
		l.report(f)
	}
	return err
}

func (l *lineageGuard) watch(ctx context.Context) {
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := l.update(); err != nil {
				l.warn("dataset lineage could not be rechecked; the last result stays in use", err)
			}
		}
	}
}

// compare checks one reported dataset hash and counts the outcome.
func (l *lineageGuard) compare(id, reported string, count bool) (kind, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	add := func(counter *int64) {
		if count {
			*counter++
		}
	}
	chain := l.chains[id]
	hash := lineageHash(reported)
	switch {
	case chain == nil && !l.broken[id]:
		add(&l.stats.Unverifiable)
		if l.stats.LastError != "" {
			return "dataset_lineage_unverifiable", "the lineage folder could not be checked"
		}
		if l.requireSigned {
			return "dataset_lineage_unverifiable", "no signed lineage manifest covers it"
		}
		return "", ""
	case chain == nil:
		add(&l.stats.Unverifiable)
		return "dataset_lineage_unverifiable", "its signed lineage is not trusted"
	case hash == "":
		add(&l.stats.Unverifiable)
		return "dataset_lineage_unverifiable", "the event does not report a SHA-256 hash"
	}
	head := chain[len(chain)-1]
	if hash == head.dataset {
		add(&l.stats.Verified)
		return "", ""
	}
	for _, old := range chain {
		if hash == old.dataset {
			add(&l.stats.Rollback)
			return "dataset_lineage_rollback", fmt.Sprintf("the reported content is signed version %d, but the current signed version is %d", old.Version, head.Version)
		}
	}
	if l.stats.LastError != "" { // it may be a new version that could not be read
		add(&l.stats.Unverifiable)
		return "dataset_lineage_unverifiable", "it matches no known signed version, and the lineage folder could not be checked for newer ones"
	}
	add(&l.stats.Mismatch)
	return "dataset_lineage_mismatch", fmt.Sprintf("the reported hash matches no signed version; the current signed version is %d", head.Version)
}

func (g *Guard) startLineage(ctx context.Context, settings map[string]interface{}) error {
	g.lineage.Store(nil)
	l, err := newLineageGuard(settings)
	if l == nil || err != nil {
		return err
	}
	l.report = func(f lineageFinding) {
		event := core.NewSecurityEvent(ModuleName, f.kind, core.SeverityHigh, f.text)
		if f.dataset != "" {
			event.Details["dataset_id"] = f.dataset
		}
		g.raiseLineage(event, f.kind, f.text)
	}
	l.warn = func(msg string, err error) { g.logger.Warn().Err(err).Msg(msg) }
	if l.stateFile == "" {
		g.logger.Warn().Msg("dataset lineage has no state_file; a rollback made while the engine is stopped cannot be detected")
	} else if len(l.accepted) == 0 {
		g.logger.Warn().Msg("dataset lineage has no earlier state; the versions found now become the starting point")
	}
	if err := l.update(); err != nil { // other protection must still start
		l.warn("dataset lineage could not be checked at start", err)
	}
	g.lineage.Store(l)
	go l.watch(ctx)
	return nil
}

// revisionReceipt identifies one complete observation matched to an
// independently verified local manifest. It never authorizes an action.
type revisionReceipt struct {
	digest, parent, source string
	version                int64
}

func (l *lineageGuard) revision(e *core.SecurityEvent) revisionReceipt {
	if !e.ObservationOnly || e.Sensor != nil || !l.requireSigned || l.stateFile == "" {
		return revisionReceipt{}
	}
	// The operator's signed history has no tenant or sensor dimension.
	for _, field := range []string{"tenant_id", "host_id", "workload_id", "sensor_id", "process_host", "hostname", "syslog_hostname"} {
		if _, present := e.Details[field]; present {
			return revisionReceipt{}
		}
	}
	id, _ := e.Details["dataset_id"].(string)
	source, _ := e.Details["source"].(string)
	reported, _ := e.Details["hash"].(string)
	if source == "" || source != e.Source || source == "external" || !referenceID(source) {
		return revisionReceipt{}
	}
	if _, present := e.Details["expected_hash"]; present {
		return revisionReceipt{}
	}
	if !l.refreshing.TryLock() {
		return revisionReceipt{}
	}
	defer l.refreshing.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	chain := l.chains[id]
	if len(chain) == 0 || l.broken[id] || l.unsaved || l.stats.LastError != "" || len(l.reported) != 0 || time.Since(l.stats.CheckedAt) > l.interval {
		return revisionReceipt{}
	}
	head := chain[len(chain)-1]
	if head.Source != source || head.dataset != lineageHash(reported) || head.digest == "" ||
		l.accepted[id] != (lineageMark{head.Version, head.digest}) {
		return revisionReceipt{}
	}
	return revisionReceipt{head.digest, head.ParentSHA256, head.Source, head.Version}
}

// checkLineage returns a receipt only for a synchronous decision. A pending
// or failed refresh cannot establish a confirmed transition.
func (g *Guard) checkLineage(event *core.SecurityEvent, state core.InputState) revisionReceipt {
	l := g.lineage.Load()
	id := getStringDetail(event, "dataset_id")
	if l == nil || id == "" {
		return revisionReceipt{}
	}
	hash := getStringDetail(event, "hash")
	if kind, _ := l.compare(id, hash, false); kind != "" {
		// A new version may have been published since the last check.
		l.mu.Lock()
		due := time.Now().After(l.nextRefresh)
		l.mu.Unlock()
		l.waitMu.Lock()
		running := l.checking
		if running || due {
			if len(l.waiting) >= maxLineageWaiting {
				l.waitMu.Unlock()
				g.lineageUndecided(l, event)
				return revisionReceipt{}
			}
			l.checking = true
			l.waiting = append(l.waiting, event)
			l.waitMu.Unlock()
			if !running {
				g.recheckLineage(l)
			}
			return revisionReceipt{}
		}
		l.waitMu.Unlock()
	}
	if g.judgeLineage(l, event) && state == core.InputReported {
		return l.revision(event)
	}
	return revisionReceipt{}
}

// recheckLineage reads the folder again and then judges the events that wait for
// it. A slow folder must not hold up other events.
func (g *Guard) recheckLineage(l *lineageGuard) {
	take := func(finished bool) []*core.SecurityEvent {
		l.waitMu.Lock()
		defer l.waitMu.Unlock()
		events := l.waiting
		l.waiting = nil
		if finished {
			l.checking = false
		}
		return events
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		overdue := time.AfterFunc(lineageCheckLimit, func() {
			for _, event := range take(false) {
				g.lineageUndecided(l, event)
			}
		})
		defer overdue.Stop()
		if err := l.update(); err != nil {
			l.warn("dataset lineage could not be rechecked; the last result stays in use", err)
		}
		for _, event := range take(true) {
			g.judgeLineage(l, event)
		}
	}()
	select {
	case <-done:
	case <-time.After(lineageEventWait):
	}
}

func (g *Guard) judgeLineage(l *lineageGuard, event *core.SecurityEvent) bool {
	id := getStringDetail(event, "dataset_id")
	if kind, text := l.compare(id, getStringDetail(event, "hash"), true); kind != "" {
		g.raiseLineage(event, kind, fmt.Sprintf("Dataset %q could not be matched to its signed lineage: %s. The hash is as reported by the event.", truncate(id, 128), text))
		return false
	}
	return true
}

// lineageUndecided reports an event that no finished check of the folder covers.
func (g *Guard) lineageUndecided(l *lineageGuard, event *core.SecurityEvent) {
	l.mu.Lock()
	l.stats.Unverifiable++
	l.mu.Unlock()
	g.raiseLineage(event, "dataset_lineage_unverifiable", fmt.Sprintf(
		"Dataset %q could not be checked: reading the lineage folder takes too long.", truncate(getStringDetail(event, "dataset_id"), 128)))
}

func (g *Guard) raiseLineage(event *core.SecurityEvent, kind, text string) {
	severity, title := core.SeverityHigh, "Dataset Lineage Check Failed"
	switch kind {
	case "dataset_lineage_signature_invalid":
		title = "Dataset Lineage Signature Invalid"
	case "dataset_lineage_rollback":
		title = "Dataset Rolled Back to an Older Version"
	case "dataset_lineage_fork":
		title = "Dataset Lineage Fork"
	case "dataset_lineage_broken":
		title = "Dataset Lineage Chain Broken"
	case "dataset_lineage_mismatch":
		title = "Dataset Does Not Match Signed Lineage"
	case "dataset_lineage_check_failed":
		title = "Dataset Lineage Folder Could Not Be Checked"
	case "dataset_lineage_unverifiable":
		severity, title = core.SeverityMedium, "Dataset Lineage Not Verified"
	}
	// Reported hashes and file findings never authorize a local response.
	observed := *event
	observed.ObservationOnly = true
	g.raiseAlert(&observed, severity, title, text, kind)
}
