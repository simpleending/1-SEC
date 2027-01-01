package ransomware

import (
	"cmp"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// readableEndings are documents that hold something a person can use. Random
// bytes under such a name do not fit.
var readableEndings = wordSet(`
	doc docx docm dot dotx xls xlsx xlsm xlsb ppt pptx pps ppsx odt ods odp odg rtf pdf txt csv tsv md html htm xml json yaml yml log ini sql
	jpg jpeg png gif bmp tif tiff webp heic psd ai svg cr2 cr3 nef arw dng indd dwg dxf
	mp3 m4a wav flac ogg mp4 mov avi mkv wmv mpg mpeg webm
	zip rar 7z gz tar eml msg pst ost mbox vcf ics
	db sqlite sqlite3 mdb accdb mdf ldf kdbx epub pages numbers
	c h cpp cs go java js ts py rb php rs sh ps1 css ipynb vmdk vhdx vdi qcow2`)

// docBurst counts the files that were lost in one folder tree until nothing
// happens for ten minutes.
type docBurst struct {
	start, last time.Time
	lost        int // could be read before, and now hold random bytes
	certain     int // of these, text or a known format
	erased      int // of the lost ones, deleted afterwards without a copy
	tool        int // now in the format of a known encryption program, or in one without a mark
	bytes       int64
	kinds       map[string]int // endings that the lost files had
	endings     map[string]int // endings that were added
	folders     map[string]int
	example     string
	some        []string
	names       map[uint64]bool // old and new names of lost files, to prove who had them open
	programs    map[[2]uint64]*docProgram

	loose      map[string]int // new random files that stand for no known file, by ending
	looseSince time.Time
	swaps      map[uint32]folderSwap
	replaced   int // new random files and lost readable ones that fit together, folder by folder

	strange map[string]map[string]int // files that were only renamed: new ending, old endings

	found    *core.ProcessRun // what the search for the program brought
	search   time.Time        // when it began
	searched bool             // at least one search has ended
	searches int
	pause    time.Time // no new search before this
	told     core.Severity
	decoy    bool               // told only because of an encrypted decoy file
	touched  bool               // told that a decoy changed, without proof of an attack
	proven   map[[2]uint64]bool // programs for which an alert had the proof that a stop needs
}

// folderSwap counts new random files and readable ones that disappeared in one
// folder. Apart they are ordinary: a backup writes its pieces in one folder, and
// a person empties another one.
type folderSwap struct{ came, went int }

func (b *docBurst) swap(dir uint32, came, went int) {
	s, ok := b.swaps[dir]
	if !ok && len(b.swaps) >= 4096 {
		return
	}
	b.replaced -= min(s.came, s.went)
	s.came, s.went = s.came+came, s.went+went
	b.replaced += min(s.came, s.went)
	b.swaps[dir] = s
}

type docProgram struct {
	run   core.ProcessRun
	files int
}

func runKey(run *core.ProcessRun) [2]uint64 { return [2]uint64{uint64(run.PID), run.Start} }

// docFinding is one alert about one attack.
type docFinding struct {
	severity core.Severity
	title    string
	kind     string
	text     string
	folder   string
	files    int
	seconds  int
	run      *core.ProcessRun
	endings  string
	names    []string // some of the lost files, old and new names
	note     string   // one of the ransom notes
}

func (w *documentWatch) burst(root *docRoot, now time.Time) *docBurst {
	b := root.burst
	if b == nil || now.Sub(b.last) >= burstQuiet {
		b = &docBurst{start: now, looseSince: now, kinds: map[string]int{}, endings: map[string]int{}, folders: map[string]int{}, programs: map[[2]uint64]*docProgram{}, loose: map[string]int{}, swaps: map[uint32]folderSwap{}, strange: map[string]map[string]int{}, names: map[uint64]bool{}, proven: map[[2]uint64]bool{}}
		root.burst = b
	}
	b.last = now
	return b
}

func (b *docBurst) note(path string) {
	if dir := filepath.Dir(path); len(b.folders) < 1000 || b.folders[dir] > 0 {
		b.folders[dir]++
	}
}

func bump(m map[string]int, key string) {
	if len(m) < 64 || m[key] > 0 {
		m[key]++
	}
}

// lose counts one file that can no longer be read.
func (w *documentWatch) lose(root *docRoot, c docChange, before, after content, size int64, now time.Time) []docFinding {
	b := w.burst(root, now)
	name := cmp.Or(c.old, c.path)
	kind, added := strings.ToLower(pathExtension(name)), strings.ToLower(pathExtension(c.path))
	if c.old == "" && strangeEnding(kind) { // renamed first, then encrypted
		added = kind
		kind = strings.ToLower(pathExtension(name[:len(name)-len(kind)]))
	}
	if after == contentRandom { // remembered, so that the program and a later deletion can be tied to it
		key := w.key(c.path)
		if f, ok := w.files[key]; ok {
			f.kind = contentLost
			w.files[key] = f
		}
	}
	if after == contentEncrypted || added == ".br" && kind != added { // brotli has no mark
		b.tool++
	} else {
		w.lostFiles++
		b.lost++
		b.bytes += size
		if before != contentOther {
			b.certain++
		}
	}
	bump(b.kinds, kind)
	if added != kind && added != "" {
		bump(b.endings, added)
	}
	b.note(c.path)
	b.example = name
	if len(b.some) < 40 {
		b.some = append(b.some, shareName(name))
	}
	if w.search != nil && len(b.names) < 20_000 {
		b.names[w.key(name)], b.names[w.key(c.path)] = true, true
	}
	if c.run != nil {
		key := runKey(c.run)
		p := b.programs[key]
		if p == nil && len(b.programs) < 4096 {
			p = &docProgram{run: *c.run}
			b.programs[key] = p
		}
		if p != nil {
			p.files++
		}
	}
	if b.lost >= max(2, w.limit/2) && b.found == nil && b.searches < maxSearches && !now.Before(b.pause) && w.search != nil && c.run == nil {
		b.searches++
		b.pause = now.Add(time.Hour) // until this one has ended
		if b.search.IsZero() {
			b.search = now
		}
		folder := filepath.Clean(root.path)
		w.run(func() { w.find(root, b, folder) })
	}
	return w.evaluate(root, now)
}

// find asks the system which program writes there, where changes come without
// the name of the program.
func (w *documentWatch) find(root *docRoot, b *docBurst, folder string) {
	run, ok := w.search.find(w.ctx, folder, b.start, func(path string) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return b.names[w.key(path)]
	})
	w.mu.Lock()
	if ok {
		b.found = &run
	}
	b.searched, b.pause = true, w.now().Add(searchPause)
	found := w.evaluate(root, w.now())
	w.mu.Unlock()
	w.send(found)
}

// notCaught says why a name is missing where the system does not give it.
const notCaught = "This system does not say who changed a file, and the engine did not catch a program with these files open."

// A long attack gets more than one search, with a pause between them.
const (
	maxSearches = 6
	searchPause = 5 * time.Second
)

// searchTime is how long an alert waits for the name of the program.
const searchTime = 6 * time.Second

// program names who did it, when one program did most of it. A script that
// starts a new program for each file is the parent of all of them.
func (b *docBurst) program(limit int) (*core.ProcessRun, string) {
	if b.found != nil {
		return b.found, ""
	}
	var best *docProgram
	parents := map[uint32]int{}
	names := map[string]int{}
	for _, p := range b.programs {
		if best == nil || p.files > best.files {
			best = p
		}
		parents[p.run.Parent] += p.files
		names[p.run.Name] += p.files
	}
	total := b.lost + b.tool
	if best == nil {
		return nil, ""
	}
	if best.files >= limit && 2*best.files >= total {
		return &best.run, ""
	}
	parent := slices.MaxFunc(slices.Collect(maps.Keys(parents)), func(a, b uint32) int { return parents[a] - parents[b] })
	often := slices.MaxFunc(slices.Collect(maps.Keys(names)), func(a, b string) int { return names[a] - names[b] })
	if parents[parent] >= limit && 2*parents[parent] >= total && parent > 1 {
		if run, err := core.FindProcess(parent); err == nil && scriptHost[strings.TrimRight(run.Name, "0123456789.")] {
			return &run, often
		}
	}
	return nil, often
}

// scriptHost are programs that run a script, so stopping them ends its loop.
var scriptHost = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "fish": true, "busybox": true, "python": true, "perl": true, "ruby": true, "node": true, "php": true, "xargs": true, "find": true, "make": true, "parallel": true}

// evaluate decides whether there is something new to tell.
func (w *documentWatch) evaluate(root *docRoot, now time.Time) []docFinding {
	b := root.burst
	if b == nil || now.Sub(b.last) >= burstQuiet {
		return nil
	}
	run, helper := b.program(w.limit)
	need := w.limit
	if run == nil {
		need = 2 * w.limit // without a program this could be several things at once
	}
	f := docFinding{kind: "mass_encryption", title: "Documents Are Being Encrypted [T1486]", files: b.lost, run: run}
	loose, dominant := 0, ""
	for ending, n := range b.loose {
		loose += n
		if n > b.loose[dominant] || dominant == "" && ending != "" {
			dominant = ending
		}
	}
	left := b.lost - b.erased
	switch {
	case min(b.certain, left) >= need:
		f.severity = core.SeverityCritical
	case b.certain > 0 && left >= 4*w.limit && len(b.kinds) >= 3:
		f.severity = core.SeverityHigh
	case dominant != "" && isRansomwareExtension("x"+dominant) && !wordEndings[dominant] && b.loose[dominant] >= familyFiles:
		f.severity, f.kind, f.title = core.SeverityCritical, "ransomware_extension", "Ransomware Extension Detected [T1486]"
		f.files = b.loose[dominant]
		f.text = fmt.Sprintf("%d new files hold only random data and end with %s, which belongs to known ransomware.", f.files, dominant)
	case b.replaced >= max(20, 2*w.limit):
		f.files, f.severity = b.replaced, core.SeverityMedium
		f.text = fmt.Sprintf("%d new files hold only random data, and as many readable files disappeared from the same folders. Ransomware that invents new names does this. Moving files into an encrypted store can do it too.", b.replaced)
		if 5*b.loose[dominant] >= 4*loose && dominant != "" && strangeEnding(dominant) {
			f.severity = core.SeverityHigh
			f.text += " Nearly all new names end with " + core.PlainText(dominant, 40) + "."
		}
	case b.erased >= max(20, 2*w.limit):
		f.severity, f.kind, f.title, f.files = core.SeverityMedium, "files_erased", "Many Files Were Overwritten And Deleted [T1485]", b.erased
		f.text = fmt.Sprintf("%d readable files were overwritten with random data and then deleted. Programs for safe deletion do this on purpose. An attacker who destroys data does it too.", b.erased)
	case b.tool >= max(20, 2*w.limit):
		f.severity, f.kind, f.title, f.files = core.SeverityMedium, "encrypted_with_tool", "Files Were Encrypted With A Known Tool [T1486]", b.tool
		f.text = fmt.Sprintf("%d files are now in the format of an encryption program such as gpg, and the readable files are gone. People do this on purpose. Attackers use the same programs, so ask who did it.", b.tool)
	default:
		ending, n, kinds := b.renamed()
		if n < renamedFiles || b.lost > 0 || now.Sub(b.last) < 5*time.Second {
			return nil
		}
		f.files, f.severity, f.kind, f.title = n, core.SeverityMedium, "strange_ending", "Many Files Got An Unknown Ending [T1486]"
		if kinds >= 3 {
			f.severity = core.SeverityHigh
		}
		f.text = fmt.Sprintf("%d files of %d kinds got the ending %s. Those that were read still hold their content, so it may be a program that marks finished files. Some ransomware renames first.", n, kinds, core.PlainText(ending, 40))
	}
	named := run != nil
	certain := f.kind == "mass_encryption" && f.severity == core.SeverityCritical
	proof := certain && named && !b.proven[runKey(run)]
	// An earlier alert must not hide a program that nothing has allowed to stop yet.
	if f.severity <= b.told && !proof && !(certain && !named && b.decoy) {
		return nil
	}
	if !named && w.search != nil && f.severity == core.SeverityCritical && !b.search.IsZero() && !b.searched && now.Sub(b.search) < searchTime {
		return nil // the name is worth this short wait
	}
	b.told, b.decoy = max(b.told, f.severity), false
	if proof {
		b.proven[runKey(run)] = true
	}
	w.alerts++
	took := max(b.last.Sub(b.start), 0)
	f.seconds = int(took.Round(time.Second) / time.Second)
	span := "within " + took.Round(time.Second).String()
	if took < time.Second {
		span = "within one second"
	}
	f.folder = b.folder(root.path)
	f.endings = commonKeys(b.endings, 3)
	if f.text == "" {
		f.text = fmt.Sprintf("%d files that could be read before hold only random data now (%s).", b.lost, commonKeys(b.kinds, 5))
		if f.endings != "" {
			f.text += " New ending: " + core.PlainText(f.endings, 80) + "."
		}
	}
	where := f.folder
	if len(b.folders) > 1 {
		where += fmt.Sprintf(" (%d folders)", len(b.folders))
	}
	f.text = fmt.Sprintf("In %s, %s: %s", where, span, f.text)
	if b.example != "" {
		f.text += " For example: " + b.example + "."
	}
	switch {
	case run != nil && helper != "":
		f.text += fmt.Sprintf(" Program: %s (process %d, %s), which started %s for each file.", run.Name, run.PID, cmp.Or(run.Path, "file unknown"), helper)
	case run != nil:
		f.text += fmt.Sprintf(" Program: %s (process %d, %s).", run.Name, run.PID, cmp.Or(run.Path, "file unknown"))
	case helper != "":
		f.text += " Program: several short runs, mostly " + helper + "."
	case w.search != nil:
		f.text += " Program: unknown. " + notCaught
	default:
		f.text += " Program: unknown."
	}
	if now.Sub(b.last) < 5*time.Second {
		f.text += " It was still going on when this was written; the status shows the latest number."
	}
	f.names = slices.Clone(b.some)
	return []docFinding{f}
}

// renamed gives the strange ending that most files got.
func (b *docBurst) renamed() (ending string, files, kinds int) {
	for e, from := range b.strange {
		n := 0
		for _, c := range from {
			n += c
		}
		if n > files {
			ending, files, kinds = e, n, len(from)
		}
	}
	return ending, files, kinds
}

// folder is the one folder that holds nearly all lost files, or the whole tree.
func (b *docBurst) folder(root string) string {
	total, most, at := 0, 0, root
	for dir, n := range b.folders {
		if total += n; n > most {
			most, at = n, dir
		}
	}
	if 5*most >= 4*total {
		return at
	}
	return root
}

func commonKeys(m map[string]int, limit int) string {
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Or(m[b]-m[a], strings.Compare(a, b)) })
	out := make([]string, 0, limit)
	for _, k := range keys[:min(len(keys), limit)] {
		out = append(out, cmp.Or(k, "no ending"))
	}
	if len(keys) > limit {
		out = append(out, "and others")
	}
	return strings.Join(out, ", ")
}

// decoySign is what a changed decoy file means together with the folder around it.
type decoySign struct {
	by    *core.ProcessRun
	lost  int  // files in the folder that hold only random data now
	proof bool // this program encrypts, so it may be stopped
	tell  bool // false when an earlier alert has said it
}

// decoyTouched ties a changed decoy file to the attack in the same folder.
// Deleting or renaming a decoy is a warning but no proof: the real encryption can
// still follow, by this program or by another one.
func (w *documentWatch) decoyTouched(path string, run *core.ProcessRun, encrypted bool) decoySign {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, root := w.rootOf(path)
	if root == nil {
		return decoySign{by: run, proof: run != nil && encrypted, tell: true}
	}
	b := w.burst(root, w.now())
	s := decoySign{by: run, lost: b.lost}
	if run == nil {
		s.by, _ = b.program(w.limit)
	}
	if s.by != nil {
		own := 0
		if p := b.programs[runKey(s.by)]; p != nil {
			own = p.files
		} else if b.found != nil && runKey(b.found) == runKey(s.by) {
			own = b.lost
		}
		s.proof = encrypted || min(own, b.lost-b.erased) >= max(2, w.limit/2)
	}
	switch {
	case s.proof:
		s.tell = !b.proven[runKey(s.by)]
	case b.told >= core.SeverityCritical:
	case encrypted:
		s.tell = true
	default:
		s.tell = s.by != nil || !b.touched
	}
	return s
}

// decoyTold remembers an alert about a decoy file, when it has gone out. Only one
// with proof stands for the encryption that this program does afterwards.
func (w *documentWatch) decoyTold(path string, s decoySign) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, root := w.rootOf(path)
	if root == nil {
		return
	}
	b := w.burst(root, w.now())
	b.touched = true
	if s.proof {
		b.decoy = b.decoy || b.told < core.SeverityCritical
		b.told = core.SeverityCritical
		b.proven[runKey(s.by)] = true
	}
}
