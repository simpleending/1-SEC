package ransomware

// Reads new text and HTML files in the watched document folders. A ransom note
// is the same short text in one folder after the other. Names alone say little,
// so the words decide.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"html"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxNoteFile    = 1 << 20 // a larger file is no note
	maxNoteRead    = 64 << 10
	noteFolderNeed = 5  // folders with the same note
	noteFolderSoon = 2  // the same, while files are being encrypted
	maxNoteTexts   = 64 // different texts with such words at the same time
	maxNotesTold   = 10 // texts and names that had an alert lately
)

var noteEndings = map[string]bool{".txt": true, ".html": true, ".htm": true, ".hta": true, ".rtf": true, ".md": true, "": true}

var (
	// Two searches: as one, a page of <style> without an end is read again for each.
	noteCode   = regexp.MustCompile(`(?s)<(?:style|script)\b.*?</(?:style|script)>`)
	noteTags   = regexp.MustCompile(`<[^>]*>`)
	noteNumber = regexp.MustCompile(`\S*[0-9]\S*`)

	// The text has to say that the reader's files were taken.
	noteClaim = regexp.MustCompile(`\b(?:your|all)\b[^.!?]{0,80}\b(?:files?|data|documents?|databases?|photos|backups?|network|servers?|systems?|computers?|company|infrastructure)\b[^.!?]{0,80}\b(?:encrypted|crypted|locked|stolen|exfiltrated|downloaded|compromised|leaked)\b|` +
		`\b(?:encrypted|locked|stolen|exfiltrated|downloaded)\b[^.!?]{0,40}\b(?:your|all)\b[^.!?]{0,40}\b(?:files|data|documents|databases?|photos|backups?|network|servers?|systems?)\b|` +
		`\byour (?:files|data|documents)\b[^a-z]{1,10}(?:they|everything)\b[^.!?]{0,60}\b(?:encrypted|locked|stolen)\b`)
	// It wants something, in a way that no honest program asks for it.
	noteDemand = regexp.MustCompile(`\bransom\b|\bbitcoins?\b|\bbtc\b|\bmonero\b|\bxmr\b|\bcryptocurrenc|\b(?:pay|buy|purchase|price|cost)\b[^.!?]{0,60}\b(?:decrypt\w*|private key|unique key)|` +
		`\.onion\b|\btor browser\b|\btorproject\b|\bq?tox(?: id| chat|\.chat)?\b|\bsession messenger\b|\bgetsession\b|\bonionmail\b|` +
		`\bdecrypt\b[^.!?]{0,60}\b(?:for free|free of charge|as (?:a )?(?:guarantee|proof))`)
	noteRescue = regexp.MustCompile(`\bdecrypt(?:or|er|ion|ing)?\b|\b(?:recover|restore|return|get back)\b[^.!?]{0,40}\b(?:files|data|network|documents|systems?)\b|\bfiles back\b`)
	noteThreat = regexp.MustCompile(`\bdo not\b[^.!?]{0,60}\b(?:rename|modify|edit|delete|decrypt|recover|restore|shut ?down|turn off|reboot|contact|call|involve|third)|\bdon'?t\b[^.!?]{0,60}\b(?:rename|modify|edit|delete|decrypt|recover|restore|contact|call)|` +
		`\bwill be\b[^.!?]{0,40}\b(?:published|leaked|sold|destroyed|doubled|deleted|lost)|\bthird[- ]party\b[^.!?]{0,40}\b(?:software|tools?|decrypt\w*)|\b(?:publish|leak|sell)\b[^.!?]{0,40}\b(?:your|data|files)\b|\bpolice\b|\bfbi\b`)
)

// plainNote makes one line of lower-case words.
func plainNote(data []byte) string {
	if len(data) >= 2 && (data[0] == 0xff && data[1] == 0xfe || data[0] == 0xfe && data[1] == 0xff) { // Windows writes this too
		var order binary.ByteOrder = binary.LittleEndian
		if data[0] == 0xfe {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, len(data)/2)
		for at := 2; at+1 < len(data); at += 2 {
			units = append(units, order.Uint16(data[at:]))
		}
		data = []byte(string(utf16.Decode(units)))
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return ""
	}
	text := strings.ToLower(strings.ToValidUTF8(string(data), " "))
	if strings.Contains(text, "<") {
		text = html.UnescapeString(noteTags.ReplaceAllString(noteCode.ReplaceAllString(text, " "), " "))
	}
	text = strings.ReplaceAll(text, "\u2019", "'")
	return strings.Join(strings.Fields(text), " ")
}

// demandsRansom reports whether a text is written like a ransom note: it says
// that the files are taken, asks for money or offers a hidden way to talk, and
// promises a rescue or threatens.
func demandsRansom(text string) bool {
	return noteClaim.MatchString(text) && noteDemand.MatchString(text) && (noteRescue.MatchString(text) || noteThreat.MatchString(text))
}

// readNote returns the words of a file that reads like a ransom note, or "".
func readNote(path string, size int64) string {
	if size < 40 || size > maxNoteFile || !noteEndings[strings.ToLower(pathExtension(path))] {
		return ""
	}
	f, err := openSample(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxNoteRead))
	if err != nil {
		return ""
	}
	if text := plainNote(data); demandsRansom(text) {
		return text
	}
	return ""
}

// noteText follows one text through the folders.
type noteText struct {
	first   time.Time
	folders map[uint32]bool
}

// noteFound counts a new file that reads like a ransom note. Numbers are left
// out of the comparison, because each victim gets one.
func (w *documentWatch) noteFound(root *docRoot, c docChange, text string) []docFinding {
	now := w.now()
	same := []string{maphashText(w.seed, noteNumber.ReplaceAllString(text, ""))}
	if name := fileName(c.path); ransomNoteName.MatchString(name) {
		same = append(same, "name "+strings.ToLower(name))
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.notesRead++
	// The same wave goes on. Another note must not keep it quiet.
	goesOn := false
	for key, at := range w.notesTold {
		if now.Sub(at) >= burstQuiet {
			delete(w.notesTold, key)
		} else if slices.Contains(same, key) {
			w.notesTold[key], goesOn = now, true
		}
	}
	if goesOn {
		return nil
	}
	for key, n := range w.notes {
		if now.Sub(n.first) > burstQuiet {
			delete(w.notes, key)
		}
	}
	folders := 0
	for _, key := range same {
		n := w.notes[key]
		if n == nil {
			if len(w.notes) >= maxNoteTexts {
				continue
			}
			n = &noteText{first: now, folders: map[uint32]bool{}}
			w.notes[key] = n
		}
		n.folders[w.dirKey(c.path)] = true // ends with the alert, so it stays small
		folders = max(folders, len(n.folders))
	}
	encrypting := root.burst != nil && root.burst.lost >= 2
	if !encrypting && (folders < noteFolderNeed || len(w.notesTold) >= maxNotesTold) || folders < noteFolderSoon {
		return nil
	}
	for _, key := range same {
		w.notesTold[key] = now
		delete(w.notes, key)
	}
	w.alerts++
	f := docFinding{kind: "ransom_note", title: "Ransom Notes Are Being Written [T1486]", severity: core.SeverityHigh, folder: filepath.Dir(c.path), note: c.path, files: folders, run: c.run, names: []string{shareName(c.path)}}
	f.text = fmt.Sprintf("The same new text that demands a ransom was written to %d folders within ten minutes, for example: %s.", folders, c.path)
	if encrypting {
		f.severity = core.SeverityCritical
		f.text += " Files in the same tree are being encrypted."
	} else {
		f.text += " Copied examples for a training do this too, so open one and read it. Do not write to the address in it."
	}
	if c.run != nil {
		f.text += fmt.Sprintf(" Program: %s (process %d).", c.run.Name, c.run.PID)
	}
	return []docFinding{f}
}

func maphashText(seed maphash.Seed, text string) string {
	return fmt.Sprintf("text %x", maphash.String(seed, text))
}
