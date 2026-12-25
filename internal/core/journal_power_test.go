package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Power can go away at any byte. The journal must open again with all records
// that were reported as saved, and it must say that something was torn.
func TestAuditJournalAfterAPowerCut(t *testing.T) {
	record := AuditEvent{Kind: "engine_start", Actor: "engine", Action: "1"}
	for name, damage := range map[string]func(whole []byte) []byte{
		"header cut to one byte":   func(b []byte) []byte { return b[:1] },
		"header cut in the middle": func(b []byte) []byte { return b[:40] },
		"new file of zeros":        func(b []byte) []byte { return make([]byte, 5000) },
		"zeros at the end":         func(b []byte) []byte { return append(b, make([]byte, 100)...) },
		"many zeros at the end":    func(b []byte) []byte { return append(b, make([]byte, 300<<10)...) },
		"half a record":            func(b []byte) []byte { return append(b, `{"record":{"ver`...) },
		"half a record and zeros":  func(b []byte) []byte { return append(append(b, `{"record":{"ver`...), make([]byte, 200<<10)...) },
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "eng.jsonl")
		j, err := openAuditJournal(dir, "eng", true, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := j.append(record); err != nil {
			t.Fatal(err)
		}
		j.Close()
		whole, _ := os.ReadFile(path)
		broken := damage(append([]byte(nil), whole...))
		if err := os.WriteFile(path, broken, 0o600); err != nil {
			t.Fatal(err)
		}
		want := 1
		if len(broken) < len(whole) || broken[0] == 0 {
			want = 0
		}
		for round := range 2 {
			if j, err = openAuditJournal(dir, "eng", true, 1<<20); err != nil {
				t.Errorf("%s: %v", name, err)
				break
			}
			if len(j.records) != want+round || (len(j.unfinished) > 0) != (round == 0) {
				t.Errorf("%s, opened %d times: %d records, %d torn bytes", name, round+1, len(j.records), len(j.unfinished))
			}
			if _, err := j.append(record); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			j.Close()
		}
	}
	// Something else in its place is not repaired.
	for name, content := range map[string][]byte{
		"another file": []byte("name;amount"),
		"long line":    append(make([]byte, 3000), make([]byte, auditRecordLimit)...),
	} {
		dir := t.TempDir()
		for i := range content {
			if content[i] == 0 {
				content[i] = 'x'
			}
		}
		_ = os.WriteFile(filepath.Join(dir, "eng.jsonl"), content, 0o600)
		if j, err := openAuditJournal(dir, "eng", true, 1<<20); err == nil {
			j.Close()
			t.Errorf("%s was taken for a journal", name)
		}
	}
}
