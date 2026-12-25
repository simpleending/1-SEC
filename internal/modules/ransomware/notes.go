package ransomware

import (
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// ransomNoteName is a file name that says what happened. Names such as readme
// or warning need more than that.
var ransomNoteName = regexp.MustCompile(`(?i)decrypt|ransom([_ -]*(note|info|message|demand|letter|instructions?)|[^a-z]|$)|(restore|recover|your|back)[ _-]*(my|your|all)?[ _-]*files|files?[ _-]*(are[ _-]*)?(encrypted|locked)|how[ _-]*to[ _-]*(get[ _-]*)?(your[ _-]*)?(files[ _-]*)?(recover|restore|back)|restore[ _-]*data|^[_!#+$@]+read[ _-]?me`)

const manyNotes = 20 // folders that got a file of the same name within ten minutes

// noteWatch remembers which hosts show signs of encryption, and where files
// with the name of a possible note appeared.
type noteWatch struct {
	mu      sync.Mutex
	signs   *lru.Cache[string, time.Time]
	folders *lru.Cache[string, *noteFolders]
}

type noteFolders struct {
	since time.Time
	names map[string]bool
}

func newNoteWatch() *noteWatch {
	signs, _ := lru.New[string, time.Time](10000)
	folders, _ := lru.New[string, *noteFolders](4096)
	return &noteWatch{signs: signs, folders: folders}
}

func (w *noteWatch) sign(host string) { w.signs.Add(host, time.Now()) }

func (w *noteWatch) encrypting(host string) bool {
	at, ok := w.signs.Get(host)
	return ok && time.Since(at) < time.Hour
}

// folder counts the folders with this file name. Each number comes once.
func (w *noteWatch) folder(host, path string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	name := fileName(path)
	key := host + "\x00" + strings.ToLower(name)
	f, ok := w.folders.Get(key)
	if !ok || time.Since(f.since) > 10*time.Minute {
		f = &noteFolders{since: time.Now(), names: map[string]bool{}}
		w.folders.Add(key, f)
	}
	folder := path[:len(path)-len(name)]
	if f.names[folder] || len(f.names) >= manyNotes {
		return 0
	}
	f.names[folder] = true
	return len(f.names)
}

func fileName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

func reportingHost(event *core.SecurityEvent) string {
	for _, name := range []string{getStringDetail(event, "host_id"), event.SourceIP} {
		if name != "" {
			return name
		}
	}
	return event.Source
}
