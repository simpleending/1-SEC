package core

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var archiveCleanEvery = time.Hour

func isArchiveFile(e os.DirEntry) bool {
	return e.Type().IsRegular() && strings.HasPrefix(e.Name(), "1sec-archive-") &&
		(strings.HasSuffix(e.Name(), ".ndjson") || strings.HasSuffix(e.Name(), ".ndjson.gz"))
}

// cleanUp measures the archive and deletes what is over keep_days and keep_mb,
// the oldest files first. Without these settings it deletes nothing. It never
// touches the file in use or a file that the archiver did not name.
func (a *Archiver) cleanUp(now time.Time) {
	type file struct {
		path string
		size int64
		at   time.Time
	}
	entries, err := os.ReadDir(a.cfg.Dir)
	if err != nil {
		a.logger.Warn().Err(err).Msg("the archive could not be measured")
		return
	}
	a.mu.Lock()
	current := ""
	if a.currentFile != nil {
		current = a.currentPath
	}
	a.mu.Unlock()
	var files []file
	var total int64
	count := 0
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !isArchiveFile(e) {
			continue
		}
		total += info.Size()
		count++
		if path := filepath.Join(a.cfg.Dir, e.Name()); path != current {
			files = append(files, file{path, info.Size(), info.ModTime()}) // the time of its newest record
		}
	}
	slices.SortFunc(files, func(x, y file) int { return cmp.Or(x.at.Compare(y.at), strings.Compare(x.path, y.path)) })
	deleted, freed := 0, int64(0)
	for _, f := range files {
		old := a.cfg.KeepDays > 0 && now.Sub(f.at) > days(a.cfg.KeepDays)
		large := a.cfg.KeepMB > 0 && total > megabytes(a.cfg.KeepMB)
		if !old && !large {
			break
		}
		if err := os.Remove(f.path); err != nil {
			a.logger.Warn().Err(err).Msg("an old archive file could not be deleted")
			continue
		}
		total -= f.size
		freed += f.size
		count--
		deleted++
	}
	if deleted > 0 {
		a.logger.Info().Int("files", deleted).Int64("bytes", freed).Int("keep_days", a.cfg.KeepDays).Int("keep_mb", a.cfg.KeepMB).
			Msg("old archive files deleted")
	}
	a.mu.Lock()
	a.filesDeleted += int64(deleted)
	a.filesStored, a.bytesStored = count, total
	a.mu.Unlock()
}
