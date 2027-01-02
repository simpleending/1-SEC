package collect

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Cloud services also deliver finished files: every few minutes a new name,
// often packed, and the whole file is one line without an end. Following the
// end of a file finds nothing there, so these are read from start to end. Some
// still grow: Azure adds to one file for an hour. Then only the new records count.

const (
	maxPackedFile   = 64 << 20  // CloudTrail starts a new file long before this
	maxUnpackedFile = 256 << 20 // a small packed file can unpack to any size
	maxFolderFiles  = 50000     // looked at and remembered

	// A file that is here at the start can still grow if it changed lately.
	growTime    = 2 * time.Hour
	maxGrowings = 200
	maxGrowing  = 1 << 30 // bytes of them all
)

// wholeFilePause is the time between two looks into the folders. A file is read
// when it did not change between two looks. Tests shorten it.
var wholeFilePause = 5 * time.Second

type fileMark struct {
	size int64
	at   time.Time
}

// filePlace tells how far a file was read. The sum over those records shows
// whether a changed file is the same one with more in it.
type filePlace struct {
	records int
	sum     [sha256.Size]byte
}

func (c *JSONLogCollector) startWholeFiles(parent context.Context, send func(*core.SecurityEvent) bool, logger zerolog.Logger) error {
	found, crowded, err := finishedFiles(c.path)
	if err != nil && len(found) == 0 {
		return err
	}
	done, seen, places := map[string]fileMark{}, map[string]fileMark{}, map[string]filePlace{}
	var growing []string
	if parent.Value(fromStartKey{}) == nil {
		done = found
		total := int64(0)
		for _, path := range slices.Backward(oldestFirst(found)) {
			total += found[path].size
			if time.Since(found[path].at) > growTime || len(growing) == maxGrowings || total > maxGrowing {
				break
			}
			growing = append(growing, path)
		}
		logger.Info().Int("files", len(found)).Str("prior_file_coverage", "unknown").
			Msg("files that are already here are not read; new ones are")
	}
	counters, _ := parent.Value(fileCountersKey{}).(*fileCounters)
	evidence := counters.start()
	if evidence != nil {
		evidence.source, _ = parent.Value(sourceWitnessKey{}).(*sourceWitness)
	}
	ctx, cancel := context.WithCancel(parent)
	stopped, pause := make(chan struct{}), wholeFilePause
	c.stop = func() {
		cancel()
		<-stopped
	}
	go func() {
		defer close(stopped)
		defer evidence.stop()
		for _, path := range growing {
			if ctx.Err() == nil {
				places[path] = c.readWholeFile(ctx, path, filePlace{}, done[path], nil, nil, zerolog.Nop())
			}
		}
		warned := false
		for {
			if crowded && !warned {
				logger.Error().Int("limit", maxFolderFiles).Msg("log_path names too many files; some are not read. Name fewer folders, or move old files away")
			}
			warned = crowded
			evidence.health(err != nil || crowded)
			for _, path := range oldestFirst(found) {
				now := found[path]
				if done[path] == now {
					continue
				}
				if seen[path] != now { // it may still be written
					seen[path] = now
					continue
				}
				done[path] = now
				if places[path] = c.readWholeFile(ctx, path, places[path], now, evidence, send, logger); ctx.Err() != nil {
					return
				}
			}
			for _, marks := range []map[string]fileMark{done, seen} {
				for path := range marks {
					if _, here := found[path]; !here && err == nil {
						delete(marks, path)
						delete(places, path)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			if found, crowded, err = finishedFiles(c.path); errors.Is(err, fs.ErrNotExist) {
				found, err = map[string]fileMark{}, nil // all files were moved away
			}
		}
	}()
	return nil
}

func oldestFirst(files map[string]fileMark) []string {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Or(files[a].at.Compare(files[b].at), strings.Compare(a, b))
	})
	return paths
}

// finishedFiles lists the files that the pattern names. Newer names come first,
// so that the limit leaves out the old ones in folders named after a date.
func finishedFiles(pattern string) (found map[string]fileMark, crowded bool, err error) {
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, false, fmt.Errorf("log path pattern: %w", err)
	}
	found = map[string]fileMark{}
	budget := 4 * maxFolderFiles // names, also those that do not fit
	volume := filepath.VolumeName(pattern)
	parts := strings.Split(filepath.ToSlash(pattern[len(volume):]), "/")
	start := volume
	if parts[0] == "" {
		start, parts = volume+string(filepath.Separator), parts[1:]
	}
	var problem error
	var walk func(at string, parts []string)
	walk = func(at string, parts []string) {
		if crowded = crowded || budget <= 0 || len(found) >= maxFolderFiles; crowded || problem != nil {
			return
		}
		name := parts[0]
		if strings.ContainsAny(name, "*?[") {
			folder, err := listFolder(cmp.Or(at, "."))
			if err != nil {
				if info, e := os.Stat(cmp.Or(at, ".")); e == nil && !info.IsDir() {
					return
				}
				if !errors.Is(err, fs.ErrNotExist) && problem == nil {
					problem = err
				}
				return
			}
			names, err := folder.Readdirnames(budget)
			folder.Close()
			if err != nil && err != io.EOF {
				return // not a folder
			}
			budget -= len(names)
			slices.SortFunc(names, func(a, b string) int { return strings.Compare(b, a) })
			for _, entry := range names {
				if ok, _ := filepath.Match(name, entry); !ok {
					continue
				}
				if len(parts) > 1 {
					walk(filepath.Join(at, entry), parts[1:])
				} else {
					addFinished(found, filepath.Join(at, entry))
				}
				if crowded = crowded || len(found) >= maxFolderFiles; crowded {
					return
				}
			}
			return
		}
		next := filepath.Join(at, name)
		if len(parts) > 1 {
			walk(next, parts[1:])
			return
		}
		if _, err := os.Stat(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
			problem = err
		}
		addFinished(found, next)
	}
	walk(start, parts)
	if len(found) == 0 && problem == nil {
		problem = &os.PathError{Op: "open", Path: pattern, Err: fs.ErrNotExist}
	}
	return found, crowded, problem
}

func addFinished(found map[string]fileMark, path string) {
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		found[path] = fileMark{info.Size(), info.ModTime()}
	}
}

// readWholeFile sends the records of one file that follow after place, and tells
// how far it came. What does not fit is counted. mark is the file as the folder
// showed it when it was finished. Without send it only looks at that many bytes.
func (c *JSONLogCollector) readWholeFile(ctx context.Context, path string, place filePlace, mark fileMark, evidence *fileReader, send func(*core.SecurityEvent) bool, logger zerolog.Logger) filePlace {
	records, left, steps, known := 0, uint64(0), 0, place.records == 0
	sum, size := sha256.New(), int64(math.MaxInt64)
	if send == nil {
		size = mark.size
	}
	err := func() error {
		f, err := openLogFile(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || info.Size() > maxPackedFile && packed(path) {
			return errors.Join(err, errors.New("the packed file is too large"))
		}
		in := bufio.NewReaderSize(io.LimitReader(f, size), 64<<10)
		limit := &io.LimitedReader{R: in, N: maxUnpackedFile}
		magic, err := in.Peek(2)
		if len(magic) == 0 && err == io.EOF {
			return nil // empty. What is written from now on could be packed, and waits for the next look
		}
		if string(magic) == "\x1f\x8b" {
			unpacked, err := gzip.NewReader(in)
			if err != nil {
				return err
			}
			defer unpacked.Close()
			limit.R = unpacked
		}
		reader := recordReader{in: bufio.NewReaderSize(limit, 64<<10)}
		if mark, _ := reader.in.Peek(3); string(mark) == "\xef\xbb\xbf" {
			_, _ = reader.in.Discard(3) // PowerShell writes this mark before the text
		}
		for {
			text, err := reader.next()
			if err == nil || err == errTooLong {
				steps++
				sum.Write(text)
				sum.Write([]byte{'\n'})
			}
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case !known && steps == place.records && [sha256.Size]byte(sum.Sum(nil)) == place.sum:
				known = true // the next record is the first new one
			case !known && steps == 0 && err == io.EOF:
				return nil // no records for a moment, while a tool writes the file again
			case !known && errors.As(err, new(*fs.PathError)):
				return err // the disk failed, which says nothing about the file
			case !known && (steps == place.records || err != nil && err != errTooLong):
				return errOtherFile
			case !known || send == nil && (err == nil || err == errTooLong):
			case err == errTooLong:
				left++
			case err != nil && limit.N <= 0:
				return errors.New("the file is too large when unpacked")
			case err == io.EOF:
				return nil
			case err != nil:
				return err
			case records >= maxListRecords:
				left++
			default:
				records++
				var raw map[string]any
				ok := json.Unmarshal(text, &raw) == nil
				if ok {
					ok = c.publish(ctx, raw, text, send)
				}
				evidence.line(ok)
			}
		}
	}()
	if err == errOtherFile {
		if info, err := os.Stat(path); err == nil && (fileMark{info.Size(), info.ModTime()}) != mark {
			return place // only half written again. The next look finds that it changed
		}
		return c.readWholeFile(ctx, path, filePlace{}, mark, evidence, send, logger)
	}
	if steps >= place.records {
		place = filePlace{steps, [sha256.Size]byte(sum.Sum(nil))}
	}
	switch {
	case ctx.Err() != nil || send == nil:
	case err != nil:
		leftOut(ctx, left, 1)
		logger.Warn().Err(err).Str("path", path).Int("records", records).Msg("the rest of this file could not be read")
	case left > 0:
		leftOut(ctx, left, 0)
		logger.Warn().Str("path", path).Uint64("records_left_out", left).Msg("records that are too long or too many were left out")
	}
	return place
}

var errOtherFile = errors.New("this is not the file that was read before")
