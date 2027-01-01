package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/mailfile"
	"github.com/rs/zerolog"
)

const (
	mailPoll = 3 * time.Second
	// A server writes a message first and moves it into the folder later, so a
	// new message can be a little older than the last one.
	mailSlack = 10 * time.Minute
	// A program can still be writing a file in a plain folder.
	mailSettle      = 2 * time.Second
	maxMailNames    = 200000
	maxMailRecent   = 2 * maxMailNames   // names that a restart knows
	maxMailState    = 40 * maxMailRecent // bytes; a saved name takes 30
	mailSaveEvery   = 2 * time.Second
	mailFullListing = 5 * time.Minute
)

// MailCollector follows one Maildir, or a plain folder that gets .eml files. It
// only reads: the mail program never notices.
type MailCollector struct {
	path, tag, stateFile string
	poll                 time.Duration
	cancel               context.CancelFunc
	done                 chan struct{}

	dirs    []string
	maildir bool
	seen    map[string]bool // message names without their flags
	listed  time.Time
	stamps  []time.Time
	pending bool
	place   mailPlace
}

// mailPlace is what a restart needs to go on. Names are kept as hashes.
type mailPlace struct {
	Since  time.Time           `json:"since"`
	Recent map[string]struct{} `json:"recent"`
	times  map[string]time.Time
}

func NewMailCollector(path, tag string) *MailCollector {
	if tag == "" {
		tag = "mail"
	}
	return &MailCollector{path: path, tag: tag, poll: mailPoll}
}

func (c *MailCollector) Name() string { return "mail:" + c.path }

func (c *MailCollector) useCheckpointDir(dir string) {
	if dir == "" {
		return
	}
	path := c.path
	if full, err := filepath.Abs(path); err == nil {
		path = full
	}
	hash := sha256.Sum256([]byte(path + "\x00" + c.tag))
	c.stateFile = filepath.Join(dir, fmt.Sprintf("mail-%x.json", hash[:16]))
}

func (c *MailCollector) Start(parent context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	info, err := os.Stat(c.path)
	if err != nil {
		return fmt.Errorf("opening the mail folder: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("the mail collector follows a folder, and %s is a file; 1sec check mail reads one file", c.path)
	}
	c.dirs, c.maildir = []string{c.path}, false
	if _, err := os.Stat(filepath.Join(c.path, "new")); err == nil {
		c.dirs, c.maildir = []string{filepath.Join(c.path, "new"), filepath.Join(c.path, "cur")}, true
	}
	c.seen, c.stamps = map[string]bool{}, make([]time.Time, len(c.dirs))
	found, err := c.loadPlace()
	if err != nil {
		return err
	}
	files, err := c.list()
	if err != nil {
		return err
	}
	for _, f := range files {
		if _, done := c.place.Recent[nameHash(f.name)]; !found || done || f.time.Before(c.place.Since.Add(-mailSlack)) {
			c.seen[f.name] = true
		}
	}
	if !found {
		c.place = mailPlace{Since: time.Now(), times: map[string]time.Time{}}
		for _, f := range files { // remember the ones that are new enough to be asked about again
			c.note(f)
		}
		c.savePlace(logger)
		logger.Info().Msg("mail collection starts now; messages that are already in the folder are not read")
	}
	c.listed = time.Time{}

	counters, _ := parent.Value(fileCountersKey{}).(*fileCounters)
	evidence := counters.start()
	if evidence != nil {
		evidence.source, _ = parent.Value(sourceWitnessKey{}).(*sourceWitness)
	}
	ctx, cancel := context.WithCancel(parent)
	c.cancel, c.done = cancel, make(chan struct{})
	go func() {
		defer close(c.done)
		defer evidence.stop()
		ticker := time.NewTicker(c.poll)
		defer ticker.Stop()
		failing := false
		for {
			err := c.read(ctx, evidence, taken(bus.PublishEvent, logger), logger)
			if (err != nil) != failing {
				if failing = err != nil; failing {
					logger.Error().Err(err).Str("collector", "mail").Msg("the mail folder cannot be read; trying again")
				} else {
					logger.Info().Str("collector", "mail").Msg("the mail folder can be read again")
				}
			}
			evidence.health(failing)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (c *MailCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
	return nil
}

type mailItem struct {
	path, name string
	time       time.Time
}

// list returns the messages in the folder. The name of a Maildir message stays
// the same up to ":2," (";2," on Windows), where its flags start.
func (c *MailCollector) list() ([]mailItem, error) {
	var items []mailItem
	for _, dir := range c.dirs {
		folder, err := listFolder(dir)
		if err != nil {
			return nil, err
		}
		entries, err := folder.ReadDir(-1)
		_ = folder.Close()
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || !c.maildir && !strings.EqualFold(filepath.Ext(name), ".eml") {
				continue
			}
			path := filepath.Join(dir, name)
			if c.maildir {
				name, _, _ = strings.Cut(name, ":2,")
				name, _, _ = strings.Cut(name, ";2,")
			}
			if c.seen[name] {
				items = append(items, mailItem{path: path, name: name})
				continue
			}
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue // moved between the folders; the next look finds it
			}
			if err != nil {
				return nil, err
			}
			items = append(items, mailItem{path, name, info.ModTime()})
			if len(items) > maxMailNames {
				return nil, fmt.Errorf("the folder holds more than %d messages; let the mail server deliver new mail to a smaller one", maxMailNames)
			}
		}
	}
	return items, nil
}

// changed is a cheap look before the folder is listed.
func (c *MailCollector) changed() (bool, error) {
	now := time.Now()
	changed := c.pending || now.Sub(c.listed) > mailFullListing
	for i, dir := range c.dirs {
		info, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		// The clock of a file system is coarse, so a fresh change is looked at again.
		if t := info.ModTime(); !t.Equal(c.stamps[i]) || c.listed.Sub(t) < 5*time.Second {
			c.stamps[i], changed = t, true
		}
	}
	return changed, nil
}

func (c *MailCollector) read(ctx context.Context, evidence *fileReader, publish func(*core.SecurityEvent) bool, logger zerolog.Logger) error {
	if changed, err := c.changed(); err != nil || !changed {
		return err
	}
	now := time.Now()
	items, err := c.list()
	if err != nil {
		return err
	}
	c.listed, c.pending = now, false
	present := make(map[string]bool, len(items))
	fresh := items[:0:0]
	for _, item := range items {
		present[item.name] = true
		if c.seen[item.name] {
			continue
		}
		if !c.maildir && now.Sub(item.time) < mailSettle {
			c.pending = true
			continue
		}
		fresh = append(fresh, item)
	}
	slices.SortFunc(fresh, func(a, b mailItem) int { return cmp.Or(a.time.Compare(b.time), strings.Compare(a.name, b.name)) })
	saved := now
	for _, item := range fresh {
		if ctx.Err() != nil {
			break
		}
		raw, err := mailfile.ReadFile(item.path, openFollowingLog)
		if errors.Is(err, fs.ErrNotExist) {
			c.pending = true
			continue
		}
		complete := false
		if err == nil {
			var m *mailfile.Message
			if m, err = mailfile.Parse(raw); err == nil {
				m.Event.Source = "collector:" + c.tag
				if !publish(m.Event) {
					evidence.line(false)
					c.pending = true
					return errors.New("the engine did not take the message")
				}
				if core.IsCut(m.Event) {
					m.Gaps = append(m.Gaps, "the message is too large for the event bus and was shortened")
				}
				complete = len(m.Gaps) == 0
				if !complete {
					logger.Warn().Str("collector", "mail").Str("gaps", strings.Join(m.Gaps, "; ")).Msg("a message was read only in part")
				}
			}
		}
		if err != nil {
			logger.Warn().Str("collector", "mail").Str("reason", core.PlainText(strings.ReplaceAll(err.Error(), item.path, "message"), 200)).Msg("a message could not be read")
		}
		evidence.line(complete)
		c.seen[item.name] = true
		c.note(item)
		if time.Since(saved) > mailSaveEvery {
			c.savePlace(logger)
			saved = time.Now()
		}
	}
	for name := range c.seen {
		if !present[name] {
			delete(c.seen, name)
		}
	}
	if len(fresh) > 0 {
		c.savePlace(logger)
	}
	return nil
}

// note moves the place forward and forgets names that are too old to come up.
func (c *MailCollector) note(item mailItem) {
	if c.place.times == nil {
		c.place.times = map[string]time.Time{}
	}
	if t := item.time; t.After(c.place.Since) && t.Before(time.Now().Add(time.Hour)) {
		c.place.Since = t
	}
	if item.time.After(c.place.Since.Add(-mailSlack)) {
		c.place.times[nameHash(item.name)] = item.time
	}
}

func nameHash(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:12])
}

func (c *MailCollector) loadPlace() (found bool, err error) {
	c.place = mailPlace{times: map[string]time.Time{}}
	if c.stateFile == "" {
		return false, nil
	}
	dir := filepath.Dir(c.stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("creating the folder for the place in the mail folder: %w", err)
	}
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		return false, fmt.Errorf("securing the folder for the place in the mail folder: %w", err)
	}
	info, err := os.Stat(c.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil && info.Size() > maxMailState {
		err = errors.New("it is too large")
	}
	var data []byte
	if err == nil {
		data, err = os.ReadFile(c.stateFile)
	}
	if err == nil {
		err = json.Unmarshal(data, &c.place)
	}
	if err == nil && c.place.Since.IsZero() {
		err = errors.New("it has no time")
	}
	if err != nil {
		return false, fmt.Errorf("the place in the mail folder cannot be read from %s (%w); remove the file to start with new mail only", c.stateFile, err)
	}
	for hash := range c.place.Recent {
		c.place.times[hash] = c.place.Since
	}
	return true, nil
}

func (c *MailCollector) savePlace(logger zerolog.Logger) {
	if c.stateFile == "" {
		return
	}
	c.place.Recent = map[string]struct{}{}
	for hash, t := range c.place.times {
		if t.Before(c.place.Since.Add(-mailSlack)) {
			delete(c.place.times, hash)
			continue
		}
		c.place.Recent[hash] = struct{}{}
	}
	if over := len(c.place.times) - maxMailRecent; over > 0 { // the oldest are asked about last
		byAge := slices.SortedFunc(maps.Keys(c.place.times), func(a, b string) int { return c.place.times[a].Compare(c.place.times[b]) })
		for _, hash := range byAge[:over] {
			delete(c.place.times, hash)
			delete(c.place.Recent, hash)
		}
		logger.Warn().Str("collector", "mail").Int("messages", over).Msg("very much mail arrived at once; after a restart some messages may be read twice")
	}
	data, err := json.Marshal(c.place)
	if err == nil {
		err = core.WritePrivateFile(c.stateFile, data)
	}
	if err != nil {
		logger.Error().Err(err).Str("collector", "mail").Msg("the place in the mail folder was not saved; after a restart some messages may be read twice or not at all")
	}
}
