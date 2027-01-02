package collect

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Collector is the interface for all reference collectors.
type Collector interface {
	Name() string
	Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error
	Stop() error
}

// Manager manages multiple collector instances.
type Manager struct {
	files      fileCounters
	coverage   []sourceSlot
	mu         sync.Mutex
	collectors []Collector
	logger     zerolog.Logger
}

// NewManager creates a collector manager.
func NewManager(logger zerolog.Logger) *Manager {
	return &Manager{
		logger: logger.With().Str("component", "collector_manager").Logger(),
	}
}

// StartAll creates and starts collectors from config.
func (m *Manager) StartAll(ctx context.Context, cfg core.CollectorsConfig, bus *core.EventBus) error {
	if err := cfg.Validate(); err != nil || !cfg.Enabled {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx = context.WithValue(ctx, fileCountersKey{}, &m.files)
	first := len(m.collectors)
	m.coverage = make([]sourceSlot, min(len(cfg.Sources), maxCoverageSources))
	for i := range m.coverage {
		m.coverage[i].declared = cfg.Sources[i]
	}
	for i, cc := range cfg.Sources {
		localCtx := ctx
		var witness *sourceWitness
		if i < len(m.coverage) && !pollsRemote(cc.Type) {
			witness = new(sourceWitness)
			m.coverage[i].witness = witness
			localCtx = context.WithValue(ctx, sourceWitnessKey{}, witness)
		}
		c := lineCollector(cc)
		if len(cc.Containers) > 0 {
			c = newDockerCollector(cc.LogPath, cc.Containers, func(path, container string) Collector {
				one := cc
				one.LogPath, one.Tag = path, cmp.Or(cc.Tag, cc.Type)+":"+container
				return lineCollector(one)
			})
		}
		switch cc.Type {
		case "windows_signins":
			signIns := NewWindowsSignInCollector(cc.LogPath, cc.Tag)
			signIns.decoys = cfg.Decoys
			c = signIns
		case "windows_events":
			events := NewWindowsEventsCollector(cc.WindowsGroups(), cc.Tag)
			events.useCheckpointDir(cmp.Or(cc.CheckpointDir, cfg.StateDir))
			events.decoys = cfg.Decoys
			events.signInsKnown = slices.ContainsFunc(cfg.Sources, func(s core.CollectorConfig) bool { return s.Type == "windows_signins" })
			c = events
		case "journald":
			journal := NewJournalCollector(cc.Tag)
			journal.readServers(cc.Programs)
			journal.useCheckpointDir(cmp.Or(cc.CheckpointDir, cfg.StateDir))
			c = journal
		case "macos_signins":
			signIns := NewMacSignInCollector(cc.Tag)
			signIns.useCheckpointDir(cmp.Or(cc.CheckpointDir, cfg.StateDir))
			c = signIns
		case "firewall":
			firewall := NewFirewallCollector(cc.LogPath, cc.Tag)
			if firewall.journal != nil {
				firewall.journal.useCheckpointDir(cmp.Or(cc.CheckpointDir, cfg.StateDir))
			}
			c = firewall
		case "pfsense":
			c = NewPfSenseCollector(cc.LogPath, cc.Tag)
		case "github":
			github := NewGitHubCollector(cc.LogPath, cc.Tag)
			github.useCheckpointDir(cfg.StateDir)
			c = github
		case "okta":
			okta := NewOktaCollector(cc.LogPath, cc.Tag)
			okta.useCheckpointDir(cfg.StateDir)
			c = okta
		case "keycloak":
			keycloak := NewKeycloakCollector(cc.LogPath, cc.Tag)
			keycloak.useCheckpointDir(cfg.StateDir)
			c = keycloak
		case "entra":
			entra := NewEntraCollector(cc.LogPath, cc.Tag)
			entra.useCheckpointDir(cfg.StateDir)
			c = entra
		case "office365":
			office := NewOfficeCollector(cc.LogPath, cc.Tag)
			office.useCheckpointDir(cfg.StateDir)
			c = office
		case "aws_posture":
			c = awsPostures(cc, cfg)
		case "cluster_posture":
			cluster := NewClusterPostureCollector(cc.LogPath, cc.Tag)
			cluster.accepted = cfg.AcceptedFindings
			cluster.useStateDir(cfg.StateDir)
			c = cluster
		case "aws_s3":
			c = awsLogs(cc, cfg.StateDir)
		case "mail":
			mail := NewMailCollector(cc.LogPath, cc.Tag)
			mail.useCheckpointDir(cfg.StateDir)
			c = mail
		case "imap":
			mailbox := NewIMAPCollector(cc.LogPath, cc.Tag)
			mailbox.useCheckpointDir(cmp.Or(cc.CheckpointDir, cfg.StateDir))
			mailbox.mayMove = cc.Move
			c = mailbox
		case "suricata":
			c = NewSuricataCollector(cc.LogPath, cc.Tag)
		case "zeek":
			c = NewZeekCollector(cc.LogPath, cc.Tag)
		case "netflow":
			c = NewNetflowCollector(cc.Listen, cc.Senders, cc.Tag)
		case "vpc_flow":
			c = NewVPCFlowCollector(cc.LogPath, cc.Tag)
		case "falco", "tetragon", "sysmon", "wazuh", "osquery":
			c = NewEndpointCollector(cc.Type, cc.LogPath, cc.Tag)
		}

		err := c.Start(localCtx, bus, m.logger)
		if err != nil && !pollsRemote(cc.Type) && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)) {
			// One missing log must not take the detection of everything else down.
			m.logger.Error().Err(err).Str("collector", c.Name()).Msg("log file is not readable yet; the engine starts without it and keeps trying")
			c, err = retryCollector(localCtx, c, bus, m.logger, err), nil
			witness.failed(true)
		}
		if err != nil {
			if witness != nil {
				witness.failed(true)
			}
			m.stopFrom(first)
			return fmt.Errorf("starting %s: %w", c.Name(), err)
		}

		m.collectors = append(m.collectors, c)

		m.logger.Info().Str("collector", c.Name()).Str("path", cc.LogPath).Msg("collector started")
	}
	return nil
}

// lineCollector makes the readers that can also read the logs of containers. It
// returns nil for the other types.
func lineCollector(cc core.CollectorConfig) Collector {
	proxies, _ := core.ReadTrustedProxies(cc.TrustedProxies) // checked by Validate
	switch cc.Type {
	case "nginx":
		nginx := NewNginxCollector(cc.LogPath, cc.Tag)
		nginx.checkpointDir, nginx.proxies = cc.CheckpointDir, proxies
		return nginx
	case "auth", "authlog":
		return NewAuthLogCollector(cc.LogPath, cc.Tag)
	case "json", "jsonlog":
		log := NewJSONLogCollector(cc.LogPath, cc.Tag)
		log.whole, log.proxies = log.whole || cc.WholeFiles, proxies
		return log
	case "iis", "haproxy":
		return NewWebLogCollector(cc.Type, cc.LogPath, cc.Tag)
	}
	return nil
}

// StopAll stops all running collectors.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopFrom(0)
}

func (m *Manager) stopFrom(first int) {
	for _, c := range m.collectors[first:] {
		if err := c.Stop(); err != nil {
			m.logger.Error().Err(err).Str("collector", c.Name()).Msg("error stopping collector")
		}
	}
	clear(m.collectors[first:])
	m.collectors = m.collectors[:first]
}

// Count returns the number of running collectors.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.collectors)
}

// GitHubPollHealth exposes only aggregate poll evidence on unauthenticated readiness.
// Repository names, source tags, credentials and upstream error text are private.
type GitHubPollHealth struct {
	Status         string         `json:"status"`
	Configured     int            `json:"configured"`
	States         map[string]int `json:"states"`
	HistoryLimited int            `json:"sources_with_limited_lookback_since_start"`
}

func (m *Manager) GitHubPollHealth(configured int) GitHubPollHealth {
	h := GitHubPollHealth{Configured: configured, States: make(map[string]int)}
	running := 0
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		now := time.Now()
		for _, c := range m.collectors {
			if gh, ok := c.(*GitHubCollector); ok {
				state, limited := gh.pollState(now)
				h.States[state]++
				if limited {
					h.HistoryLimited++
				}
				running++
			}
		}
	}
	if running < configured {
		h.States["unknown"] += configured - running
	}
	switch {
	case configured > 0 && running == configured && h.States["current"] == configured:
		h.Status = "current"
	case running <= configured && h.States["unknown"]+h.States["current"] == configured:
		h.Status = "unknown"
	default:
		h.Status = "degraded"
	}
	return h
}

func pollsRemote(kind string) bool {
	return kind == "github" || kind == "okta" || kind == "keycloak" || kind == "entra" || kind == "office365" || kind == "aws_posture" || kind == "aws_s3" || kind == "cluster_posture" || kind == "imap"
}

// RemotePoll is the last poll outcome of one identity provider or AWS source.
type RemotePoll struct {
	Kind  string `json:"kind"`
	State string `json:"state"` // only "current" means the last poll was complete and recent
}

// RemotePolls reports running identity provider and AWS sources without their targets.
func (m *Manager) RemotePolls() []RemotePoll {
	out := []RemotePoll{}
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, c := range m.collectors {
		switch c := c.(type) {
		case *OktaCollector:
			out = append(out, RemotePoll{"okta", c.pollState(now)})
		case *KeycloakCollector:
			out = append(out, RemotePoll{"keycloak", c.pollState(now)})
		case *EntraCollector:
			out = append(out, RemotePoll{"entra", c.pollState(now)})
		case *OfficeCollector:
			out = append(out, RemotePoll{"office365", c.pollState(now)})
		case *AWSPostureCollector:
			out = append(out, RemotePoll{"aws_posture", c.pollState(now)})
		case *awsAccounts:
			kind, _, _ := strings.Cut(c.name, ":")
			out = append(out, RemotePoll{kind, c.pollState(now)})
		case *AWSLogsCollector:
			out = append(out, RemotePoll{"aws_s3", c.pollState(now)})
		case *ClusterPostureCollector:
			out = append(out, RemotePoll{"cluster_posture", c.pollState(now)})
		case *IMAPCollector:
			out = append(out, RemotePoll{"imap", c.pollState(now)})
		}
	}
	return out
}

// AWSPosture reports the findings of each AWS account that was read at least once.
func (m *Manager) AWSPosture() []AWSPostureReport {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AWSPostureReport
	add := func(c Collector) {
		if aws, ok := c.(*AWSPostureCollector); ok {
			if report := aws.postureReport(time.Now()); report != nil {
				out = append(out, *report)
			}
		}
	}
	for _, c := range m.collectors {
		if several, ok := c.(*awsAccounts); ok {
			for _, one := range several.all {
				add(one)
			}
		}
		add(c)
	}
	return out
}

// RunningTypes returns bounded public type labels only. A collector name
// contains private source details after the colon. Never send those to Fleet.
func (m *Manager) RunningTypes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	kinds := []string{}
	for _, c := range m.collectors {
		if w, ok := c.(*waitingCollector); ok {
			select {
			case <-w.done:
				if !w.started {
					continue
				}
			default:
				continue
			}
		}
		kind, _, _ := strings.Cut(c.Name(), ":")
		// The hosted dashboard knows these labels.
		switch kind {
		case "journald", "macos_signins":
			kind = "authlog" // the same records
		case "firewall":
			kind = "pfsense" // both are packets that a firewall wrote down
		case "suricata", "zeek", "netflow", "vpc_flow", "aws_s3", "cluster_posture":
			kind = "jsonlog"
		case "imap":
			kind = "mail"
		}
		if kind == "iis" || kind == "haproxy" {
			kind = "nginx"
		}
		switch kind { // the hosted dashboard does not know "keycloak", "entra" and "office365" yet
		case "nginx", "authlog", "jsonlog", "pfsense", "github", "okta", "aws_posture", "windows_signins", "windows_events", "falco", "tetragon", "sysmon", "wazuh", "osquery", "mail":
			if !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
		}
	}
	slices.Sort(kinds)
	return kinds
}

// Status returns collector status for the API.
func (m *Manager) Status() []map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]map[string]interface{}, 0, len(m.collectors))
	for _, c := range m.collectors {
		result = append(result, map[string]interface{}{
			"name": c.Name(),
		})
	}
	return result
}

// ---------------------------------------------------------------------------
// tailFile — shared log tailing utility used by all collectors.
// Seeks to end of file and follows new lines. Handles log rotation by
// detecting file truncation or inode change.
// ---------------------------------------------------------------------------

// mayVanishKey marks a log that is often absent, because its program creates it
// only with the first record after each rotation.
type mayVanishKey struct{}

func tailFile(parent context.Context, path string, handler func(line string), logger zerolog.Logger) (stop func(), err error) {
	return tailFileWithReceipts(parent, path, "", func(line string) bool { handler(line); return true }, nil, logger)
}

func tailFileWithReceipts(parent context.Context, path, tag string, handler func(string) bool, session *fileSession, logger zerolog.Logger) (stop func(), err error) {
	if docker, _ := parent.Value(dockerLinesKey{}).(*dockerLines); docker != nil {
		inner := handler
		handler = func(line string) bool { return docker.read(line, inner) }
	}
	files := &logFiles{}
	f, err := files.openFirst(path, parent.Value(fromStartKey{}) != nil)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}

	// Seek to end — we only want new lines
	whence := io.SeekEnd
	if parent.Value(fromStartKey{}) != nil {
		whence = io.SeekStart
	}
	start, err := f.Seek(0, whence)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("seeking to end of %s: %w", path, err)
	}

	if whence == io.SeekEnd {
		logger.Info().
			Str("file_collection_scope", "after_startup_seek").
			Str("prior_file_coverage", "unknown").
			Msg("file collection starts at the end of the log; earlier lines are not read")
	}

	// Tail from EOF, but do not turn the suffix of a pre-existing partial
	// record into a complete event. A read failure leaves that line unknown.
	discardFirst := false
	if start > 0 {
		var last [1]byte
		_, readErr := f.ReadAt(last[:], start-1)
		discardFirst = readErr != nil || last[0] != '\n'
		if discardFirst {
			logger.Warn().Msg("file starts inside an unconfirmed record; skipping through the next newline")
		}
	}
	session.start(f, path, tag, start)
	counters, _ := parent.Value(fileCountersKey{}).(*fileCounters)
	evidence := counters.start()
	if evidence != nil {
		evidence.source, _ = parent.Value(sourceWitnessKey{}).(*sourceWitness)
	}
	mayVanish := parent.Value(mayVanishKey{}) != nil
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer evidence.stop()
		defer func() { f.Close() }()
		reader := bufio.NewReader(f)
		const maxLineBytes = 1024 * 1024
		var pending []byte
		discarding := discardFirst
		var lastData, renamed time.Time
		finish := func(rotation bool) {
			evidence.boundary(len(pending) > 0 || discarding, rotation)
			if len(pending) > 0 || discarding {
				session.consumed(nil, false)
			}
			session.save("stop")
		}
		defer finish(false)
		missed := func(n int) {
			if n == 0 {
				return
			}
			for range n {
				evidence.boundary(true, false)
			}
			logger.Warn().Str("path", files.path).Int("files", n).Msg("the log was replaced several times before it could be read; lines in between were missed. Let the program write larger files")
		}

		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			fragment, err := reader.ReadSlice('\n')
			if len(fragment) > 0 {
				lastData = time.Now()
			}
			if !discarding {
				if len(pending)+len(fragment) > maxLineBytes {
					session.consumed(nil, false)
					logger.Warn().Str("path", path).Msg("oversized log record discarded")
					pending = nil
					discarding = true
				} else {
					pending = append(pending, fragment...)
				}
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil {
				if err == io.EOF {
					// Check for log rotation (file truncated or replaced)
					if info, statErr := files.next(f); statErr == nil {
						if files.lost > 0 {
							missed(files.skipped(nil))
						}
						opened, openedErr := f.Stat()
						offset, seekErr := f.Seek(0, io.SeekCurrent)
						if openedErr != nil || seekErr != nil {
							evidence.health(true)
						} else if moved := !os.SameFile(opened, info); moved && !files.passed() && stillWritten(&renamed, lastData, info) {
							evidence.health(false)
						} else if moved || info.Size() < offset {
							renamed = time.Time{}
							// File was truncated/rotated — reopen
							logger.Info().Str("path", files.path).Msg("log rotation detected, reopening")
							newF, openErr := openLogFile(files.path)
							if openErr != nil {
								evidence.health(true)
								logger.Error().Err(openErr).Str("path", path).Msg("failed to reopen after rotation")
							} else {
								finish(true)
								evidence.health(false)
								if moved {
									files.left(opened)
								}
								if moved {
									missed(files.skipped(opened))
								}
								f.Close()
								f = newF
								session.start(f, path, tag, 0)
								reader = bufio.NewReader(f)
								pending = nil
								discarding = false
								continue
							}
						} else {
							evidence.health(false)
						}
					} else {
						evidence.health(!mayVanish || !errors.Is(statErr, fs.ErrNotExist))
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(250 * time.Millisecond):
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				session.consumed(nil, false)
				evidence.health(true)
				logger.Error().Err(err).Str("path", path).Msg("read error")
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}

			if !discarding && len(pending) > 1 {
				acked := handler(string(pending[:len(pending)-1]))
				evidence.line(acked)
				session.consumed(pending, acked)
			} else {
				evidence.line(false)
				session.consumed(nil, false)
			}
			pending = pending[:0]
			discarding = false
		}
	}()

	return func() {
		cancel()
		<-done
	}, nil
}

// stillWritten keeps the reader on a renamed log until its writer has moved on.
// Rotation renames first and tells the program to reopen afterwards, so more
// lines still arrive in the old file.
func stillWritten(renamed *time.Time, lastData time.Time, next os.FileInfo) bool {
	if renamed.IsZero() {
		*renamed = time.Now()
	}
	quiet := 10 * time.Second
	if next.Size() > 0 { // the writer already uses the new file
		quiet = 2 * time.Second
	}
	if lastData.Before(*renamed) {
		lastData = *renamed
	}
	return time.Since(lastData) < quiet
}

func openLogFile(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular log file")
	}
	return openFollowingLog(path)
}

// publishCollectedEvent returns true when the engine took the whole event.
func publishCollectedEvent(bus *core.EventBus, event *core.SecurityEvent, logger zerolog.Logger) bool {
	return taken(bus.PublishEvent, logger)(event) && !core.IsCut(event)
}

// taken is for a collector that tries again when it gets false. A shortened
// event was taken too: ask core.IsCut about the gap.
func taken(publish func(*core.SecurityEvent) error, logger zerolog.Logger) func(*core.SecurityEvent) bool {
	publish = shortened(publish, logger)
	return func(event *core.SecurityEvent) bool {
		err := publish(event)
		if err != nil {
			logger.Error().Err(err).Str("type", event.Type).Msg("failed to publish collector event")
		}
		return err == nil
	}
}

// shortened makes sure that an event that can never be sent as it is does not
// hold up the ones behind it. It returns only failures that can pass.
func shortened(publish func(*core.SecurityEvent) error, logger zerolog.Logger) func(*core.SecurityEvent) error {
	return func(event *core.SecurityEvent) error {
		before := core.IsCut(event)
		err := core.PublishShortened(publish, event)
		if err == nil && !before && core.IsCut(event) {
			logger.Warn().Str("type", event.Type).Msg("a record is too large for the event bus; a shortened event was sent")
		}
		return err
	}
}
