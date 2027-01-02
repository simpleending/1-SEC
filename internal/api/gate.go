package api

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

const maxDoorBody = 64 << 10

// A web server asks the door under the path that stands for its kind, because
// each kind writes the original request into other fields. A visitor can write
// those fields too, so the door reads only the ones that this web server sets.
var doorKinds = map[string]struct{ uri, method string }{
	"/ask/nginx":   {"X-Original-Uri", "X-Original-Method"},
	"/ask/caddy":   {"X-Forwarded-Uri", "X-Forwarded-Method"},
	"/ask/traefik": {"X-Forwarded-Uri", "X-Forwarded-Method"},
}

const envoyDoor = "/ask/envoy" // Envoy puts the original path behind it

// door answers web servers: 200 lets a request pass, 403 refuses it. 401 tells
// nginx to show the human check. It takes every other code for an error.
type door struct {
	cfg         core.WebDoorConfig
	proxies     core.TrustedProxies
	judges      []core.WebJudge
	publish     func(*core.SecurityEvent) error
	dryRun      func() bool
	logger      zerolog.Logger
	server      *http.Server
	short, long *lanes
	writers     chan struct{}
	work        sync.WaitGroup
	failed      func(error)
	lastNote    atomic.Int64
	seed        maphash.Seed
	recentLock  sync.Mutex
	recent      map[uint64]time.Time
	rules       *doorRules
	alert       func(*core.Alert)
	enforcement *core.EnforcementConfig
	blockedNow  func() ([]string, error) // nil: the owner does not ask for it
	checkKey    []byte                   // for the human check; new at each start

	byAddress, byLimit, byRule, byCheck, uncounted atomic.Int64

	asked, refused, reported, unsure, withBody, late, heldBack, unchecked, lost atomic.Int64
}

// newDoor is nil when the door is off.
func newDoor(engine *core.Engine, logger zerolog.Logger, failed func(error)) (*door, error) {
	if engine.Config == nil || !engine.Config.WebDoor.Enabled {
		return nil, nil
	}
	cfg, err := engine.Config.WebDoor.WithDefaults()
	if err != nil {
		return nil, err
	}
	cores := runtime.GOMAXPROCS(0)
	d := &door{cfg: cfg, logger: logger, failed: failed, publish: engine.Bus.PublishEvent, writers: make(chan struct{}, 256), seed: maphash.MakeSeed(), recent: map[uint64]time.Time{},
		short: newLanes(4*cores, max(1, cores/2)), long: newLanes(cores, max(1, cores/4)),
		dryRun: func() bool { return engine.Config.Enforcement != nil && engine.Config.Enforcement.GetDryRun() }}
	d.proxies, _ = core.ReadTrustedProxies(cfg.TrustedProxies)
	d.rules, d.enforcement = newDoorRules(cfg), engine.Config.Enforcement
	if d.rules.places, err = cfg.ReadCountries(); err != nil {
		return nil, err
	}
	d.checkKey = make([]byte, 32)
	_, _ = rand.Read(d.checkKey)
	if engine.Pipeline != nil {
		d.alert = engine.Pipeline.Process
	}
	if slices.Contains(cfg.RefuseAddresses, core.BlockedAddresses) {
		d.blockedNow = func() ([]string, error) { return engine.ResponseEngine.BlockedAddresses() }
	}
	var running []core.Module
	for _, mod := range engine.Registry.All() {
		if engine.Config.IsModuleEnabled(mod.Name()) {
			running = append(running, mod)
		}
	}
	if d.judges, err = cfg.Judges(running); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *door) start() error {
	d.server = &http.Server{Handler: d, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
	listener, err := net.Listen("tcp", d.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listening for the web door: %w", err)
	}
	d.logger.Info().Str("addr", listener.Addr().String()).Int("block_entries", len(d.cfg.Block)).Str("when_unsure", d.cfg.WhenUnsure).Msg("web door open")
	if d.cfg.CanRefuse() && d.dryRun() {
		d.logger.Warn().Msg("web_door is set to refuse requests, but enforcement.dry_run is true: the web door only reports and refuses nothing")
	}
	go func() {
		if err := d.server.Serve(looseListener{listener}); !errors.Is(err, http.ErrServerClosed) {
			d.failed(fmt.Errorf("serving the web door: %w", err))
		}
	}()
	return nil
}

func (d *door) stop() error {
	if d == nil || d.server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := d.server.Shutdown(ctx)
	written := make(chan struct{})
	go func() { d.work.Wait(); close(written) }()
	select {
	case <-written:
	case <-ctx.Done():
	}
	return err
}

// ServeHTTP works on the address as it was sent. A router would clean it first
// and hide the very tricks that we look for.
func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	number := hex.EncodeToString(id)
	if r.URL.Path == nginxCheckPage {
		d.nginxCheck(w, r, number)
		return
	}
	d.asked.Add(1)
	event, problem := d.question(r)
	w.Header().Set("Cache-Control", "no-store")
	var found []core.WebFinding
	var check *search
	var hit *ruled
	if problem == "" {
		if hit = d.rule(event); hit == nil {
			hit = d.unproven(event, r)
		}
		if hit != nil {
			refused := !d.dryRun()
			if known := d.tell(event, hit, number, refused); refused {
				hit.count.Add(1)
				switch {
				case !hit.check:
					d.refuse(w, known)
				case r.URL.Path == "/ask/nginx":
					d.sendCheck(w, event.SourceIP, known, http.StatusUnauthorized)
				default:
					d.sendCheck(w, event.SourceIP, known, http.StatusForbidden)
				}
				return
			}
		}
		check = d.search(event)
		found, problem = check.wait(r.Context(), d.cfg.Limit())
	}
	pages := core.PagesOf(event)
	a := doorAnswer{number: number, problem: problem, seen: len(found), wanted: d.refuses(pages, found)}
	if problem != "" {
		d.unsure.Add(1)
		d.note(problem)
		// An upload or a large form is often too much to read. Only the pages that
		// the owner protects are closed then.
		a.wanted = a.wanted || d.cfg.WhenUnsure == "refuse" && slices.ContainsFunc(pages, d.cfg.Guards)
	}
	a.refused = a.wanted && !d.dryRun()
	if !a.refused && (a.wanted || hit != nil) {
		d.heldBack.Add(1)
	}
	if a.refused {
		d.refuse(w, a.number)
	} else {
		w.WriteHeader(http.StatusOK) // Envoy takes every other answer as a refusal
	}
	if check != nil {
		check.answer <- a // from here on the event belongs to the search
	} else if a.refused {
		d.work.Go(func() { d.report(event, nil, a) })
	}
}

func (d *door) refuse(w http.ResponseWriter, number string) {
	d.refused.Add(1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Onesec-Request", number)
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprintf(w, "This request was refused. If you think that is wrong, tell the owner of this site this number: %s\n", number)
}

func (d *door) refuses(pages []string, found []core.WebFinding) bool {
	return slices.ContainsFunc(pages, func(page string) bool { return d.cfg.Refuses(page, found) })
}

// question turns what the web server asks into the event of the original request.
func (d *door) question(r *http.Request) (*core.SecurityEvent, string) {
	event := core.NewSecurityEvent("web_door", "http_request", core.SeverityInfo, "Request at the web door")
	event.Source = core.WebDoorSource
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !d.proxies.Trusts(peer) {
		return event, "somebody asked who is not in web_door.trusted_proxies: " + peer
	}
	uri, method := "", ""
	kind, known := doorKinds[r.URL.Path]
	switch rest, envoy := strings.CutPrefix(r.RequestURI, envoyDoor); {
	case known && len(r.Header.Values(kind.uri)) == 1 && len(r.Header.Values(kind.method)) == 1: // two values: one may come from the visitor
		uri, method = r.Header.Get(kind.uri), r.Header.Get(kind.method)
	case envoy && strings.HasPrefix(rest, "/"):
		uri, method = rest, r.Method
	}
	if uri == "" || method == "" {
		return event, "a web server asked without the address line of the request; look at its settings"
	}
	page, query, _ := strings.Cut(uri, "?")
	host := r.Host
	if forwarded := r.Header.Get("X-Forwarded-Host"); kind.uri == "X-Forwarded-Uri" && forwarded != "" {
		host = forwarded
	}
	event.SourceIP = d.proxies.Visitor(peer, r.Header.Values("X-Forwarded-For"))
	event.UserAgent = r.UserAgent()
	event.Details = map[string]any{"method": method, "path": page, "query": query, "host": host, "user_agent": r.UserAgent()}
	headers := make(map[string]any, len(r.Header))
	for name, values := range r.Header {
		if name == kind.uri || name == kind.method {
			continue
		}
		if len(values) == 1 {
			headers[name] = values[0]
			continue
		}
		list := make([]any, len(values))
		for i := range values {
			list[i] = values[i]
		}
		headers[name] = list
	}
	event.Details["headers"] = headers
	event.Details["content_type"] = r.Header.Get("Content-Type")
	if slices.ContainsFunc(d.cfg.Deny, func(rule core.WebDoorDeny) bool { return rule.LargerThanKB > 0 }) {
		length, more := requestLength(r, method)
		event.Details[core.RequestBytes], event.Details[core.RequestBytesMore] = length, more
	}
	// Only Envoy and Traefik can send the body, and only when told to.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDoorBody+1))
	if len(body) > maxDoorBody || err != nil || strings.EqualFold(r.Header.Get("X-Envoy-Auth-Partial-Body"), "true") {
		event.Details["body_truncated"] = true
		body = body[:min(len(body), maxDoorBody)]
	} else if packing := strings.ToLower(strings.Join(r.Header.Values("Content-Encoding"), ",")); len(body) > 0 && packing != "" && packing != "identity" {
		plain, beside, whole := unpack(body, packing)
		if !whole {
			event.Details["body_truncated"] = true
		}
		if len(plain) > 0 {
			body = plain
		}
		if beside != "" {
			event.Details[besideBody] = beside
		}
	}
	if len(body) > 0 {
		d.withBody.Add(1)
		event.Details["body"] = string(body)
	}
	return event, ""
}

// requestLength is the length of the body as far as it is known. more says that
// it can be longer. nginx and Caddy send no body, so they hand the length over in
// a line of its own. Traefik and Envoy send the body itself, Envoy only the
// beginning of a long one.
func requestLength(r *http.Request, method string) (length int64, more bool) {
	length = max(r.ContentLength, 0)
	said := r.ContentLength > 0
	for _, line := range r.Header.Values("X-Original-Content-Length") {
		if n, err := strconv.ParseInt(strings.TrimSpace(line), 10, 64); err == nil && n >= 0 {
			length, said = max(length, n), true
		}
	}
	mayHaveNone := slices.Contains([]string{"GET", "HEAD", "OPTIONS", "DELETE", "TRACE"}, strings.ToUpper(method))
	return length, r.ContentLength < 0 || r.Header.Get("X-Original-Transfer-Encoding") != "" || strings.EqualFold(r.Header.Get("X-Envoy-Auth-Partial-Body"), "true") || !said && !mayHaveNone
}

// note writes one line a minute, however many visitors come.
func (d *door) note(problem string) {
	now, last := time.Now().Unix(), d.lastNote.Load()
	if now-last >= 60 && d.lastNote.CompareAndSwap(last, now) {
		d.logger.Warn().Str("answer", cmp.Or(map[bool]string{true: d.cfg.WhenUnsure}[len(d.cfg.Block) > 0], "allow")).Int64("unsure_since_start", d.unsure.Load()).Msg("web door is unsure: " + problem)
	}
}

// status is part of GET /api/v1/status.
func (d *door) status() any {
	if d == nil {
		return nil
	}
	mode, sees := "watch", "address line and headers only"
	if d.cfg.CanRefuse() {
		mode = "block"
		if d.dryRun() {
			mode = "report only, because enforcement.dry_run is true"
		}
	}
	if d.withBody.Load() > 0 {
		sees = "address line, headers and the bodies that the web server sends along"
	}
	status := map[string]any{"mode": mode, "sees": sees, "asked": d.asked.Load(), "refused": d.refused.Load(), "reported": d.reported.Load(),
		"late": d.late.Load(), "unsure": d.unsure.Load(), "unchecked": d.unchecked.Load(), "reports_lost": d.lost.Load(), "dry_run": d.dryRun(), "held_back": d.heldBack.Load(), "when_unsure": d.cfg.WhenUnsure, "listen": d.cfg.Listen, "time_limit_ms": d.cfg.TimeLimitMS,
		"refused_address": d.byAddress.Load(), "refused_limit": d.byLimit.Load(), "refused_rule": d.byRule.Load(), "sent_to_check": d.byCheck.Load(), "uncounted": d.uncounted.Load()}
	if d.rules.places != nil {
		if info, err := os.Stat(d.cfg.CountryFile); err == nil {
			status["country_file_days"] = int(time.Since(info.ModTime()).Hours() / 24)
		}
	}
	return status
}
