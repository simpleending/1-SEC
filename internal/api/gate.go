package api

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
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

// door answers web servers: 204 lets a request pass, 403 refuses it. nginx takes
// every other code for an error.
type door struct {
	cfg      core.WebDoorConfig
	proxies  core.TrustedProxies
	judges   []core.WebJudge
	publish  func(*core.SecurityEvent) error
	logger   zerolog.Logger
	server   *http.Server
	workers  chan struct{}
	failed   func(error)
	lastNote atomic.Int64

	asked, refused, reported, unsure, withBody atomic.Int64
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
	d := &door{cfg: cfg, logger: logger, failed: failed, publish: engine.Bus.PublishEvent, workers: make(chan struct{}, 4*runtime.GOMAXPROCS(0))}
	d.proxies, _ = core.ReadTrustedProxies(cfg.TrustedProxies)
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
	go func() {
		if err := d.server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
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
	return d.server.Shutdown(ctx)
}

// ServeHTTP works on the address as it was sent. A router would clean it first
// and hide the very tricks that we look for.
func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.asked.Add(1)
	event, problem := d.question(r)
	var found []core.WebFinding
	if problem == "" {
		found, problem = d.judge(r.Context(), event)
	}
	blocking := len(d.cfg.Block) > 0
	refuse := blocking && len(found) > 0 && d.cfg.Refuses(core.DetailText(event, "path"), found)
	if problem != "" {
		d.unsure.Add(1)
		d.note(problem)
		refuse = refuse || blocking && d.cfg.WhenUnsure == "refuse"
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	number := hex.EncodeToString(id)
	w.Header().Set("Cache-Control", "no-store")
	if refuse {
		d.refused.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Onesec-Request", number)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "This request was refused. If you think that is wrong, tell the owner of this site this number: %s\n", number)
	} else {
		w.WriteHeader(http.StatusOK) // Envoy takes every other answer as a refusal
	}
	if len(found) > 0 {
		if !refuse {
			d.reported.Add(1)
		}
		d.report(event, found, refuse, number)
	}
}

// question turns what the web server asks into the event of the original request.
func (d *door) question(r *http.Request) (*core.SecurityEvent, string) {
	event := core.NewSecurityEvent("web_door", "http_request", core.SeverityInfo, "Request at the web door")
	event.Source = "web-door"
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
	// Only Envoy and Traefik can send the body, and only when told to.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDoorBody+1))
	if len(body) > maxDoorBody || err != nil || strings.EqualFold(r.Header.Get("X-Envoy-Auth-Partial-Body"), "true") {
		event.Details["body_truncated"] = true
		body = body[:min(len(body), maxDoorBody)]
	}
	if len(body) > 0 {
		d.withBody.Add(1)
		event.Details["body"] = string(body)
	}
	return event, ""
}

// judge asks the modules within the time limit. A search cannot be stopped in
// the middle, so the number of searches at the same time is limited.
func (d *door) judge(ctx context.Context, event *core.SecurityEvent) ([]core.WebFinding, string) {
	type answer struct {
		found   []core.WebFinding
		problem string
	}
	const late = "no answer within web_door.time_limit_ms"
	timer := time.NewTimer(d.cfg.Limit())
	defer timer.Stop()
	select {
	case d.workers <- struct{}{}:
	case <-timer.C:
		return nil, late
	case <-ctx.Done():
		return nil, late
	}
	done := make(chan answer, 1)
	// The search may still run when the limit is over and the event is changed.
	event = &core.SecurityEvent{Type: event.Type, Source: event.Source, SourceIP: event.SourceIP, UserAgent: event.UserAgent, Details: maps.Clone(event.Details)}
	go func() {
		var a answer
		defer func() {
			if broken := recover(); broken != nil {
				a = answer{problem: "a check broke; please report this"}
				d.logger.Error().Interface("error", broken).Msg("web door check broke")
			}
			<-d.workers
			done <- a
		}()
		for _, j := range d.judges {
			found, partly := j.JudgeWeb(event)
			a.found = append(a.found, found...)
			if partly {
				a.problem = "a request was too long or too odd to read completely"
			}
		}
	}()
	select {
	case a := <-done:
		return a.found, a.problem
	case <-timer.C:
		return nil, late
	}
}

// report writes the event from which the modules raise their alert. Secrets stay
// out, unless the attack itself stands there.
func (d *door) report(event *core.SecurityEvent, found []core.WebFinding, refused bool, number string) {
	event.RequestID = number
	event.Details[core.WebDoorMark] = "reported"
	if refused {
		event.Details[core.WebDoorMark] = "refused"
		event.Details["status_code"] = http.StatusForbidden
	}
	headers := event.Details["headers"].(map[string]any)
	for name, value := range headers {
		switch name {
		case "Cookie":
			if text := d.badCookies(value); text != "" {
				headers[name] = text
			} else if !slices.ContainsFunc(found, func(f core.WebFinding) bool { return strings.Contains(strings.ToLower(f.Field), "cookie") }) {
				headers[name] = "REDACTED"
			}
		case "Authorization":
			if slices.ContainsFunc(found, func(f core.WebFinding) bool { return f.Field == "authorization" }) {
				event.Details["authorization"] = value
			}
			headers[name] = "REDACTED"
		case "Proxy-Authorization", "X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token", "X-Amz-Security-Token":
			headers[name] = "REDACTED"
		}
	}
	if err := d.publish(event); err != nil {
		d.logger.Error().Err(err).Msg("failed to publish a request of the web door")
	}
}

// badCookies keeps the cookies that hold an attack and drops the others.
func (d *door) badCookies(value any) string {
	text, _ := value.(string)
	var bad []string
	for i, pair := range strings.Split(text, ";") {
		if i >= 50 {
			break
		}
		probe := &core.SecurityEvent{Type: "http_request", Details: map[string]any{"path": "/", "headers": map[string]any{"Cookie": pair}}}
		for _, j := range d.judges {
			if found, _ := j.JudgeWeb(probe); slices.ContainsFunc(found, func(f core.WebFinding) bool { return f.Field != "" }) {
				bad = append(bad, strings.TrimSpace(pair))
				break
			}
		}
	}
	return strings.Join(bad, "; ")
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
	if len(d.cfg.Block) > 0 {
		mode = "block"
	}
	if d.withBody.Load() > 0 {
		sees = "address line, headers and the bodies that the web server sends along"
	}
	return map[string]any{"mode": mode, "sees": sees, "asked": d.asked.Load(), "refused": d.refused.Load(), "reported": d.reported.Load(),
		"unsure": d.unsure.Load(), "when_unsure": d.cfg.WhenUnsure, "listen": d.cfg.Listen, "time_limit_ms": d.cfg.TimeLimitMS}
}
