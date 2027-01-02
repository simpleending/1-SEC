package deepfake

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// names is a DNS server with a list. A name with the text broken gets no answer.
type names struct {
	txt, mx map[string]string
	broken  string
	stuck   bool // no answer before the time is over
}

func (n *names) ask(list map[string]string, name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if n.broken != "" && strings.Contains(name, n.broken) {
		return "", &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	}
	if value, ok := list[name]; ok {
		return value, nil
	}
	return "", &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (n *names) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if n.stuck {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	value, err := n.ask(n.txt, name)
	if err != nil {
		return nil, err
	}
	return []string{value}, nil
}

func (n *names) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	value, err := n.ask(n.mx, name)
	if err != nil {
		return nil, err
	}
	return []*net.MX{{Host: value, Pref: 10}}, nil
}

func TestOwnDomainIsWatched(t *testing.T) {
	data := t.TempDir()
	const own = "harborline.example"
	dns := &names{txt: map[string]string{own: "v=spf1 mx -all", "_dmarc." + own: "v=DMARC1; p=reject"},
		mx: map[string]string{own: "mx." + own, "harborlline.example": "mx.old.example"}}
	var alerts []*core.Alert
	start := func() *Shield {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		pipeline.AddHandler(func(a *core.Alert) { alerts = append(alerts, a) })
		cfg := core.DefaultConfig()
		cfg.Bus.DataDir = data
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"trusted_domains": []any{"harborline.shop"}, "mail": map[string]any{"watch_domains": []any{own}}}}
		s := New()
		if err := s.Start(t.Context(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Stop() })
		s.domains.dns = dns
		return s
	}
	look := func(s *Shield, label string, want ...string) {
		t.Helper()
		alerts = nil
		s.lookAtDomain(t.Context(), own, 0)
		if len(alerts) != len(want) {
			t.Fatalf("%s: %d alerts, want %q: %+v", label, len(alerts), want, alerts)
		}
		for i, text := range want {
			if all := alerts[i].Type + " " + alerts[i].Severity.String() + " " + alerts[i].Description; !strings.Contains(all, text) {
				t.Errorf("%s: %q does not hold %q", label, all, text)
			}
			if !alerts[i].ObservationOnly {
				t.Errorf("%s: the alert could start an action", label)
			}
		}
	}
	dns.broken = "harborline.com"
	s := start()
	look(s, "the first look learns")
	look(s, "nothing changed")
	dns.mx["harborl1ne.example"], dns.mx["harborline.shop"] = "mx.bad.example", "mx.harborline.example"
	dns.broken, dns.mx["harborline.com"] = "", "mx.old.example" // never had an answer before, so it can be old
	look(s, "a new name", "look_alike_registered MEDIUM Since the last look, 1 name(s)")
	if !strings.Contains(alerts[0].Description, "harborl1ne.example") || strings.Contains(alerts[0].Description, "harborline.shop") {
		t.Error(alerts[0].Description)
	}
	s = start() // what is known survives a restart
	look(s, "told once")

	dns.broken = "_dmarc"
	look(s, "no answer is no change")
	dns.broken = ""
	dns.txt["_dmarc."+own] = "v=DMARC1; p=quarantine"
	look(s, "a softer rule", "mail_record_weaker MEDIUM")
	delete(dns.txt, "_dmarc."+own)
	look(s, "no rule", "mail_record_weaker HIGH")
	look(s, "told once")
	dns.txt["_dmarc."+own] = "v=DMARC1; p=reject"
	look(s, "better again")
	dns.txt[own] = "v=spf1 +all"
	look(s, "SPF lets everybody", "mail_record_weaker HIGH The SPF record")

	if err := os.WriteFile(filepath.Join(data, "mail", "watched-domains.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	look(start(), "a broken file starts anew")
}

// A look without an end must be told, and must not start anew each hour.
func TestSlowLookWaitsADay(t *testing.T) {
	var log bytes.Buffer
	s := New()
	s.domainCheck = NewDomainSpoofChecker(nil)
	s.logger = zerolog.New(&log)
	w, err := newDomainWatch([]string{"harborline.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.dns, w.limit, s.domains = &names{stuck: true}, 20*time.Millisecond, w
	now := time.Now()
	if !w.due("harborline.example", now) {
		t.Error("the first look does not start")
	}
	s.lookAtDomain(t.Context(), "harborline.example", 0)
	if !strings.Contains(log.String(), `"level":"warn"`) || !strings.Contains(log.String(), "took too long") {
		t.Errorf("the log says %q", log.String())
	}
	if w.known["harborline.example"] != nil {
		t.Error("half a look was kept")
	}
	if w.due("harborline.example", now.Add(time.Hour)) || !w.due("harborline.example", now.Add(25*time.Hour)) {
		t.Error("the next look is not a day later")
	}
	// The end of the engine is no slow DNS server.
	log.Reset()
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if s.lookAtDomain(stopped, "harborline.example", 0); log.Len() > 0 {
		t.Errorf("the log says %q", log.String())
	}
}

func TestWatchedDomainSettings(t *testing.T) {
	for name, list := range map[string][]any{"an address": {"a@b.example"}, "too many": {"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"}} {
		if _, err := readMailSettings(map[string]any{"mail": map[string]any{"watch_domains": list}}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
