package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/maildomain"
)

func TestCheckDomainOutput(t *testing.T) {
	r := &maildomain.Report{Domain: "company.example", Asked: 500, NotAsked: 7, Findings: []maildomain.Finding{{Level: maildomain.Good, About: "SPF", Text: "fine"}},
		LookAlikes: []maildomain.Neighbour{{LookAlike: maildomain.LookAlike{Name: "xn--a.example", How: "a letter of another script", Seen: "а.example"}, MailServer: "mx.trap.example"}}}
	var out, js bytes.Buffer
	writeDomain(&out, r, false)
	writeDomain(&js, r, true)
	for _, want := range []string{"1 of 500", "7 more names", "shown as а.example", "mx.trap.example"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in\n%s", want, &out)
		}
	}
	if !json.Valid(js.Bytes()) || needsLook(r) {
		t.Error(js.String())
	}
	r.Findings[0].Level = maildomain.Weak
	if !needsLook(r) {
		t.Error("a weak record is no finding")
	}
	if r.Findings[0].Level = maildomain.Unknown; !needsLook(r) {
		t.Error("an unknown SPF record passes")
	}
	out.Reset()
	writeUsage(&out, &maildomain.Usage{Domain: "company.example", Failed: 2, Sources: []maildomain.Source{{Address: "192.0.2.1", Messages: 2, DKIM: "news.example"}}, Skipped: []string{"x"}}, false)
	if text := out.String(); !strings.Contains(text, "signed by news.example") || !strings.Contains(text, "NOT READ") {
		t.Error(text)
	}
	names := ownNames(map[string]any{"trusted_domains": []any{"a.example", 7}, "mail": map[string]any{"own_domains": []any{"b.example"}}})
	if strings.Join(names, " ") != "a.example b.example" || ownNames(nil) != nil {
		t.Errorf("%v", names)
	}
}

func TestNamedDNSServer(t *testing.T) {
	for _, wrong := range []string{"dns.example", "", "1.2.3"} {
		if r, err := domainResolver(wrong); wrong != "" && err == nil || wrong == "" && r != net.DefaultResolver {
			t.Errorf("%q: %v %v", wrong, r, err)
		}
	}
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	dns, err := domainResolver(server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, _ = dns.LookupTXT(ctx, "company.example.")
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	question := make([]byte, 512)
	if n, _, err := server.ReadFrom(question); err != nil || !bytes.Contains(question[:n], []byte("company")) {
		t.Errorf("the named server was not asked: %v", err)
	}
}
