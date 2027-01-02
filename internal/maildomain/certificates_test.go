package maildomain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	oldPage  = `[{"id":"1","dns_names":["WWW.company.example","other.example","company.example"],"issuer":{"name":"C=US, O=Let's Encrypt, CN=R3"},"not_before":"2026-11-01T00:00:00Z","not_after":"2027-02-01T00:00:00Z"}]`
	newPage  = `[{"id":"2","dns_names":["*.company.example","company.example.evil.example","x y.company.example"],"issuer":{"name":"C=US, O=\"DigiCert, Inc.\", CN=G2"},"not_before":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z"}]`
	crtshOne = `[{"id":7,"issuer_name":"C=GB, O=Sectigo\\, Limited, CN=A","name_value":"shop.company.example\nme@company.example","not_before":"2026-12-05T01:02:03","not_after":"2027-03-05T01:02:03"}]`
	crtshTop = `[{"id":7,"issuer_name":"C=GB, O=Sectigo\\, Limited, CN=A","name_value":"company.example","not_before":"2026-12-05T01:02:03","not_after":"2027-03-05T01:02:03"}]`
)

func certificateLogs(t *testing.T, spotter, crtsh func(w http.ResponseWriter, r *http.Request, n int)) (*Certificates, func() (int, int)) {
	t.Helper()
	var mu sync.Mutex
	var a, b int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		spot := strings.HasPrefix(r.URL.Path, "/v1/")
		if spot {
			a++
		} else {
			b++
		}
		n, m := a, b
		mu.Unlock()
		if spot {
			spotter(w, r, n)
		} else {
			crtsh(w, r, m)
		}
	}))
	t.Cleanup(server.Close)
	c := newCertificates(server.URL, server.URL, netip.Addr.IsLoopback)
	c.client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c.pause = time.Millisecond
	return c, func() (int, int) { mu.Lock(); defer mu.Unlock(); return a, b }
}

func TestCertificatesOfADomain(t *testing.T) {
	busy := func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(http.StatusBadGateway) }
	c, asked := certificateLogs(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		q := r.URL.Query()
		if q.Get("domain") != "company.example" || q.Get("include_subdomains") != "true" || len(q["expand"]) != 2 {
			t.Errorf("asked for %s", r.URL)
		}
		if q.Get("after") == "" {
			w.Header().Set("Link", `<https://x/?after=1>; rel="next"; results="true"`)
			fmt.Fprint(w, oldPage)
			return
		}
		w.Header().Set("Link", `<https://x/?after=2>; rel="next"; results="false"`)
		fmt.Fprint(w, newPage)
	}, busy)
	list, err := c.Find(context.Background(), "company.example")
	if err != nil || !list.Complete || list.Source != "Cert Spotter" || len(list.Certificates) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	if got := list.Certificates[0]; got.Issuer != "DigiCert, Inc." || strings.Join(got.Names, " ") != "*.company.example" {
		t.Errorf("%+v", got)
	}
	if got := list.Certificates[1]; got.Issuer != "Let's Encrypt" || strings.Join(got.Names, " ") != "company.example www.company.example" {
		t.Errorf("%+v", got)
	}
	if a, b := asked(); a != 2 || b != 0 {
		t.Error(a, b)
	}

	// The second service answers when the first one does not, and at the third try.
	// It gets one question for the domain and one for the names below it.
	c, _ = certificateLogs(t, busy, func(w http.ResponseWriter, r *http.Request, n int) {
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Query().Get("q") {
		case "company.example":
			fmt.Fprint(w, crtshTop)
		case "%.company.example":
			fmt.Fprint(w, crtshOne)
		}
	})
	list, err = c.Find(context.Background(), "company.example")
	if err != nil || !list.Complete || list.Source != "crt.sh" || len(list.Certificates) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	if got := list.Certificates[0]; got.Issuer != "Sectigo, Limited" || strings.Join(got.Names, " ") != "company.example shop.company.example" || got.From.Format(time.DateOnly) != "2026-12-05" {
		t.Errorf("%+v", got)
	}

	// No answer is no empty list.
	c, asked = certificateLogs(t, busy, func(w http.ResponseWriter, _ *http.Request, _ int) { fmt.Fprint(w, "<html>") })
	if list, err = c.Find(context.Background(), "company.example"); err == nil || !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("%+v %v", list, err)
	}
	if a, b := asked(); a != 1 || b != 1 {
		t.Error(a, b)
	}

	// A list without an end is cut and says so.
	c, asked = certificateLogs(t, func(w http.ResponseWriter, _ *http.Request, _ int) { fmt.Fprint(w, oldPage) }, busy)
	if list, err = c.Find(context.Background(), "company.example"); err != nil || list.Complete {
		t.Errorf("%+v %v", list, err)
	}
	if a, b := asked(); a != certificatePages || b != 3 {
		t.Error(a, b)
	}

	// Then the newest entries are missing, so the whole list of the other one counts.
	c, _ = certificateLogs(t, func(w http.ResponseWriter, _ *http.Request, _ int) { fmt.Fprint(w, oldPage) },
		func(w http.ResponseWriter, _ *http.Request, _ int) { fmt.Fprint(w, crtshOne) })
	if list, err = c.Find(context.Background(), "company.example"); err != nil || !list.Complete || list.Source != "crt.sh" {
		t.Errorf("%+v %v", list, err)
	}

	// Without the names below the domain, the list is not complete.
	c, _ = certificateLogs(t, busy, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.URL.Query().Get("q") != "company.example" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, crtshTop)
	})
	if list, err = c.Find(context.Background(), "company.example"); err != nil || list.Complete || len(list.Certificates) != 1 {
		t.Errorf("%+v %v", list, err)
	}
}

func TestLearnCertificates(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2027, 1, n, 0, 0, 0, 0, time.UTC) }
	look := func(k *KnownCertificates, certificates ...Certificate) (string, *KnownCertificates) {
		fresh, err := k.Learn(&CertificateList{Domain: "company.example", Certificates: certificates})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range fresh {
			out = append(out, fmt.Sprintf("%s %s %v %v", n.Name, n.Issuer, n.KnownAs, n.FirstOne))
		}
		data, _ := json.Marshal(k)
		if k, err = ReadKnownCertificates(data, "company.example"); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "; "), k
	}
	k, err := ReadKnownCertificates(nil, "company.example")
	if err != nil {
		t.Fatal(err)
	}
	got, k := look(k, Certificate{Names: []string{"company.example", "www.company.example"}, Issuer: "A", From: day(1)})
	if got != "www.company.example A [] true; company.example A [] true" {
		t.Error(got)
	}
	if got, k = look(k, Certificate{Names: []string{"www.company.example"}, Issuer: "A", From: day(2)}); got != "" { // a renewal
		t.Error(got)
	}
	got, k = look(k, Certificate{Names: []string{"vpn.company.example"}, Issuer: "A", From: day(4)}, Certificate{Names: []string{"www.company.example"}, Issuer: "B", From: day(3)})
	if got != "vpn.company.example A [] true; www.company.example B [A] false" {
		t.Error(got)
	}
	if got, _ = look(k); got != "" {
		t.Error(got)
	}
	k.Sources = nil // as in the file of an older build
	for _, step := range []struct {
		source  string
		strange bool
	}{{"Cert Spotter", false}, {"Cert Spotter", false}, {"crt.sh", true}, {"crt.sh", false}, {"Cert Spotter", false}} {
		list := &CertificateList{Domain: "company.example", Source: step.source}
		if k.Strange(list) != step.strange {
			t.Errorf("%s after %v: not %v", step.source, k.Sources, step.strange)
		}
		if _, err := k.Learn(list); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "[]", "{}", `{"domain":"other.example","issuers":{}}`} {
		if _, err := ReadKnownCertificates([]byte(bad), "company.example"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
