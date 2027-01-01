package network

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestListFromTAXII(t *testing.T) {
	t.Setenv("TAXII_LOGIN", "reader:pw")
	var asked []string
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if user, pw, _ := r.BasicAuth(); user != "reader" || pw != "pw" || r.Header.Get("Accept") != taxiiType {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked = append(asked, r.URL.Path+"?"+r.URL.RawQuery)
		w.Header().Set("Content-Type", taxiiType)
		w.Header().Set("X-TAXII-Date-Added-Last", "2026-12-01T00:00:00.5Z")
		switch {
		case r.URL.Query().Get("next") == "p2":
			fmt.Fprintf(w, `{"more":true,"objects":[%s]}`, indicator(2, "[ipv4-addr:value = '45.9.148.7']", ""))
		case r.URL.Query().Get("added_after") != "":
			fmt.Fprintf(w, `{"objects":[%s]}`, indicator(3, "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '45.9.148.8']", ""))
		default:
			fmt.Fprintf(w, `{"more":true,"next":"p2","objects":[%s,{"type":"malware","id":"malware--1"}]}`, indicator(1, "[domain-name:value = 'bad.example']", ""))
		}
	})
	g, cp, err := startDownload(t, t.TempDir(), map[string]interface{}{"url": server.URL + "/api/collections/91a7/", "kind": "taxii", "token_env": "TAXII_LOGIN", "auth": "basic"})
	if err != nil {
		t.Fatal(err)
	}
	until(t, "the collection", func() bool { return g.ThreatIntelStatus().Feeds[0].Active == 3 })
	_ = g.HandleEvent(dnsLookup(office, "www.bad.example"))
	_ = g.HandleEvent(flow(office, "45.9.148.8"))
	if n := len(cp.ofType("threat_feed_match")); n != 2 {
		t.Errorf("%d matches: %v", n, cp.alertTitles())
	}
	want := []string{"limit=1000&match%5Btype%5D=indicator", "limit=1000&match%5Btype%5D=indicator&next=p2", "added_after=2026-12-01T00%3A00%3A00.5Z&limit=1000&match%5Btype%5D=indicator"}
	for i := range want {
		want[i] = "/api/collections/91a7/objects/?" + want[i]
	}
	if !slices.Equal(asked, want) {
		t.Errorf("asked %q", asked)
	}
}

// The OASIS server gives the same "next" for all pages.
func TestListWithOneMarkerForAllPages(t *testing.T) {
	asked := 0
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.Header().Set("Content-Type", taxiiType)
		fmt.Fprintf(w, `{"more":%v,"next":"p2","objects":[%s]}`, asked < 4, indicator(asked, fmt.Sprintf("[ipv4-addr:value = '45.9.148.%d']", asked), ""))
	})
	g, _, err := startDownload(t, t.TempDir(), map[string]interface{}{"url": server.URL + "/api/collections/91a7/", "kind": "taxii"})
	if err != nil {
		t.Fatal(err)
	}
	until(t, "the collection", func() bool { return g.ThreatIntelStatus().Feeds[0].Active == 4 })
}

func TestListFromMISP(t *testing.T) {
	t.Setenv("MISP_KEY", "misp-key-1")
	var question map[string]any
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "misp-key-1" || r.URL.Path != "/attributes/restSearch" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&question)
		w.Header().Set("Content-Type", "text/html; charset=UTF-8") // as MISP does
		fmt.Fprint(w, "45.9.148.7\nbad.example\n10.0.0.5\n"+strings.Repeat("ab", 32)+"\n")
	})
	g, cp, err := startDownload(t, t.TempDir(), map[string]interface{}{"url": server.URL, "kind": "misp", "token_env": "MISP_KEY", "days": 30})
	if err != nil {
		t.Fatal(err)
	}
	until(t, "the attributes", func() bool { return g.ThreatIntelStatus().Feeds[0].Active == 3 })
	_ = g.HandleEvent(flow(office, "45.9.148.7"))
	_ = g.HandleEvent(flow(office, "10.0.0.5"))
	if n := len(cp.ofType("threat_feed_match")); n != 1 {
		t.Errorf("%d matches: %v", n, cp.alertTitles())
	}
	if question["returnFormat"] != "text" || question["to_ids"] != 1.0 || question["timestamp"] != "30d" {
		t.Errorf("%v", question)
	}
}

// Whatever a server answers, the last good list stays and no key is told.
func TestBadAnswersOfListServers(t *testing.T) {
	t.Setenv("KEY", "SECRETKEY")
	for name, c := range map[string]struct {
		kind, kindOfText, body, want string
		status                       int
	}{
		"wrong key":      {"misp", "application/json", `{"message":"no"}`, "check the key", 403},
		"sign-in page":   {"misp", "text/html", "<!DOCTYPE html><html>", "web page", 200},
		"not TAXII":      {"taxii", "text/html", "<html>", "no TAXII 2.1 envelope", 200},
		"more, no place": {"taxii", taxiiType, `{"more":true,"objects":[]}`, "but not where", 200},
		"a loop":         {"taxii", taxiiType, `{"more":true,"next":"1","objects":[]}`, "but not where", 200},
		"the same page":  {"taxii", taxiiType, `{"more":true,"next":"1","objects":[` + indicator(1, "[ipv4-addr:value = '45.9.148.1']", "") + `]}`, "but not where", 200},
		"nothing in it":  {"taxii", taxiiType, `{}`, "no usable indicators", 200},
	} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int64
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				w.Header().Set("Content-Type", c.kindOfText)
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
			}))
			defer server.Close()
			list, err := newFeedDownloads([]interface{}{map[string]interface{}{"url": server.URL + "/SECRETKEY", "kind": c.kind, "token_env": "KEY"}}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			err = list[0].fetch(t.Context(), server.Client())
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "SECRETKEY") || asked.Load() > 3 {
				t.Errorf("%d questions, %v", asked.Load(), err)
			}
		})
	}
}

// A server inside the network often has a certificate of the company itself.
func TestListServerWithItsOwnCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "45.9.148.7\n") }))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, with := range []bool{false, true} {
		entry := map[string]interface{}{"url": server.URL}
		if with {
			entry["ca_file"] = ca
		}
		list, err := newFeedDownloads([]interface{}{entry}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := list[0].fetch(t.Context(), newFeedClient()); (err == nil) != with {
			t.Errorf("with the certificate %v: %v", with, err)
		}
	}
}

func TestListServerSettings(t *testing.T) {
	t.Setenv("KEY", "k")
	for name, entry := range map[string]map[string]interface{}{
		"(use list, ":     {"kind": "ftp"},
		"token_env":       {"kind": "misp"},
		"auth is unknown": {"token_env": "KEY", "auth": "digest"},
		"user:password":   {"token_env": "KEY", "auth": "basic"},
		"auth needs":      {"auth": "bearer"},
		"is empty":        {"token_env": "ONESEC_TEST_NOT_SET"},
		"only for kind":   {"days": 4},
		"ca_file must be": {"ca_file": "no-such-file.pem"},
		"unknown setting": {"token": "k"},
	} {
		entry["url"] = "https://lists.example/a"
		if _, err := newFeedDownloads([]interface{}{entry}, t.TempDir()); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStixPatternsWithSeveralParts(t *testing.T) {
	md5, sha := strings.Repeat("a1", 16), strings.Repeat("b2", 32)
	for pattern, want := range map[string]int{
		"[ipv4-addr:value = '45.9.148.7' OR domain-name:value = 'bad.example']":                                             2,
		"[ipv4-addr:value='45.9.148.7'] OR [ipv4-addr:value='45.9.148.8'] OR [domain-name:value='bad.example']":             3,
		"[file:hashes.MD5 = '" + md5 + "' AND file:hashes.'SHA-256' = '" + sha + "']":                                       2,
		"[file:hashes.'SHA-256' = '" + sha + "' AND file:hashes.'SHA-512' = '" + sha + sha + "']":                           1,
		"[network-traffic:dst_ref.type = 'ipv6-addr' AND network-traffic:dst_ref.value = '2a02:4780::9']":                   1,
		"[network-traffic:dst_ref.value = '45.9.148.7']":                                                                    1,
		"[ipv4-addr:value = '45.9.148.7' AND domain-name:value = 'bad.example']":                                            0,
		"[ipv4-addr:value = '45.9.148.7' OR file:name = 'x']":                                                               0,
		"[file:hashes.MD5 = '" + md5 + "' AND file:name = 'x']":                                                             0,
		"[ipv4-addr:value = '45.9.148.7'] FOLLOWEDBY [domain-name:value = 'bad.example']":                                   0,
		"[ipv4-addr:value != '45.9.148.7']":                                                                                 0,
		"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '45.9.148.7' AND file:name = 'x']": 0,
	} {
		path := filepath.Join(t.TempDir(), "list.json")
		if err := os.WriteFile(path, []byte(`{"type":"bundle","objects":[`+indicator(1, pattern, "")+`,`+indicator(2, "[domain-name:value = 'other.example']", "")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := loadThreatFeed(path, true)
		if err != nil {
			t.Fatal(err)
		}
		if f.indicators != want+1 || (f.unsupported == 0) != (want > 0) {
			t.Errorf("%s: %d entries and %d unsupported, want %d", pattern, f.indicators-1, f.unsupported, want)
		}
	}
}
