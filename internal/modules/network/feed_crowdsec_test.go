package network

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func decision(scope, value, extra string) string {
	return fmt.Sprintf(`{"duration":"3h59m","id":1,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":%q,"value":%q%s}`, scope, value, extra)
}

func TestListFromCrowdSec(t *testing.T) {
	t.Setenv("CROWDSEC_KEY", "bouncer-key-1")
	ban := `,"type":"ban"`
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "bouncer-key-1" || r.Header.Get("Authorization") != "" || r.URL.Path != crowdSecPath ||
			r.URL.Query().Get("startup") != "true" || r.URL.Query().Get("origins") != "CAPI" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"deleted":[%s],"new":[%s]}`, decision("Ip", "45.9.148.99", ban), strings.Join([]string{
			decision("Ip", "45.9.148.7", ban), decision("Ip", "45.9.148.7", ban), decision("Range", "45.9.149.0/24", `,"type":"captcha"`),
			decision("Ip", "2a00:1::7", ban), decision("Country", "FR", ban), decision("Ip", "45.9.148.8", ban+`,"simulated":true`),
			decision("Ip", "45.9.148.9", `,"type":"allow"`), decision("Ip", "192.168.1.5", ban), decision("Ip", "x\n45.9.148.10", ban)}, ","))
	})
	g, cp, err := startDownload(t, t.TempDir(), map[string]interface{}{"url": server.URL + "/?origins=CAPI", "kind": "crowdsec", "token_env": "CROWDSEC_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	until(t, "the decisions", func() bool { return g.ThreatIntelStatus().Feeds[0].Active == 3 })
	for _, address := range []string{"45.9.148.7", "45.9.149.20", "45.9.148.8", "45.9.148.9", "45.9.148.10", "45.9.148.99"} {
		_ = g.HandleEvent(flow(office, address))
	}
	if n := len(cp.ofType("threat_feed_match")); n != 2 {
		t.Errorf("%d matches: %v", n, cp.alertTitles())
	}
}

func TestAnswersOfCrowdSec(t *testing.T) {
	t.Setenv("KEY", "SECRETKEY")
	for name, c := range map[string]struct {
		status     int
		body, want string // no want: the list can be used
	}{
		"nobody is blocked": {200, `{"deleted":null,"new":null}`, ""},
		"an empty list":     {200, `{"new":[]}`, ""},
		"wrong key":         {403, `{"message":"access forbidden"}`, "check the key"},
		"a web page":        {200, `<html>`, "not a list of decisions"},
		"another API":       {200, `{"message":"hello"}`, "not a list of decisions"},
		"nothing":           {200, `{}`, "not a list of decisions"},
		"a text":            {200, `{"new":"45.9.148.7"}`, "not a list of decisions"},
		"half of it":        {200, `{"new":[` + decision("Ip", "45.9.148.7", "") + `,`, "broke off"},
		"no end":            {200, `{"new":[]`, "not a list of decisions"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { // as on this computer, without a certificate
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer server.Close()
			list, err := newFeedDownloads([]interface{}{map[string]interface{}{"url": server.URL, "kind": "crowdsec", "token_env": "KEY"}}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			err = list[0].fetch(t.Context(), server.Client())
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "SECRETKEY")) {
				t.Errorf("%v", err)
			}
			if list[0].every.Hours() != 1 {
				t.Errorf("asks every %v", list[0].every)
			}
		})
	}
}

func TestCrowdSecSettings(t *testing.T) {
	t.Setenv("KEY", "k")
	for name, entry := range map[string]map[string]interface{}{
		"needs token_env":      {"url": "http://127.0.0.1:8080", "kind": "crowdsec"},
		"auth is not for":      {"url": "http://127.0.0.1:8080", "kind": "crowdsec", "token_env": "KEY", "auth": "bearer"},
		"must be an https":     {"url": "http://10.0.0.5:8080", "kind": "crowdsec", "token_env": "KEY"},
		"url must be an https": {"url": "http://127.0.0.1:8080/list.txt"},
	} {
		if _, err := newFeedDownloads([]interface{}{entry}, t.TempDir()); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The key must not follow a redirect to another computer.
func TestCrowdSecKeyStaysWithItsServer(t *testing.T) {
	t.Setenv("KEY", "k")
	got := "nobody asked"
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Api-Key") }))
	defer other.Close()
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) })
	list, err := newFeedDownloads([]interface{}{map[string]interface{}{"url": server.URL, "kind": "crowdsec", "token_env": "KEY"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := list[0].fetch(t.Context(), newFeedClient()); err == nil || got != "" {
		t.Errorf("%v, the other server got %q", err, got)
	}
}
