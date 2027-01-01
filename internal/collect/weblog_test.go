package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	caddyLine   = `{"level":"info","ts":1798797600.5241,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"93.184.20.9","remote_port":"41342","client_ip":"93.184.20.9","proto":"HTTP/2.0","method":"GET","host":"shop.example","uri":"/a?q=1","headers":{"User-Agent":["curl/8"],"Authorization":["Bearer secret-value"],"Referer":["https://x.example/"]}},"bytes_read":0,"user_id":"ana","duration":0.0009,"size":10900,"status":404,"resp_headers":{"Server":["Caddy"]}}`
	traefikLine = `{"ClientAddr":"93.184.20.9:56112","ClientHost":"93.184.20.9","ClientPort":"56112","ClientUsername":"ana","DownstreamContentSize":10900,"DownstreamStatus":404,"Duration":110001,"OriginStatus":404,"RequestHost":"shop.example","RequestMethod":"GET","RequestPath":"/a?q=1","RequestProtocol":"HTTP/1.1","StartUTC":"2027-01-01T10:00:00.5Z","level":"info","msg":"","request_User-Agent":"curl/8","request_Referer":"https://x.example/","time":"2027-01-01T10:00:01Z"}`
	envoyLine   = `{"authority":"shop.example","bytes_received":0,"bytes_sent":10900,"downstream_remote_address":"93.184.20.9:40888","duration":3,"method":"GET","path":"/a?q=1","protocol":"HTTP/1.1","response_code":404,"response_flags":"-","start_time":"2027-01-01T10:00:00.500Z","upstream_host":"10.0.0.3:80","user_agent":"curl/8","x_forwarded_for":"93.184.20.9","referer":"https://x.example/"}`
	nginxLine   = `{"time_iso8601":"2027-01-01T10:00:00+00:00","remote_addr":"93.184.20.9","remote_user":"ana","request":"GET /a?q=1 HTTP/1.1","status":"404","body_bytes_sent":"10900","http_referer":"https://x.example/","http_user_agent":"curl/8","host":"shop.example"}`
	haproxyText = `Jan  1 10:00:00 lb haproxy[14389]: 93.184.20.9:33317 [01/Jan/2027:10:00:00.655] http-in~ static/srv1 10/0/30/69/109 404 10900 - - ---- 1/1/1/1/0 0/0 {shop.example|curl/8} {} "GET /a?q=1 HTTP/1.1"`
	iisHead     = `#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes time-taken`
	iisLine     = `2027-01-01 10:00:00 10.0.0.4 GET /a q=1 443 ana 93.184.20.9 curl/8 https://x.example/ 404 0 2 10900 15`
)

// read gives the request event of a line, or nil.
func read(t *testing.T, c interface {
	publish(string, func(*core.SecurityEvent) error, zerolog.Logger) bool
}, line string) (request *core.SecurityEvent, all int) {
	t.Helper()
	c.publish(line, func(e *core.SecurityEvent) error {
		all++
		if e.Type == "http_request" {
			request = e
		}
		return nil
	}, zerolog.Nop())
	return request, all
}

func iis() *WebLogCollector {
	return &WebLogCollector{kind: "iis", tag: "web", fields: strings.Fields(iisHead)[1:]}
}

func TestEveryWebLogGivesTheSameEvent(t *testing.T) {
	web := NewNginxCollector("x", "web")
	for name, try := range map[string]func() (*core.SecurityEvent, int){
		"Caddy":      func() (*core.SecurityEvent, int) { return read(t, web, caddyLine) },
		"Traefik":    func() (*core.SecurityEvent, int) { return read(t, web, traefikLine) },
		"Envoy":      func() (*core.SecurityEvent, int) { return read(t, web, envoyLine) },
		"nginx JSON": func() (*core.SecurityEvent, int) { return read(t, web, nginxLine) },
		"HAProxy": func() (*core.SecurityEvent, int) {
			return read(t, NewWebLogCollector("haproxy", "x", "web"), haproxyText)
		},
		"IIS": func() (*core.SecurityEvent, int) { return read(t, iis(), iisLine) },
	} {
		e, n := try()
		if e == nil || n != 2 { // the request and the answer with an error
			t.Errorf("%s: %d events", name, n)
			continue
		}
		want := map[string]any{"method": "GET", "path": "/a?q=1", "status_code": "404", "response_size": "10900"}
		if name != "HAProxy" { // it writes no user and no time zone
			want["source_time_status"], want["source_timestamp"] = "reported", "2027-01-01T10:00:00Z"
			want["referer"] = "https://x.example/"
			if name != "Envoy" {
				want["user_id"] = "ana"
			}
			if e.UserAgent != "curl/8" {
				t.Errorf("%s: agent %q", name, e.UserAgent)
			}
		}
		for key, value := range want {
			if e.Details[key] != value {
				t.Errorf("%s: %s is %v", name, key, e.Details[key])
			}
		}
		if e.SourceIP != "93.184.20.9" || e.Source != "collector:web" || e.Details[core.LogKind] != "nginx" {
			t.Errorf("%s: %s from %s", name, e.SourceIP, e.Source)
		}
		if headers, _ := e.Details["headers"].(map[string]any); name == "Caddy" && headers["Authorization"] != "REDACTED" {
			t.Errorf("a secret was kept: %v", headers)
		}
	}
}

// A visitor can write anything into these fields. It may neither hide the
// request nor name somebody else.
func TestWebLogsWithInventedText(t *testing.T) {
	proxies, err := core.ReadTrustedProxies([]string{"10.0.0.0/8", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	plain, behind := NewNginxCollector("x", "web"), NewNginxCollector("x", "web")
	behind.proxies = proxies
	swap := func(line string, pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if !strings.Contains(line, pairs[i]) {
				t.Fatalf("no %s in the example", pairs[i])
			}
		}
		return strings.NewReplacer(pairs...).Replace(line)
	}
	const mine, list = `"93.184.20.9"`, `"8.8.8.8, 93.184.20.9"`
	for what, tc := range map[string]struct {
		c             *NginxCollector
		line, address string
	}{
		"Caddy, own list":             {plain, swap(caddyLine, `"client_ip":`+mine, `"client_ip":"8.8.8.8"`, `"User-Agent"`, `"X-Forwarded-For":["8.8.8.8"],"User-Agent"`), "93.184.20.9"},
		"Caddy behind a proxy":        {behind, swap(caddyLine, `"remote_ip":`+mine, `"remote_ip":"10.0.0.2"`, `"client_ip":`+mine, `"client_ip":"8.8.8.8"`, `"User-Agent"`, `"X-Forwarded-For":[`+list+`],"User-Agent"`), "93.184.20.9"},
		"Caddy, head lines left out":  {behind, swap(caddyLine, `"remote_ip":`+mine, `"remote_ip":"10.0.0.2"`), "93.184.20.9"},
		"Traefik, own list":           {plain, swap(traefikLine, `"ClientHost":`+mine, `"ClientHost":`+`"8.8.8.8"`), "93.184.20.9"},
		"Traefik behind a proxy":      {behind, swap(traefikLine, `93.184.20.9:56112`, `10.0.0.2:56112`, `"ClientHost":`+mine, `"ClientHost":`+list), "93.184.20.9"},
		"Traefik, only a list":        {plain, swap(traefikLine, `"ClientAddr":"93.184.20.9:56112",`, "", `"ClientHost":`+mine, `"ClientHost":`+list), ""},
		"Envoy behind a proxy":        {behind, swap(envoyLine, `93.184.20.9:40888`, `10.0.0.2:40888`, `"x_forwarded_for":`+mine, `"x_forwarded_for":"8.8.8.8, 93.184.20.9, 10.0.0.2"`), "93.184.20.9"},
		"nginx, own list":             {plain, swap(nginxLine, `"host"`, `"http_x_forwarded_for":"8.8.8.8","host"`), "93.184.20.9"},
		"nginx behind a proxy":        {behind, swap(nginxLine, `"remote_addr":`+mine, `"remote_addr":"10.0.0.2"`, `"host"`, `"http_x_forwarded_for":`+list+`,"host"`), "93.184.20.9"},
		"nginx, no address in list":   {behind, swap(nginxLine, `"remote_addr":`+mine, `"remote_addr":"10.0.0.2"`, `"host"`, `"http_x_forwarded_for":"8.8.8.8, ana","host"`), ""},
		"nginx writes signs as \\x22": {plain, swap(nginxLine, "curl/8", `a\x22b\x5Cu`), "93.184.20.9"},
		"nginx without escaping":      {plain, swap(nginxLine, "curl/8", `a","remote_addr":"8.8.8.8`), ""},
		"field name in a text":        {plain, swap(nginxLine, "curl/8", `a\",\"remote_addr\":\"8.8.8.8`), "93.184.20.9"},
	} {
		e, _ := read(t, tc.c, tc.line)
		if e == nil {
			t.Errorf("%s: the request is hidden", what)
			continue
		}
		if e.SourceIP != tc.address || e.Details["path"] != "/a?q=1" {
			t.Errorf("%s: %q on %v, want %q", what, e.SourceIP, e.Details["path"], tc.address)
		}
	}

	e, _ := read(t, plain, swap(nginxLine, "GET /a?q=1 HTTP/1.1", `GET /a?q=\x22><script> HTTP/1.1`))
	if e == nil || e.Details["path"] != `/a?q="><script>` {
		t.Errorf("signs as numbers: %+v", e)
	}
	haproxy := NewWebLogCollector("haproxy", "x", "web")
	for line, path := range map[string]string{
		strings.Replace(haproxyText, "/a?q=1", `/a?q=#22><script>`, 1):                                            `/a?q="><script>`,
		strings.Replace(haproxyText, `/a?q=1 HTTP/1.1"`, `/a?q=`+strings.Repeat("A", 900), 1):                     "/a?q=" + strings.Repeat("A", 900),
		strings.Replace(haproxyText, " 404 10900 ", " -1 0 ", 1):                                                  "/a?q=1",
		strings.Replace(haproxyText, "GET /a?q=1 HTTP/1.1", "<BADREQ>", 1):                                        "<BADREQ>",
		strings.TrimPrefix(haproxyText, "Jan  1 10:00:00 lb haproxy[14389]: "):                                    "/a?q=1",
		strings.Replace(haproxyText, "Jan  1 10:00:00 lb", "2027-01-01T10:00:00.1+00:00 lb", 1) + " 0/0000/0/0/0": "/a?q=1",
	} {
		if e, _ := read(t, haproxy, line); e == nil || e.Details["path"] != path || e.SourceIP != "93.184.20.9" {
			t.Errorf("%s: %+v", line, e)
		}
	}
	if e, _ := read(t, iis(), strings.Replace(iisLine, "curl/8", "93.184.1.1+8.8.8.8+#Fields:", 1)); e == nil || e.SourceIP != "93.184.20.9" {
		t.Errorf("IIS: %+v", e)
	}
}

func TestOtherLogsAreNoWebLogs(t *testing.T) {
	web := NewNginxCollector("x", "web")
	for _, line := range []string{
		`{"method":"GET","path":"/a","status":200,"msg":"my own program"}`,
		`{"request":"GET /a","status":"done"}`,
		`{"request":{"method":"charge","amount":5},"status":"ok"}`,
		`{"request":{"method":"GET","uri":"/a"},"status":"ok"}`,
		`{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com"}`,
		`{"RequestMethod":"GET"}`, `{"remote_addr":"1.2.3.4","status":"up"}`, `{"response_code":200,"path":"/a","method":"GET"}`,
		`[]`, `{`, `{}`, `null`, ``, `{"a":"\x"}`,
	} {
		if e, n := read(t, web, line); n != 0 {
			t.Errorf("%s: %+v", line, e)
		}
	}
	for _, line := range []string{
		"Jan  1 10:00:00 lb haproxy[14389]: Server web/srv1 is DOWN",
		"Jan  1 10:00:00 lb haproxy[14389]: 93.184.20.9:33317 [01/Jan/2027:10:00:00.655] tcp-in db/srv1 10/0/109 200 -- 1/1/1/1/0 0/0",
		"", "GET / HTTP/1.1",
	} {
		if _, n := read(t, NewWebLogCollector("haproxy", "x", ""), line); n != 0 {
			t.Errorf("HAProxy read %q", line)
		}
	}
	without := &WebLogCollector{kind: "iis", tag: "web"}
	for c, line := range map[*WebLogCollector]string{without: iisLine, iis(): iisLine + " more"} {
		if _, n := read(t, c, line); n != 0 {
			t.Errorf("IIS read %q without the right fields", line)
		}
	}
	// A restart writes the fields again, maybe others.
	c := iis()
	c.publish("#Fields: date time c-ip cs-method cs-uri-stem sc-status", nil, zerolog.Nop())
	if e, _ := read(t, c, "2027-01-01 10:00:00 93.184.20.9 GET /b 200"); e == nil || e.Details["path"] != "/b" {
		t.Errorf("new fields: %+v", e)
	}
}

func TestIISFieldsOfALogThatIsAlreadyThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "u_ex270101.log")
	text := "#Software: x\r\n#Fields: date time\r\n" + strings.Repeat("2027-01-01 10:00:00\r\n", 9000) +
		"2027-01-01 " + strings.Repeat("a", 9000) + "#Fields: wrong\r\n" + iisHead + "\r\n" + iisLine + "\r\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, filepath.Join(filepath.Dir(path), "u_ex*.log")} {
		if got := iisFields(name); !reflect.DeepEqual(got, strings.Fields(iisHead)[1:]) {
			t.Errorf("%v", got)
		}
	}
	if iisFields(filepath.Join(t.TempDir(), "none.log")) != nil {
		t.Error("fields of no file")
	}
}

func TestTrustedProxiesInTheSettings(t *testing.T) {
	for _, source := range []core.CollectorConfig{
		{Type: "nginx", LogPath: "x", TrustedProxies: []string{"ten"}},
		{Type: "json", LogPath: "x", TrustedProxies: []string{"0.0.0.0/0"}},
		{Type: "auth", LogPath: "x", TrustedProxies: []string{"10.0.0.1"}},
		{Type: "iis"}, {Type: "haproxy"},
	} {
		if (core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{source}}).Validate() == nil {
			t.Errorf("%+v was accepted", source)
		}
	}
	good := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "json", LogPath: "x", TrustedProxies: []string{"10.0.0.1", "fd00::/8"}}, {Type: "iis", LogPath: "x"}, {Type: "haproxy", LogPath: "x"}}}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
}
