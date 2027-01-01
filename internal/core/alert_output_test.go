package core

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/racetest"
	"github.com/rs/zerolog"
)

// hostileTitle tries to end the record and start a second, forged one.
const hostileTitle = "x|10|fake\r\n<34>1 2027-01-01T00:00:00Z evil app 1 - - CEF:0|a|b|1|c|d|10|\n\ty=1\u2028z \\"

func quickOutputs(t *testing.T) {
	t.Helper()
	old := outputRetry
	outputRetry = func() WebhookRetryConfig {
		cfg := DefaultWebhookRetryConfig()
		cfg.InitialBackoff, cfg.MaxBackoff, cfg.CircuitPause = 5*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond
		return cfg
	}
	t.Cleanup(func() { outputRetry = old })
}

func startOutputs(t *testing.T, logger zerolog.Logger, dir string, outputs ...OutputConfig) *AlertOutputs {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Alerts.Outputs, cfg.Alerts.DeliveryDir = outputs, dir
	all, err := newAlertOutputs(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(all.Stop)
	return all
}

func testAlert(title string) *Alert {
	event := NewSecurityEvent("auth_fortress", "brute_force", SeverityHigh, "guesses")
	event.SourceIP = "203.0.113.9"
	a := NewAlert(event, title, "many wrong passwords a=b\nsecond line "+title)
	a.Metadata["username"] = "root"
	a.Metadata["tries"] = 12
	return a
}

// receiveSyslog accepts connections and hands over each record it parses.
func receiveSyslog(t *testing.T, listener net.Listener, octets bool) <-chan string {
	t.Helper()
	records := make(chan string, 100)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					if !octets {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						records <- strings.TrimSuffix(line, "\n")
						continue
					}
					length, err := r.ReadString(' ')
					n, convErr := strconv.Atoi(strings.TrimSpace(length))
					if err != nil || convErr != nil || n > maxSyslogRecord {
						return
					}
					frame := make([]byte, n)
					if _, err := io.ReadFull(r, frame); err != nil {
						return
					}
					records <- string(frame)
				}
			}()
		}
	}()
	return records
}

func next(t *testing.T, records <-chan string) string {
	t.Helper()
	select {
	case r := <-records:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no record arrived")
		return ""
	}
}

func noMore(t *testing.T, records <-chan string) {
	t.Helper()
	select {
	case r := <-records:
		t.Fatalf("a record too many: %q", r)
	case <-time.After(150 * time.Millisecond):
	}
}

func listen(t *testing.T, address string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var rfc5424 = regexp.MustCompile(`^<(\d+)>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \S+ 1sec \d+ brute_force - (.*)$`)

func message(t *testing.T, record string) string {
	t.Helper()
	m := rfc5424.FindStringSubmatch(record)
	if m == nil {
		t.Fatalf("not an RFC 5424 record: %q", record)
	}
	if m[1] != "131" { // local0 and error, for HIGH
		t.Fatalf("priority %s", m[1])
	}
	if strings.ContainsAny(record, "\r\n\u2028") {
		t.Fatalf("line break inside a record: %q", record)
	}
	return m[2]
}

// pipes counts the field separators of a CEF header, leaving out escaped ones.
func pipes(s string) (at []int) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '|':
			at = append(at, i)
		}
	}
	return at
}

func TestSyslogCEFOverTCPKeepsOneRecordPerAlert(t *testing.T) {
	listener := listen(t, "127.0.0.1:0")
	records := receiveSyslog(t, listener, true)
	all := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "siem", Type: "syslog", Address: listener.Addr().String(), Protocol: "tcp", Format: "cef"})
	all.Send(testAlert(hostileTitle))
	all.Send(testAlert("second"))

	first := message(t, next(t, records))
	cef := first
	if !strings.HasPrefix(cef, "CEF:0|1-SEC|1-SEC|") {
		t.Fatal(cef)
	}
	// Seven pipes of the header, then the extension, where a pipe is plain text.
	at := pipes(cef)
	if len(at) < 7 {
		t.Fatal(cef)
	}
	header, extension := cef[:at[6]], cef[at[6]+1:]
	if !strings.HasSuffix(header, "|8") || !strings.Contains(header, `x\|10\|fake  <34>1`) {
		t.Fatalf("header %q", header)
	}
	for _, want := range []string{"cat=auth_fortress", "src=203.0.113.9", "suser=root", `msg=many wrong passwords a\=b\nsecond line`, `y\=1`} {
		if !strings.Contains(extension, want) {
			t.Errorf("extension lacks %q: %q", want, extension)
		}
	}
	// No bare = may come from the alert: each one starts a known field.
	for _, m := range regexp.MustCompile(`(\S*)=`).FindAllStringSubmatchIndex(extension, -1) {
		word := extension[m[2]:m[3]]
		if strings.HasSuffix(word, `\`) {
			continue
		}
		if !strings.Contains(" rt externalId cat dvchost src suser msg ", " "+word+" ") {
			t.Errorf("forged field %q in %q", word, extension)
		}
	}
	if second := message(t, next(t, records)); !strings.Contains(second, "|second|8|") {
		t.Fatal(second)
	}
	noMore(t, records)
	waitFor(t, "the output", func() bool { return all.Stats()[0]["sent"] == uint64(2) })
}

func TestSyslogLEEFWithNewlineFraming(t *testing.T) {
	listener := listen(t, "127.0.0.1:0")
	records := receiveSyslog(t, listener, false)
	all := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "qradar", Type: "syslog", Address: listener.Addr().String(), Protocol: "tcp", Format: "leef", Framing: "newline"})
	all.Send(testAlert(hostileTitle))

	leef := message(t, next(t, records))
	parts := strings.SplitN(leef, "|", 7)
	if len(parts) != 7 || parts[0] != "LEEF:2.0" || parts[4] != "brute_force" || parts[5] != "x09" {
		t.Fatalf("header: %q", leef)
	}
	fields := map[string]string{}
	for _, field := range strings.Split(parts[6], "\t") {
		key, value, ok := strings.Cut(field, "=")
		if _, twice := fields[key]; !ok || twice {
			t.Fatalf("broken field %q in %q", field, leef)
		}
		fields[key] = value
	}
	if len(fields) != 10 || fields["sev"] != "8" || fields["src"] != "203.0.113.9" || !strings.Contains(fields["title"], "y=1") {
		t.Fatalf("fields: %#v", fields)
	}
	noMore(t, records)
}

func TestSyslogJSONOverUDP(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	all := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "udp", Type: "syslog", Address: server.LocalAddr().String(), Protocol: "udp"})
	alert := testAlert(hostileTitle)
	alert.Description = strings.Repeat("long ", 30_000) // too large for one packet
	all.Send(alert)

	buf := make([]byte, 1<<16)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := server.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(message(t, string(buf[:n]))), &got); err != nil {
		t.Fatal(err)
	}
	if got["id"] != alert.ID || got["title"] != hostileTitle || got["truncated"] != true {
		t.Fatalf("%v %v", got["id"], got["truncated"])
	}
	stats := all.Stats()[0]
	if stats["best_effort"] != true || stats["stored"] != false {
		t.Fatalf("udp must say that it is best effort and keeps nothing: %v", stats)
	}
}

// testCA writes a CA file and returns a server certificate for 127.0.0.1.
func testCA(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	template := func(serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	}
	caKey, key := newKey(), newKey()
	ca := template(1)
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	leaf := template(2)
	leaf.IPAddresses, leaf.ExtKeyUsage = []net.IP{net.ParseIP("127.0.0.1")}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}
}

func TestSyslogOverTLSChecksTheCertificate(t *testing.T) {
	quickOutputs(t)
	caFile, cert := testCA(t)
	otherCA, _ := testCA(t)
	listener := tls.NewListener(listen(t, "127.0.0.1:0"), &tls.Config{Certificates: []tls.Certificate{cert}})
	records := receiveSyslog(t, listener, true)
	output := OutputConfig{Name: "tls", Type: "syslog", Address: listener.Addr().String(), Protocol: "tls", Format: "cef", CAFile: caFile}
	startOutputs(t, zerolog.Nop(), "", output).Send(testAlert("over tls"))
	if got := message(t, next(t, records)); !strings.Contains(got, "|over tls|") {
		t.Fatal(got)
	}

	for name, file := range map[string]string{"system roots": "", "another CA": otherCA} {
		output.CAFile = file
		all := startOutputs(t, zerolog.Nop(), "", output)
		all.Send(testAlert("must not arrive"))
		waitFor(t, "the output", func() bool { return strings.Contains(all.Stats()[0]["last_error"].(string), "certificate") })
		noMore(t, records)
		if sent := all.Stats()[0]["sent"]; sent != uint64(0) {
			t.Fatalf("%s: sent %v", name, sent)
		}
	}
}

func TestSyslogSurvivesAnOutageAndARestart(t *testing.T) {
	quickOutputs(t)
	listener := listen(t, "127.0.0.1:0")
	address := listener.Addr().String()
	listener.Close() // the receiver is down
	dir := t.TempDir()
	output := OutputConfig{Name: "siem", Type: "syslog", Address: address, Protocol: "tcp", Format: "json"}

	all := startOutputs(t, zerolog.Nop(), dir, output)
	all.Send(testAlert("while down"))
	waitFor(t, "the output", func() bool { return all.Stats()[0]["last_error"] != "" })
	if s := all.Stats()[0]; s["sent"] != uint64(0) || s["waiting"] != 1 || s["stored"] != true {
		t.Fatalf("%v", s)
	}
	all.Stop() // the engine stops while the receiver is still down

	records := receiveSyslog(t, listen(t, address), true)
	all = startOutputs(t, zerolog.Nop(), dir, output)
	if got := message(t, next(t, records)); !strings.Contains(got, `"title":"while down"`) {
		t.Fatal(got)
	}
	waitFor(t, "the output", func() bool { s := all.Stats()[0]; return s["sent"] == uint64(1) && s["waiting"] == 0 })
	noMore(t, records)
}

func TestSyslogReconnectsWhenTheReceiverComesBack(t *testing.T) {
	quickOutputs(t)
	listener := listen(t, "127.0.0.1:0")
	address := listener.Addr().String()
	conns := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conns <- conn
		}
	}()
	all := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "siem", Type: "syslog", Address: address, Protocol: "tcp", Format: "json"})
	all.Send(testAlert("before"))
	conn := <-conns
	if _, err := conn.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	conn.Close()
	time.Sleep(100 * time.Millisecond) // the sender sees the end of the connection
	all.Send(testAlert("after"))
	waitFor(t, "the output", func() bool { return all.Stats()[0]["last_error"] != "" })
	records := receiveSyslog(t, listen(t, address), true)
	if got := next(t, records); !strings.Contains(got, `"title":"after"`) {
		t.Fatal(got)
	}
}

func TestSlowReceiverNeverDelaysAlerts(t *testing.T) {
	listener := listen(t, "127.0.0.1:0") // accepts in the backlog and never reads
	defer listener.Close()
	all := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "slow", Type: "syslog", Address: listener.Addr().String(), Protocol: "tcp", Format: "json"})
	alert := testAlert("flood")
	alert.Description = strings.Repeat("x", 4000)
	const flood = 5000
	start := time.Now()
	for range flood {
		all.Send(alert)
	}
	if took := time.Since(start); took > 5*time.Second*racetest.Slow {
		t.Fatalf("queueing took %v", took)
	}
	s := all.Stats()[0]
	if s["dropped"].(uint64) == 0 {
		t.Fatalf("a full queue must be counted: %v", s)
	}
	if total := int(s["dropped"].(uint64)) + int(s["sent"].(uint64)) + int(s["failed"].(uint64)) + s["waiting"].(int); total < flood-1 || total > flood+1 {
		t.Fatalf("alerts unaccounted for: %d of %d, %v", total, flood, s)
	}
}

// notStored fails the test when a token reached a log line or a stored file.
func notStored(t *testing.T, token, dir string, logs *bytes.Buffer) {
	t.Helper()
	if strings.Contains(logs.String(), token) {
		t.Error("the token is in the log")
	}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if bytes.Contains(data, []byte(token)) {
			t.Error("the token is in", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func serverCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSplunkOutput(t *testing.T) {
	quickOutputs(t)
	const token = "11111111-2222-3333-4444-555555555555"
	t.Setenv("TEST_HEC_TOKEN", token)
	var calls atomic.Int32
	bodies := make(chan map[string]any, 10)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services/collector/event" || r.Header.Get("Authorization") != "Splunk "+token {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden) // the token is not enabled yet
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies <- body
	}))
	defer server.Close()
	var logs bytes.Buffer
	dir := t.TempDir()
	output := OutputConfig{Name: "splunk", Type: "splunk_hec", URL: server.URL, TokenEnv: "TEST_HEC_TOKEN", Index: "security", CAFile: serverCA(t, server)}
	all := startOutputs(t, zerolog.New(zerolog.SyncWriter(&logs)), dir, output)
	alert := testAlert("to splunk")
	all.Send(alert)
	select {
	case body := <-bodies:
		event, _ := body["event"].(map[string]any)
		if body["index"] != "security" || body["sourcetype"] != "1sec:alert" || event["id"] != alert.ID || body["time"].(float64) < 1 {
			t.Fatalf("%v", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived")
	}
	waitFor(t, "the output", func() bool { return all.Stats()[0]["sent"] == uint64(1) })
	all.Stop()
	notStored(t, token, dir, &logs)

	// Without the CA file the certificate is unknown, and nothing is sent.
	output.CAFile = ""
	before := calls.Load()
	strict := startOutputs(t, zerolog.Nop(), "", output)
	strict.Send(testAlert("unknown certificate"))
	waitFor(t, "the output", func() bool { return strings.Contains(strict.Stats()[0]["last_error"].(string), "certificate") })
	if calls.Load() != before {
		t.Fatal("a request reached a server with an unknown certificate")
	}
}

func TestElasticsearchOutput(t *testing.T) {
	quickOutputs(t)
	const password = "admin:correct-horse"
	t.Setenv("TEST_ES_LOGIN", password)
	type request struct {
		method, path, auth string
		doc                map[string]any
	}
	requests := make(chan request, 10)
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&doc)
		code := int(status.Load())
		if code != http.StatusServiceUnavailable {
			requests <- request{r.Method, r.URL.Path, r.Header.Get("Authorization"), doc}
		}
		w.WriteHeader(code)
	}))
	defer server.Close()
	var logs bytes.Buffer
	dir := t.TempDir()
	all := startOutputs(t, zerolog.New(zerolog.SyncWriter(&logs)), dir,
		OutputConfig{Name: "es", Type: "elasticsearch", URL: server.URL, TokenEnv: "TEST_ES_LOGIN", Auth: "basic"})
	alert := testAlert("to elastic")
	all.Send(alert)
	waitFor(t, "the output", func() bool { return all.Stats()[0]["last_error"] != "" }) // busy: the alert waits
	status.Store(http.StatusCreated)
	got := <-requests
	metadata, _ := got.doc["metadata"].(map[string]any)
	if got.method != "PUT" || got.path != "/1sec-alerts/_create/"+alert.ID || got.auth != "Basic YWRtaW46Y29ycmVjdC1ob3JzZQ==" ||
		got.doc["@timestamp"] != got.doc["timestamp"] || metadata["tries"] != "12" || metadata["username"] != "root" {
		t.Fatalf("%+v", got)
	}
	waitFor(t, "the output", func() bool { return all.Stats()[0]["sent"] == uint64(1) })

	status.Store(http.StatusConflict) // it has the record already
	all.Send(testAlert("repeat"))
	<-requests
	waitFor(t, "the output", func() bool { return all.Stats()[0]["sent"] == uint64(2) })

	status.Store(http.StatusBadRequest) // trying again cannot help
	all.Send(testAlert("refused"))
	<-requests
	// Once more with the details as one text, because one of them may not fit the index.
	if got := <-requests; got.doc["metadata"] != nil || !strings.Contains(fmt.Sprint(got.doc["metadata_text"]), `"username":"root"`) {
		t.Fatalf("%+v", got)
	}
	waitFor(t, "the output", func() bool { return all.Stats()[0]["failed"] == uint64(1) })
	if dead := all.Dispatchers()[0].GetDeadLetters(10); len(dead) != 1 || dead[0].LastError != "client error: HTTP 400" {
		t.Fatalf("%v", dead)
	}
	all.Stop()
	notStored(t, "correct-horse", dir, &logs)
	notStored(t, "YWRtaW46", dir, &logs)
}

func TestOutputSettingsAreChecked(t *testing.T) {
	syslog := OutputConfig{Name: "a", Type: "syslog", Address: "10.0.0.5:514", Protocol: "tcp", Format: "cef"}
	splunk := OutputConfig{Name: "b", Type: "splunk_hec", URL: "https://10.0.0.6:8088", TokenEnv: "HEC"}
	elastic := OutputConfig{Name: "c", Type: "elasticsearch", URL: "http://127.0.0.1:9200"}
	if errs := outputIssues([]OutputConfig{syslog, splunk, elastic}); len(errs) != 0 {
		t.Fatal("private addresses and loopback http are allowed:", errs)
	}
	change := func(base OutputConfig, edit func(*OutputConfig)) OutputConfig {
		edit(&base)
		return base
	}
	for want, bad := range map[string]OutputConfig{
		"name is required":   change(syslog, func(o *OutputConfig) { o.Name = "" }),
		"up to 32 small":     change(syslog, func(o *OutputConfig) { o.Name = "../x" }),
		"unknown (use sysl":  change(syslog, func(o *OutputConfig) { o.Type = "kafka" }),
		"host:port":          change(syslog, func(o *OutputConfig) { o.Address = "10.0.0.5" }),
		"protocol":           change(syslog, func(o *OutputConfig) { o.Protocol = "" }),
		"format":             change(syslog, func(o *OutputConfig) { o.Format = "xml" }),
		"framing is for":     change(syslog, func(o *OutputConfig) { o.Protocol, o.Framing = "udp", "octet" }),
		"ca_file needs TLS":  change(syslog, func(o *OutputConfig) { o.CAFile = "ca.pem" }),
		"url is not a sett":  change(syslog, func(o *OutputConfig) { o.URL = "https://x" }),
		"address is not a":   change(splunk, func(o *OutputConfig) { o.Address = "x:1" }),
		"token_env is requ":  change(splunk, func(o *OutputConfig) { o.TokenEnv = "" }),
		"must use https":     change(splunk, func(o *OutputConfig) { o.URL = "http://10.0.0.6:8088" }),
		"cannot hold a user": change(splunk, func(o *OutputConfig) { o.URL = "https://u:p@10.0.0.6" }),
		"an https://":        change(splunk, func(o *OutputConfig) { o.URL = "ftp://x" }),
		"not a readable":     change(splunk, func(o *OutputConfig) { o.CAFile = filepath.Join(t.TempDir(), "none.pem") }),
		"not an index":       change(elastic, func(o *OutputConfig) { o.Index = "a/b" }),
		"auth needs":         change(elastic, func(o *OutputConfig) { o.Auth = "apikey" }),
	} {
		errs := outputIssues([]OutputConfig{bad})
		if len(errs) != 1 || !strings.Contains(errs[0], want) {
			t.Errorf("want %q, got %v", want, errs)
		}
	}
	pasted := change(splunk, func(o *OutputConfig) { o.TokenEnv = "5f0c-secret-token" })
	if errs := outputIssues([]OutputConfig{pasted}); len(errs) != 1 || strings.Contains(errs[0], "secret") {
		t.Error("a pasted token must be refused and not repeated:", errs)
	}
	if errs := outputIssues([]OutputConfig{syslog, syslog}); len(errs) != 1 || !strings.Contains(errs[0], "twice") {
		t.Error(errs)
	}
	if errs := outputIssues(make([]OutputConfig, maxAlertOutputs+1)); len(errs) != 1 {
		t.Error(errs)
	}

	// A token that is not there stops the start, and config check warns.
	t.Setenv("HEC", "")
	cfg := DefaultConfig()
	cfg.Alerts.Outputs = []OutputConfig{splunk}
	if _, err := newAlertOutputs(cfg, zerolog.Nop()); err == nil || !strings.Contains(err.Error(), "HEC") {
		t.Error("expected a clear error, got", err)
	}
	if warnings, errs := cfg.Validate(); len(errs) != 0 || !strings.Contains(strings.Join(warnings, " "), "variable HEC is empty") {
		t.Error(warnings, errs)
	}

	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("alerts:\n  outputs:\n    - name: a\n      type: syslog\n      adress: x:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigWithOptions(path, LoadConfigOptions{}); err == nil || !strings.Contains(err.Error(), "adress") {
		t.Error("a misspelled setting must be refused:", err)
	}
}

func TestEngineSendsAlertsToOutputs(t *testing.T) {
	listener := listen(t, "127.0.0.1:0")
	records := receiveSyslog(t, listener, true)
	cfg := DefaultConfig()
	cfg.Bus.DataDir, cfg.Alerts.EnableConsole = t.TempDir(), false
	cfg.Alerts.Outputs = []OutputConfig{{Name: "siem", Type: "syslog", Address: listener.Addr().String(), Protocol: "tcp"}}
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.AlertOutputs.Stop)
	engine.Pipeline.Process(testAlert("from the engine"))
	if got := next(t, records); !strings.Contains(got, `"title":"from the engine"`) {
		t.Fatal(got)
	}

	cfg.Alerts.Outputs[0].Protocol = "sctp"
	if _, err := NewEngine(cfg); err == nil || !strings.Contains(err.Error(), "sctp") {
		t.Fatal("wrong settings must stop the engine:", err)
	}
}
