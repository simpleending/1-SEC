package core

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	outputDialTimeout  = 5 * time.Second
	outputWriteTimeout = 10 * time.Second
)

// syslogSender keeps one connection. Syslog has no answer, so "sent" means the
// record was handed to the connection.
type syslogSender struct {
	protocol, address, format string
	newline                   bool
	tls                       *tls.Config

	mu   sync.Mutex
	conn net.Conn
}

func newSyslogSender(o OutputConfig) (*syslogSender, error) {
	s := &syslogSender{protocol: o.Protocol, address: o.Address, format: o.Format, newline: o.Framing == "newline"}
	var err error
	if o.Protocol == "tls" {
		host, _, _ := net.SplitHostPort(o.Address)
		s.tls, err = o.outputTLS(host)
	}
	return s, err
}

func (s *syslogSender) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: outputDialTimeout}
	switch s.protocol {
	case "tls":
		ctx, cancel := context.WithTimeout(ctx, outputDialTimeout)
		defer cancel()
		return (&tls.Dialer{NetDialer: dialer, Config: s.tls}).DialContext(ctx, "tcp", s.address)
	case "tcp":
		return dialer.DialContext(ctx, "tcp", s.address)
	}
	return dialer.DialContext(ctx, "udp", s.address)
}

func (s *syslogSender) connection(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return s.conn, nil
	}
	conn, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	s.conn = conn
	if s.protocol != "udp" {
		// A receiver says nothing, so a read ends only when the connection does.
		// Seeing that early keeps records out of a dead connection.
		go func() {
			_, _ = io.Copy(io.Discard, conn)
			s.drop(conn)
		}()
	}
	return conn, nil
}

func (s *syslogSender) drop(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == conn {
		s.conn = nil
	}
	_ = conn.Close()
}

func (s *syslogSender) close() {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		s.drop(conn)
	}
}

func (s *syslogSender) send(ctx context.Context, delivery *WebhookDelivery) (int, error) {
	limit := maxSyslogRecord
	if s.protocol == "udp" {
		limit = maxDatagramBytes
	}
	record, err := syslogRecord(delivery.Payload, s.format, limit)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	switch {
	case s.protocol == "udp":
	case s.newline:
		record += "\n"
	default: // octet counting, RFC 6587 and RFC 5425
		record = strconv.Itoa(len(record)) + " " + record
	}
	conn, err := s.connection(ctx)
	if err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetWriteDeadline(time.Now().Add(outputWriteTimeout))
	if _, err := io.WriteString(conn, record); err != nil {
		s.drop(conn)
		return 0, err
	}
	return http.StatusOK, nil
}

// httpOutput posts to Splunk HTTP Event Collector or to Elasticsearch.
type httpOutput struct {
	kind, url, index string
	key              string // of PagerDuty, which wants it in the body; never logged or stored
	authorization    string // holds the token; never logged or stored
	project          string // of Jira
	issueType        string // of Jira
	client           *http.Client
	newest           *lru.Cache[string, int64] // the order of the last message about each PagerDuty incident
}

func newHTTPOutput(o OutputConfig) (*httpOutput, error) {
	o = o.withURL()
	u, err := o.endpoint()
	if err != nil {
		return nil, err
	}
	s := &httpOutput{kind: o.Type, index: o.Index, project: o.Project, issueType: cmp.Or(o.IssueType, defaultJiraIssue)}
	s.newest, _ = lru.New[string, int64](mostTickets)
	if o.TokenEnv != "" {
		token := strings.TrimSpace(os.Getenv(o.TokenEnv))
		if token == "" || strings.ContainsAny(token, "\r\n") {
			return nil, fmt.Errorf("the environment variable %s holds no token", o.TokenEnv)
		}
		switch {
		case o.Type == "splunk_hec":
			s.authorization = "Splunk " + token
		case o.Type == "pagerduty":
			s.key = token
		case o.Auth == "basic" || (o.Type == "servicenow" || o.Type == "jira") && o.Auth == "": // the variable holds user:password
			s.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(token))
		case o.Auth == "bearer":
			s.authorization = "Bearer " + token
		default:
			s.authorization = "ApiKey " + token
		}
	}
	s.url = strings.TrimRight(u.String(), "/")
	if o.Type == "splunk_hec" && strings.Trim(u.Path, "/") == "" {
		s.url += "/services/collector/event"
	}
	if o.Type == "pagerduty" && strings.Trim(u.Path, "/") == "" {
		s.url += "/v2/enqueue"
	}
	if o.Type == "servicenow" && strings.Trim(u.Path, "/") == "" {
		s.url += "/api/now/table/incident"
	}
	if o.Type == "elasticsearch" && s.index == "" {
		s.index = defaultESIndex
	}
	tlsConfig, err := o.outputTLS("")
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: outputDialTimeout}
	transport := &http.Transport{ // no proxy: the address is often inside the network
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: outputDialTimeout,
		IdleConnTimeout:     30 * time.Second,
		DialContext:         dialer.DialContext,
	}
	if u.Scheme == "http" {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// "localhost" is a name, and a name can point anywhere.
			if remote, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || !remote.IP.IsLoopback() {
				conn.Close()
				return nil, fmt.Errorf("%w: plain http is only for this computer", errWebhookTarget)
			}
			return conn, nil
		}
	}
	s.client = &http.Client{Timeout: 15 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("%w: redirects are disabled", errWebhookTarget)
		}}
	return s, nil
}

// request gives the address and body for one alert.
func (s *httpOutput) request(payload map[string]interface{}) (method, address string, body []byte, err error) {
	if s.kind == "splunk_hec" {
		a := readOutputAlert(payload)
		host, _ := os.Hostname()
		event := map[string]interface{}{"time": float64(a.at.UnixMilli()) / 1000, "host": host,
			"source": "1sec", "sourcetype": "1sec:alert", "event": payload}
		if s.index != "" {
			event["index"] = s.index
		}
		body, err = json.Marshal(event)
		return http.MethodPost, s.url, body, err
	}
	// A field that is text once and a number later makes Elasticsearch refuse
	// the record, so details are always text.
	doc := map[string]interface{}{}
	for key, value := range payload {
		doc[key] = value
	}
	if metadata, ok := payload["metadata"].(map[string]interface{}); ok {
		flat := map[string]string{}
		for key, value := range metadata {
			text, isText := value.(string)
			if !isText {
				data, _ := json.Marshal(value)
				text = string(data)
			}
			flat[strings.ReplaceAll(key, ".", "_")] = text
		}
		doc["metadata"] = flat
	}
	doc["@timestamp"] = payload["timestamp"]
	id, _ := payload["id"].(string)
	if !outputDocumentID(id) {
		return "", "", nil, errors.New("the alert has no usable ID")
	}
	body, err = json.Marshal(doc)
	// _create with the alert ID: a repeated delivery does not make a second record.
	return http.MethodPut, s.url + "/" + s.index + "/_create/" + id, body, err
}

func outputDocumentID(id string) bool {
	return id != "" && len(id) <= 128 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == ""
}

func (s *httpOutput) send(ctx context.Context, delivery *WebhookDelivery) (int, error) {
	if s.kind == "pagerduty" || s.kind == "servicenow" || s.kind == "jira" {
		return s.ticket(ctx, delivery.Payload)
	}
	status, err := s.post(ctx, delivery.Payload)
	metadata, ok := delivery.Payload["metadata"].(map[string]interface{})
	if err != nil || status != http.StatusBadRequest || s.kind != "elasticsearch" || !ok {
		return status, err
	}
	// The index guessed a type for a detail, such as a date, that this alert does
	// not fit. The details then go in one text field, so the alert is not lost.
	plain := maps.Clone(delivery.Payload)
	delete(plain, "metadata")
	data, _ := json.Marshal(metadata)
	plain["metadata_text"] = string(data)
	return s.post(ctx, plain)
}

func (s *httpOutput) post(ctx context.Context, payload map[string]interface{}) (int, error) {
	method, address, body, err := s.request(payload)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	status, _, err := s.exchange(ctx, method, address, body)
	if status == http.StatusConflict && s.kind == "elasticsearch" {
		return http.StatusOK, nil // it has this alert already
	}
	return status, err
}

// outputRefused is an answer that somebody can repair, so the alert waits.
type outputRefused struct{ status int }

func (e *outputRefused) Error() string {
	return fmt.Sprintf("the receiver answered HTTP %d; check the token and its rights", e.status)
}

// exchange makes one request and gives the start of the answer.
func (s *httpOutput) exchange(ctx context.Context, method, address string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "1sec-alert-output/1.0")
	if s.authorization != "" {
		req.Header.Set("Authorization", s.authorization)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxTicketAnswer)) // keeps the connection
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout:
		return 0, nil, &outputRefused{resp.StatusCode}
	}
	return resp.StatusCode, data, nil
}
