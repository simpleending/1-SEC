package main

// ---------------------------------------------------------------------------
// http.go — HTTP client helpers for API communication
// ---------------------------------------------------------------------------

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var errNotAuthorized = errors.New("authentication failed")

// authorize adds the given key. A change or an event search on this computer
// without one uses the key of the engine that this person started. Other reads
// stay without it.
func authorize(req *http.Request, apiKey string) {
	if apiKey == "" && needsLocalKey(req) && isLoopbackName(req.URL.Hostname()) {
		apiKey = localKey()
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
}

var localKey = core.LocalKey

func isLoopbackName(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func apiGet(url, apiKey string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	authorize(req, apiKey)

	client := core.NewAuthenticatedHTTPClient(timeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return body, notAuthorized(resp.StatusCode, body)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

func apiPost(url string, payload []byte, apiKey string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload)) // #nosec G704 -- the person who runs the command chooses the address
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorize(req, apiKey)

	client := core.NewAuthenticatedHTTPClient(timeout)
	resp, err := client.Do(req) // #nosec G704 -- the person who runs the command chooses the address
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return body, notAuthorized(resp.StatusCode, body)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

func apiPatch(url string, payload []byte, apiKey string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPatch, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorize(req, apiKey)

	client := core.NewAuthenticatedHTTPClient(timeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return body, notAuthorized(resp.StatusCode, body)
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return body, errSlowDown
	case http.StatusNotFound:
		return body, fmt.Errorf("%w (HTTP 404): %s", errNotFound, string(body))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

var (
	errSlowDown = errors.New("the engine gets too many requests (HTTP 429); try again in a moment")
	errNotFound = errors.New("not found")
)

// apiDelete sends a DELETE request.
func apiDelete(url, apiKey string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	authorize(req, apiKey)

	client := core.NewAuthenticatedHTTPClient(timeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return body, notAuthorized(resp.StatusCode, body)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

// notAuthorized keeps the engine's own reason. A 403 is often not about the key.
func notAuthorized(status int, body []byte) error {
	var reply struct {
		Error string `json:"error"`
	}
	if status == http.StatusForbidden && json.Unmarshal(body, &reply) == nil && reply.Error != "" {
		return fmt.Errorf("%w (HTTP %d): %s", errNotAuthorized, status, oneLine(reply.Error))
	}
	return fmt.Errorf("%w (HTTP %d): provide --api-key or set ONESEC_API_KEY", errNotAuthorized, status)
}

// cannotConnect says in plain words that no engine runs, the most common reason.
func cannotConnect(address string, err error) error {
	var code syscall.Errno
	const windowsRefused = 10061 // WSAECONNREFUSED
	if !errors.As(err, &code) || code != syscall.ECONNREFUSED && code != windowsRefused {
		return fmt.Errorf("connecting to 1SEC API at %s: %w", address, err)
	}
	host := address
	if u, parseErr := url.Parse(address); parseErr == nil {
		host = u.Host
		if !isLoopbackName(u.Hostname()) {
			return fmt.Errorf("nothing answers at %s (connection refused)", host)
		}
	}
	return fmt.Errorf("1-SEC is not running at %s (connection refused). Start it with: %s", host, thisProgram().in(startCommand))
}

// isConnectionError checks if an error is a transient connection issue.
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "connection reset") ||
		strings.Contains(s, "EOF") ||
		strings.Contains(s, "connection refused")
}

// doGet performs a GET request and returns the raw http.Response for streaming JSON decoding.
func doGet(url, apiKey string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	authorize(req, apiKey)
	client := core.NewAuthenticatedHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	resp.Body = printableBody{resp.Body}.reader()
	return resp, nil
}

// readAnswer decodes a good answer, or returns the reason the engine gave.
func readAnswer(resp *http.Response, into any) error {
	if resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		return nil
	}
	var refusal struct {
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&refusal) != nil || refusal.Error == "" {
		return fmt.Errorf("the engine answered %s", resp.Status)
	}
	return errors.New(refusal.Error)
}

// doPost performs a POST request and returns the raw http.Response.
func doPost(url, apiKey string, payload []byte) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorize(req, apiKey)
	client := core.NewAuthenticatedHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, cannotConnect(url, err)
	}
	resp.Body = printableBody{resp.Body}.reader()
	return resp, nil
}
