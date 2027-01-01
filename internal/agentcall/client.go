// Package agentcall asks the engine before a tool call of an AI agent runs, and
// speaks the hook formats of the assistants.
package agentcall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

const (
	maxArgument = 64 << 10  // of one argument; the rest is cut and named
	maxBody     = 900 << 10 // the engine takes 1 MB
	maxMissed   = 1_000_000
)

// ErrNotJudged says that the engine answered that it cannot judge this call.
var ErrNotJudged = errors.New("the engine cannot judge this call")

// ErrBusy says that the engine runs, but takes no more requests now.
var ErrBusy = errors.New("1-SEC has too many requests at the moment and did not judge this call")

// Unjudged says if an engine that runs gave no verdict. Somebody can cause this
// on purpose, so --enforce refuses the call, as it does not for an engine that
// is away.
func Unjudged(err error) bool { return errors.Is(err, ErrNotJudged) || errors.Is(err, ErrBusy) }

// Client talks to the engine.
type Client struct {
	Base    string // such as http://127.0.0.1:1780
	Key     string // empty: the local key of this computer
	Timeout time.Duration
	Missed  string // file that counts calls which could not be reported
	Pauses  string // file that keeps the pauses for when the engine is away
}

// MissedFile is the usual place of the counter.
func MissedFile() string {
	if folder := core.LocalKeyFolder(); folder != "" {
		return filepath.Join(folder, "agent-calls-missed")
	}
	return ""
}

// Ask sends one call and returns the answer. When the engine gives none, the
// call is counted and the next answered call reports the number. An agent that
// was paused before then gets its refusal together with the error.
func (c *Client) Ask(ctx context.Context, call aicontainment.AgentCall) (aicontainment.AgentVerdict, error) {
	missed, taken := c.takeMissed()
	call.Missed = missed
	verdict, err := c.send(ctx, call)
	if err != nil {
		if !errors.Is(err, ErrNotJudged) {
			c.addMissed(1)
		}
		if taken != "" {
			c.addMissed(missed)
		}
	}
	if taken != "" {
		_ = os.Remove(taken)
	}
	if err != nil {
		return c.pausedBefore(call), err
	}
	c.keepPause(call, verdict)
	return verdict, nil
}

func (c *Client) send(ctx context.Context, call aicontainment.AgentCall) (verdict aicontainment.AgentVerdict, err error) {
	call.Arguments, call.Shortened = fit(call.Arguments)
	body, err := json.Marshal(call)
	if err != nil {
		return verdict, err
	}
	if len(body) > maxBody {
		call.Arguments, call.Shortened = nil, nil
		if body, err = json.Marshal(call); err != nil {
			return verdict, err
		}
	}
	answer, status, err := c.post(ctx, "/api/v1/agents/call", body)
	switch {
	case err != nil:
		return verdict, err
	case status == http.StatusBadRequest:
		return verdict, ErrNotJudged
	case status == http.StatusTooManyRequests:
		return verdict, ErrBusy
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return verdict, errors.New("1-SEC did not accept the key; set ONESEC_API_KEY, or start the engine as the same user")
	case status != http.StatusOK:
		return verdict, fmt.Errorf("1-SEC answered HTTP %d", status)
	}
	if json.Unmarshal(answer, &verdict) != nil || verdict.Decision != aicontainment.AgentAllow && verdict.Decision != aicontainment.AgentRefuse && !(call.CanAsk && verdict.Decision == aicontainment.AgentAsk) {
		return aicontainment.AgentVerdict{}, errors.New("another program answers at the address of 1-SEC")
	}
	return verdict, nil
}

// post asks again for about two seconds while the engine is busy.
func (c *Client) post(ctx context.Context, path string, body []byte) (answer []byte, status int, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	for wait := 250 * time.Millisecond; ; wait *= 2 {
		answer, status, err = c.postOnce(ctx, path, body)
		if err != nil || status != http.StatusTooManyRequests || wait > time.Second {
			return answer, status, err
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return answer, status, nil
		}
	}
}

func (c *Client) postOnce(ctx context.Context, path string, body []byte) (answer []byte, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	key := c.Key
	if key == "" && loopback(req.URL.Hostname()) {
		key = core.LocalKey()
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := core.NewAuthenticatedHTTPClient(c.Timeout).Do(req)
	if err != nil {
		return nil, 0, errors.New("1-SEC is not reachable at " + req.URL.Host)
	}
	defer resp.Body.Close()
	if answer, err = io.ReadAll(io.LimitReader(resp.Body, 64<<10)); err != nil {
		return nil, 0, errors.New("the answer of 1-SEC was cut off")
	}
	return answer, resp.StatusCode, nil
}

// fit cuts long arguments and returns their names.
func fit(arguments map[string]any) (map[string]any, []string) {
	var cut []string
	out := make(map[string]any, len(arguments))
	for name, value := range arguments {
		text, isText := value.(string)
		if isText && len(text) > maxArgument {
			cut = append(cut, name)
			value = strings.ToValidUTF8(text[:maxArgument], "")
		} else if !isText && value != nil {
			if data, err := json.Marshal(value); err != nil || len(data) > maxArgument {
				cut = append(cut, name)
				value = "[left out: too long]"
			}
		}
		out[name] = value
	}
	if arguments == nil {
		return nil, nil
	}
	slices.Sort(cut)
	return out, cut
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// takeMissed moves the counter away first, so two calls at once do not both
// report it. Each missed call is one byte.
func (c *Client) takeMissed() (int, string) {
	if c.Missed == "" {
		return 0, ""
	}
	if _, err := os.Stat(c.Missed); err != nil {
		return 0, ""
	}
	taken := fmt.Sprintf("%s.%d", c.Missed, os.Getpid())
	if os.Rename(c.Missed, taken) != nil {
		return 0, ""
	}
	info, err := os.Stat(taken)
	if err != nil {
		return 0, ""
	}
	return int(min(info.Size(), maxMissed)), taken
}

func (c *Client) addMissed(n int) {
	if c.Missed == "" || n <= 0 {
		return
	}
	if info, err := os.Stat(c.Missed); err == nil && info.Size() >= maxMissed {
		return
	}
	if os.MkdirAll(filepath.Dir(c.Missed), 0o700) != nil {
		return
	}
	f, err := os.OpenFile(c.Missed, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(bytes.Repeat([]byte{'.'}, n))
	_ = f.Close()
}

// Report sends one event for the usual checks. It waits for no verdict.
func (c *Client) Report(ctx context.Context, kind, summary string, details map[string]any) error {
	body, err := json.Marshal(map[string]any{"type": kind, "module": "agent_gate", "source": "1sec-gateway", "severity": "INFO", "summary": summary, "details": details})
	if err != nil {
		return err
	}
	_, status, err := c.post(ctx, "/api/v1/events", body)
	if err == nil && status != http.StatusAccepted {
		err = fmt.Errorf("1-SEC answered HTTP %d", status)
	}
	return err
}
