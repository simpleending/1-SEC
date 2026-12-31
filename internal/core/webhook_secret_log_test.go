package core

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The path of a chat webhook is a password. It must not reach the log or the
// reason that is shown for a failed delivery.
func TestWebhookLogHoldsNoAddressPath(t *testing.T) {
	refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refuses.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	var log lockedBuffer
	cfg := DefaultWebhookRetryConfig()
	cfg.client, cfg.MaxRetries, cfg.CircuitBreaker = http.DefaultClient, 0, 1
	d := NewWebhookDispatcher(zerolog.New(&log).Level(zerolog.DebugLevel), cfg)
	defer d.Stop()
	for _, server := range []*httptest.Server{refuses, gone} {
		d.Enqueue(server.URL+"/services/T0/B0/secretpart", map[string]any{"text": "x"}, nil)
	}
	end := time.Now().Add(20 * time.Second)
	for time.Now().Before(end) && !(strings.Contains(log.String(), "dead letter") && strings.Contains(log.String(), "circuit breaker opened")) {
		time.Sleep(20 * time.Millisecond)
	}
	reason, _ := d.lastError.Load().(string)
	if out := log.String() + reason; strings.Contains(out, "secretpart") || !strings.Contains(out, strings.TrimPrefix(refuses.URL, "http://")) {
		t.Fatal(out)
	}
	if !strings.Contains(log.String(), "circuit breaker opened") {
		t.Fatal("the unreachable receiver was not logged:", log.String())
	}
}
