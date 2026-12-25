package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestCheckKnowsARunningEngine(t *testing.T) {
	for body, want := range map[string]bool{
		`{"status":"healthy","modules_expected":16}`: true,
		`{"status":"ok"}`:              false,
		`<html>another program</html>`: false,
	} {
		for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			}))
			if got := engineAnswers(server.URL); got != want {
				t.Errorf("%d %s: %v", status, body, got)
			}
			server.Close()
		}
	}
	if engineAnswers("http://127.0.0.1:1") {
		t.Error("nothing listens there")
	}
}

func TestEnginePorts(t *testing.T) {
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"modules_expected":16}`)
	}))
	defer engine.Close()
	at, _ := url.Parse(engine.URL)
	port, _ := strconv.Atoi(at.Port())
	cfg := core.DefaultConfig()
	cfg.Server.Host, cfg.Server.Port, cfg.Bus.Port = "127.0.0.1", port, port
	if api, bus, running := enginePorts(cfg, engine.URL); api || bus || !running {
		t.Error("a running engine:", api, bus, running)
	}
	if api, _, running := enginePorts(cfg, "http://127.0.0.1:1"); api || running {
		t.Error("another program:", api, running)
	}
	engine.Close()
	if api, bus, running := enginePorts(cfg, engine.URL); !api || !bus || running {
		t.Error("nothing runs:", api, bus, running)
	}
	_, err := apiGet(engine.URL+"/api/v1/status", "", time.Second)
	if err == nil || !strings.Contains(err.Error(), "1-SEC is not running at "+at.Host) || !isConnectionError(err) {
		t.Error(err)
	}
}

func TestSuggestAfterOneSlip(t *testing.T) {
	for typed, want := range map[string]string{"stauts": "status", "statu": "status", "allerts": "alerts", "alrets": "alerts",
		"dashbord": "dashboard", "enforec": "enforce", "xyz": "", "banana": ""} {
		if got := suggest(typed); got != want {
			t.Errorf("%s: %q, want %q", typed, got, want)
		}
	}
}
