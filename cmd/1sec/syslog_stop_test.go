package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Records that were received before the engine is told to stop must be stored.
func TestSyslogRecordsAreStoredBeforeTheEngineStops(t *testing.T) {
	port := func() int {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	cfg := core.DefaultConfig()
	cfg.Bus.Port, cfg.Bus.DataDir = -1, t.TempDir()
	cfg.Server.Host, cfg.Server.Port = "127.0.0.1", freePort(t)
	cfg.Logging.Level = "error"
	cfg.RustEngine.Enabled, cfg.Alerts.EnableConsole = false, false
	cfg.Enforcement = nil
	cfg.Syslog.Enabled, cfg.Syslog.Protocol = true, "udp"
	cfg.Syslog.Host, cfg.Syslog.Port = "127.0.0.1", port()
	for name, m := range cfg.Modules {
		m.Enabled = false
		cfg.Modules[name] = m
	}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runEngine(ctx, engine, true) }()
	c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", cfg.Syslog.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// A closed port answers with an error and syslog does not answer at all.
	// Opening the port to test it could take it away from syslog.
	for end := time.Now().Add(20 * time.Second); ; {
		_, _ = c.Write([]byte("<34>1 2026-12-25T00:00:00Z host app - - - ready?"))
		_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("syslog did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	const sent = 4000
	start := time.Now()
	for i := range sent {
		fmt.Fprintf(c, "<34>1 2026-12-25T00:00:00Z host app - - - record %d", i)
		if i%100 == 99 { // Linux keeps only a few hundred datagrams for a reader
			time.Sleep(2 * time.Millisecond)
		}
	}
	time.Sleep(50 * time.Millisecond) // the reader takes them into memory
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	metrics := engine.Bus.GetMetrics()
	if metrics["events_failed"] != 0 {
		t.Errorf("%d records were lost while the engine stopped", metrics["events_failed"])
	}
	// The operating system itself may drop a few datagrams of a burst.
	if metrics["events_published"] < sent*9/10 {
		t.Errorf("%d of %d records were stored", metrics["events_published"], sent)
	}
	t.Logf("%d records stored in %v", metrics["events_published"], time.Since(start).Round(time.Millisecond))
}
