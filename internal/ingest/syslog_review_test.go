package ingest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func startSyslog(t *testing.T, cfg core.SyslogConfig) (*SyslogServer, func() int64, *safeBuffer) {
	t.Helper()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	log := &safeBuffer{}
	cfg.Host = "127.0.0.1"
	s := NewSyslogServer(&cfg, bus, zerolog.New(log))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(); _ = bus.Close() })
	return s, func() int64 { return bus.GetMetrics()["events_published"] }, log
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func TestSyslogRecords(t *testing.T) {
	long := strings.Repeat("a", 100<<10)
	in := "\n\r\n<13>one\n" + "9 <13>two\nx" + "<13>three\n<13>" + long + "\n<13>four\n" +
		fmt.Sprintf("%d <13>%s", len(long)+4, long) + "12345 items left\n2026-01-01 text\n<13>last"
	r := bufio.NewReaderSize(strings.NewReader(in), 64)
	var got []string
	cuts := 0
	for {
		text, cut, err := readSyslogRecord(r)
		if cut {
			cuts++
		}
		if text != "" {
			got = append(got, text[:min(len(text), 20)])
		}
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
	}
	want := "<13>one|<13>two\nx|<13>three|<13>aaaaaaaaaaaaaaaa|<13>four|<13>aaaaaaaaaaaaaaaa|12345 items left|2026-01-01 text|<13>last"
	want = strings.Replace(want, "<13>two\nx|", "<13>two\nx|", 1)
	if strings.Join(got, "|") != want || cuts != 2 {
		t.Fatalf("cuts %d\n got %q\nwant %q", cuts, strings.Join(got, "|"), want)
	}
}

func TestLongTCPRecordDoesNotEndTheConnection(t *testing.T) {
	s, published, log := startSyslog(t, core.SyslogConfig{Protocol: "tcp"})
	c, err := net.Dial("tcp", s.tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "<13>before\n<13>%s\n<13>after\n", strings.Repeat("b", 70<<10))
	waitFor(t, "three records", func() bool { return published() == 3 })
	if !strings.Contains(log.String(), "was cut") {
		t.Fatal("the cut is not logged")
	}
}

func TestOneSenderCannotTakeEveryConnection(t *testing.T) {
	s, published, log := startSyslog(t, core.SyslogConfig{Protocol: "tcp", MaxConnections: 4, ReadTimeoutSeconds: 1})
	var conns []net.Conn
	for range 6 {
		c, err := net.Dial("tcp", s.tcpLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	open := func() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.connections) }
	waitFor(t, "two accepted", func() bool { return open() == 2 && strings.Contains(log.String(), "refused") })
	// Empty lines neither count as events nor keep the connection.
	for range 15 {
		for _, c := range conns {
			_, _ = c.Write([]byte("\n"))
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitFor(t, "the idle connections closed", func() bool { return open() == 0 })
	if published() != 0 {
		t.Fatal("empty lines were published:", published())
	}
}

func TestLargeDatagramsDoNotBlindSyslog(t *testing.T) {
	s, published, _ := startSyslog(t, core.SyslogConfig{Protocol: "udp"})
	send := func() net.Conn {
		c, err := net.Dial("udp", s.udpConn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	big, small := send(), send()
	defer big.Close()
	defer small.Close()
	huge := []byte("<13>" + strings.Repeat("user from exec ", 4000))
	const each = 300
	for i := range each {
		if i%10 == 0 {
			// Linux caps the receive buffer at about 200 KB by default. A burst
			// beyond that is dropped before this process can read it.
			waitFor(t, "the records before the next large one", func() bool { return published() >= int64(i) })
			_, _ = big.Write(huge)
		}
		fmt.Fprintf(small, "<38>sshd[1]: Failed password for root from 10.0.0.%d port 22", i%250)
		time.Sleep(2 * time.Millisecond)
	}
	waitFor(t, "every short record", func() bool { return published() >= each })
}

func TestClassicSyslogTimeIsLocal(t *testing.T) {
	zone := time.FixedZone("x", -5*3600)
	now := time.Date(2027, 1, 1, 0, 0, 30, 0, zone)
	if got := bsdTime("Dec 31 23:59:58", now); got == nil || !got.Equal(time.Date(2026, 12, 31, 23, 59, 58, 0, zone)) {
		t.Fatal(got)
	}
	if got := bsdTime("Jan  1 00:00:29", now); got == nil || now.Sub(*got) != time.Second {
		t.Fatal(got)
	}
	s := NewSyslogServer(&core.SyslogConfig{}, nil, zerolog.Nop())
	for offset, kept := range map[time.Duration]bool{-time.Minute: true, -5 * time.Hour: false, 7 * time.Hour: false} {
		at := time.Now().Add(offset)
		e := s.messageEvent("<38>"+at.Format("Jan _2 15:04:05")+" host sshd[1]: hello", "10.0.0.1")
		if near := e.Timestamp.Sub(at).Abs() < 2*time.Second; near != kept || e.Details["syslog_sender_time"] == nil {
			t.Errorf("%s: %s", offset, e.Timestamp)
		}
	}
}

func TestMultiLineSyslogKeepsItsHeader(t *testing.T) {
	m := parseSyslog("<34>1 2026-12-24T10:00:00Z host app 7 - - first\nsecond")
	if m == nil || m.Hostname != "host" || m.Message != "first\nsecond" {
		t.Fatalf("%+v", m)
	}
}

// A record that the system had received before the stop is stored.
func TestStopReadsWaitingDatagrams(t *testing.T) {
	s, stored, _ := startSyslog(t, core.SyslogConfig{Protocol: "udp"})
	c, err := net.Dial("udp", s.udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const sent = 500
	for i := range sent {
		if _, err := fmt.Fprintf(c, "<34>1 2026-12-25T00:00:00Z host app - - - record %d", i); err != nil {
			t.Fatal(err)
		}
	}
	begin := time.Now()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != sent {
		t.Errorf("%d of %d records were stored", got, sent)
	}
	t.Logf("stopped after %v", time.Since(begin).Round(time.Millisecond))
	if _, err := s.udpConn.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the port is still open: %v", err)
	}
}

// Stop wakes the reader after it has told it to end. A reader that is already
// taking the waiting records must not read that call as "nothing is waiting".
func TestLateWakeUpKeepsWaitingDatagrams(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := NewSyslogServer(&core.SyslogConfig{}, nil, zerolog.Nop())
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.udpConn, s.queue = conn, make(chan syslogPacket, 8192)
	const sent = 200 // fits the usual receive buffer of every system
	for range sent {
		if _, err := c.Write([]byte("<34>record")); err != nil {
			t.Fatal(err)
		}
	}
	s.cancel()
	go s.readUDP()
	for len(s.queue) == 0 {
		runtime.Gosched()
	}
	_ = conn.SetReadDeadline(time.Now())
	got := 0
	for range s.queue {
		got++
	}
	if got != sent {
		t.Errorf("%d of %d waiting records were taken", got, sent)
	}
}
