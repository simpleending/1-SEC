package collect

// VPC flow logs of AWS, as they arrive in S3 or CloudWatch: text with one record
// per line. The first line of a file names the fields. Without it, the order of
// the standard format counts.

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const vpcStandard = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"

type VPCFlowCollector struct {
	path, tag string
	fields    map[string]int
	width     int
	joiner    *flowJoiner
	count     func(kind string)
	stop      func()
	cancel    context.CancelFunc
	work      sync.WaitGroup
}

func NewVPCFlowCollector(path, tag string) *VPCFlowCollector {
	c := &VPCFlowCollector{path: path, tag: cmp.Or(tag, "vpc_flow"), joiner: newFlowJoiner(90*time.Second, true), count: func(string) {}}
	c.header(vpcStandard)
	return c
}

func (c *VPCFlowCollector) Name() string { return "vpc_flow:" + c.path }

// header learns the order of the fields. It is false for a line with values.
func (c *VPCFlowCollector) header(line string) bool {
	names := strings.Fields(strings.NewReplacer("${", "", "}", "").Replace(strings.ToLower(line)))
	if len(names) > 200 || !slices.Contains(names, "srcaddr") || !slices.Contains(names, "dstaddr") {
		return false
	}
	c.fields, c.width = map[string]int{}, len(names)
	for i, name := range names {
		c.fields[name] = i
	}
	return true
}

func (c *VPCFlowCollector) Start(parent context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	counters, _ := parent.Value(fileCountersKey{}).(*fileCounters)
	c.count = func(kind string) { counters.skip("vpc " + kind) }
	// Reading starts at the end of the file, but its first line names the fields.
	if file, err := new(logFiles).openFirst(c.path, false); err == nil {
		first, _ := bufio.NewReader(io.LimitReader(file, 8192)).ReadString('\n')
		_ = file.Close()
		c.header(first)
	}
	send := func(events []*core.SecurityEvent) bool {
		ok := true
		for _, event := range events {
			ok = publishCollectedEvent(bus, flowEvent(event, "vpc_flow", c.tag), logger) && ok
		}
		return ok
	}
	stop, err := tailFileWithReceipts(parent, c.path, c.tag, func(line string) bool {
		events, ok := c.read(line, time.Now())
		return send(events) && ok
	}, nil, logger)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	c.stop, c.cancel = stop, cancel
	c.work.Go(func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				send(c.joiner.flush(now))
			}
		}
	})
	return nil
}

func (c *VPCFlowCollector) Stop() error {
	if c.stop != nil {
		c.stop()
		c.cancel()
		c.work.Wait()
	}
	return nil
}

func (c *VPCFlowCollector) read(line string, now time.Time) ([]*core.SecurityEvent, bool) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "{") { // log shippers put the line into JSON
		var r record
		if json.Unmarshal([]byte(line), &r) != nil {
			return nil, false
		}
		if line = strings.TrimSpace(r.text("message")); line == "" {
			return nil, false
		}
	}
	if line == "" || c.header(line) {
		return nil, true
	}
	values := strings.Fields(line)
	// "aws logs tail" writes the time and the name of the stream in front.
	if extra := len(values) - c.width; extra == 1 || extra == 2 {
		values = values[extra:]
	}
	if len(values) != c.width {
		return nil, false
	}
	text := func(name string) string {
		if i, ok := c.fields[name]; ok && values[i] != "-" {
			return values[i]
		}
		return ""
	}
	number := func(name string) int {
		n, err := strconv.ParseInt(text(name), 10, 64)
		if err != nil || n < 0 || n > 1<<50 {
			return -1
		}
		return int(n)
	}
	switch text("log-status") {
	case "NODATA":
		return nil, true
	case "SKIPDATA":
		c.count("skipped_by_aws")
		return nil, true
	}
	p := sensorPair{source: ipOnly(text("srcaddr")), dest: ipOnly(text("dstaddr")), sourcePort: max(0, number("srcport")), destPort: max(0, number("dstport"))}
	protocol := number("protocol")
	if !p.valid() || protocol < 0 || protocol > 255 {
		return nil, false
	}
	if p.protocol = protocolName(protocol); !hasPorts(p.protocol) {
		p.sourcePort, p.destPort = 0, 0
	}
	h := halfFlow{pair: p, bytes: max(0, number("bytes")), flags: -1, start: now, end: now}
	if p.protocol == "tcp" {
		h.flags = number("tcp-flags")
	}
	for name, to := range map[string]*time.Time{"start": &h.start, "end": &h.end} {
		if at := time.Unix(int64(number(name)), 0); saneTime(at) {
			*to = at
		}
	}
	if text("action") != "REJECT" {
		return c.joiner.add(text("interface-id"), h, now), true
	}
	if toServer, _ := p.toServer(); !toServer && !h.asks() {
		c.count("rejected_answers") // a late packet of a server, no attempt
		return nil, true
	}
	r := core.FirewallRecord{Firewall: "aws", Action: "block", SourceIP: p.source, DestIP: p.dest, Protocol: p.protocol, SourcePort: p.sourcePort, DestPort: p.destPort}
	event := core.NewSecurityEvent("", "network_connection", core.SeverityLow, r.Summary())
	r.Fill(event)
	return []*core.SecurityEvent{event}, true
}
