package collect

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// FirewallCollector reads the packets that iptables, nftables or UFW write to
// the kernel log: from a file such as /var/log/ufw.log, or without a path from
// the systemd journal. A filterlog file works too, and a file with the syslog
// lines of a FortiGate or Cisco ASA, which also hold sign-ins.
//
// Any local user can write a line into such a file, and anyone outside can send
// a packet with a false sender. So these events never lead to a block.
type FirewallCollector struct {
	path, tag string
	stop      func()
	signIns   core.SignInLog
	journal   *JournalCollector // nil with a path
}

func NewFirewallCollector(path, tag string) *FirewallCollector {
	if tag == "" {
		tag = "firewall"
	}
	c := &FirewallCollector{path: path, tag: tag}
	if path == "" {
		c.journal = NewJournalCollector(tag)
		c.journal.matches = []string{"_TRANSPORT=kernel"}
		c.journal.state, c.journal.skipOthers = "firewall", true // the kernel writes much else
		c.journal.read = func(fields map[string]json.RawMessage) (*core.SecurityEvent, time.Time, string) {
			return journalFirewall(fields, tag)
		}
	}
	return c
}

func (c *FirewallCollector) Name() string {
	if c.journal != nil {
		return "firewall:journal"
	}
	return "firewall:" + c.path
}

func (c *FirewallCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if c.journal != nil {
		return c.journal.Start(ctx, bus, logger)
	}
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		record, ok, seen := core.ReadFirewallLine(strings.TrimRight(line, "\r"))
		if !ok && !seen {
			if signIn, ok, _ := c.signIns.ReadLine("", line); ok {
				event := core.NewSecurityEvent(c.tag, "", core.SeverityInfo, "")
				event.Source, event.RawData, event.ObservationOnly = "collector:"+c.tag, []byte(line), true
				signIn.Fill(event)
				return publishCollectedEvent(bus, event, logger)
			}
			return true // much else is written into the same file
		} else if !ok {
			return false
		}
		return publishCollectedEvent(bus, firewallEvent(record, c.tag, line), logger)
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *FirewallCollector) Stop() error {
	if c.journal != nil {
		return c.journal.Stop()
	}
	if c.stop != nil {
		c.stop()
	}
	return nil
}

// journalFirewall reads an entry of the kernel. The journal sets _TRANSPORT
// itself, so a program cannot claim it.
func journalFirewall(fields map[string]json.RawMessage, tag string) (*core.SecurityEvent, time.Time, string) {
	message := journalText(fields, "MESSAGE")
	if journalText(fields, "_TRANSPORT") != "kernel" {
		return nil, time.Time{}, ""
	}
	record, ok := core.ReadFirewallLog("kernel", message)
	if !ok {
		return nil, time.Time{}, ""
	}
	event := firewallEvent(record, tag, escapeControls(message))
	at := journalTime(fields)
	if !at.IsZero() {
		event.Timestamp = at.UTC()
	}
	return event, at, ""
}
