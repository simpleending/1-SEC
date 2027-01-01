package collect

import (
	"context"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// PfSenseCollector follows a filterlog file of pfSense or OPNsense.
// core.ReadFirewallLine knows the format.
type PfSenseCollector struct {
	path string
	tag  string
	stop func()
}

func NewPfSenseCollector(path, tag string) *PfSenseCollector {
	if tag == "" {
		tag = "pfsense"
	}
	return &PfSenseCollector{path: path, tag: tag}
}

func (c *PfSenseCollector) Name() string { return "pfsense:" + c.path }

func (c *PfSenseCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		if event := c.parseLine(line); event != nil {
			return publishCollectedEvent(bus, event, logger)
		}
		return false
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *PfSenseCollector) parseLine(line string) *core.SecurityEvent {
	record, ok, _ := core.ReadFirewallLine(line)
	if !ok || record.Firewall != "filterlog" {
		return nil
	}
	return firewallEvent(record, c.tag, line)
}

func firewallEvent(record core.FirewallRecord, tag, line string) *core.SecurityEvent {
	event := core.NewSecurityEvent(tag, "network_connection", core.SeverityInfo, record.Summary())
	record.Fill(event)
	event.Source = "collector:" + tag
	event.RawData = []byte(line)
	return event
}

func (c *PfSenseCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}
