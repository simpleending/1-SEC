package collect

import (
	"encoding/xml"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// WindowsSignInCollector reads successful and failed sign-ins from the Security
// log of Windows. Only an administrator may read that log.
type WindowsSignInCollector struct {
	channel, tag string
	stop         func()
}

func NewWindowsSignInCollector(channel, tag string) *WindowsSignInCollector {
	if channel == "" {
		channel = "Security"
	}
	if tag == "" {
		tag = "sign-ins"
	}
	return &WindowsSignInCollector{channel: channel, tag: tag}
}

func (c *WindowsSignInCollector) Name() string { return "windows_signins:" + c.channel }

func (c *WindowsSignInCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

const (
	windowsSignedIn = 4624
	windowsRefused  = 4625
)

type windowsEvent struct {
	System struct {
		EventID     int
		TimeCreated struct {
			SystemTime string `xml:",attr"`
		}
		Computer string
	}
	EventData struct {
		Data []struct {
			Name  string `xml:",attr"`
			Value string `xml:",chardata"`
		}
	}
}

// parse returns nil for records that say nothing about a person or an attacker,
// such as the many sign-ins of Windows' own services.
func (c *WindowsSignInCollector) parse(record string) *core.SecurityEvent {
	var w windowsEvent
	if xml.Unmarshal([]byte(record), &w) != nil {
		return nil
	}
	data := make(map[string]string, len(w.EventData.Data))
	for _, d := range w.EventData.Data {
		data[d.Name] = strings.TrimSpace(d.Value)
	}
	source := ""
	if ip, err := netip.ParseAddr(data["IpAddress"]); err == nil && !ip.Unmap().IsLoopback() && !ip.IsUnspecified() {
		source = ip.WithZone("").Unmap().String()
	}
	user, kind := data["TargetUserName"], data["LogonType"]
	var event *core.SecurityEvent
	switch w.System.EventID {
	case windowsRefused:
		event = core.NewSecurityEvent(c.tag, "auth_failure", core.SeverityMedium, "authentication failure user="+user)
	case windowsSignedIn:
		// 3 is over the network, 10 is Remote Desktop.
		if source == "" || !slices.Contains([]string{"3", "10"}, kind) || user == "" || strings.HasSuffix(user, "$") || strings.EqualFold(user, "ANONYMOUS LOGON") {
			return nil
		}
		event = core.NewSecurityEvent(c.tag, "auth_success", core.SeverityInfo, "authentication success user="+user)
	default:
		return nil
	}
	event.Source, event.SourceIP = "collector:"+c.tag, source
	for name, value := range map[string]string{"username": user, "domain": data["TargetDomainName"], "logon_type": kind,
		"reason": data["SubStatus"], "workstation": data["WorkstationName"], "hostname": w.System.Computer, "lm_package": data["LmPackageName"]} {
		if value != "" && value != "-" {
			event.Details[name] = value
		}
	}
	if at, err := time.Parse(time.RFC3339Nano, w.System.TimeCreated.SystemTime); err == nil {
		event.Timestamp = at.UTC()
	}
	event.RawData = []byte(record)
	return event
}
