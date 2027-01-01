package collect

import (
	"encoding/xml"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// WindowsSignInCollector reads successful and failed sign-ins from the Security
// log of Windows. Only an administrator may read that log.
type WindowsSignInCollector struct {
	channel, tag string
	stop         func()
	decoys       core.DecoyAccounts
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
		Provider struct {
			Name string `xml:",attr"`
		}
		EventID     int
		TimeCreated struct {
			SystemTime string `xml:",attr"`
		}
		EventRecordID int64
		Channel       string
		Computer      string
		Execution     struct {
			ProcessID string `xml:",attr"`
		}
		Security struct {
			UserID string `xml:",attr"`
		}
	}
	EventData struct {
		Data []struct {
			Name  string `xml:",attr"`
			Value string `xml:",chardata"`
		}
	}
	// Some logs write their own element here, with one child per field.
	UserData struct {
		Inner struct {
			Fields []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	}
}

// readWindowsEvent is false for a damaged record. Windows writes control
// characters as they are, which XML forbids. Without them the rest is readable,
// so they cannot be used to hide a record.
func readWindowsEvent(text string) (w windowsEvent, ok bool) {
	if text == "" {
		return w, false
	}
	if xml.Unmarshal([]byte(text), &w) == nil {
		return w, true
	}
	w = windowsEvent{}
	text = forbiddenReference.ReplaceAllString(text, " ")
	text = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0xfffe || r == 0xffff || r == utf8.RuneError {
			return ' '
		}
		return r
	}, text)
	return w, xml.Unmarshal([]byte(text), &w) == nil
}

var forbiddenReference = regexp.MustCompile(`(?i)&#(x0*(1?[0-8bcef]|1[9ad]|d[89a-f][0-9a-f]{2}|fff[ef])|0*([0-8]|1[124-9]|2\d|3[01]));`)

func (w *windowsEvent) fields() map[string]string {
	data := make(map[string]string, len(w.EventData.Data))
	for _, d := range w.EventData.Data {
		if d.Name != "ScriptBlockText" { // parts of a script are joined again
			d.Value = strings.TrimSpace(d.Value)
		}
		data[d.Name] = d.Value
	}
	for _, d := range w.UserData.Inner.Fields {
		data[d.XMLName.Local] = strings.TrimSpace(d.Value)
	}
	return data
}

// windowsAddress is the address of a record, or "" for this computer and none.
func windowsAddress(text string) string {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified() {
		return ""
	}
	return ip.WithZone("").Unmap().String()
}

// parse returns nil for records that say nothing about a person or an attacker,
// such as the many sign-ins of Windows' own services.
func (c *WindowsSignInCollector) parse(record string) *core.SecurityEvent {
	w, ok := readWindowsEvent(record)
	if !ok {
		return nil
	}
	event := c.signIn(&w, w.fields())
	if event != nil {
		event.RawData = []byte(record)
	}
	return event
}

// personSID keeps the ID of a person, whatever spelling was typed. A refused
// sign-in and the accounts of Windows itself have none.
func personSID(sid string) string {
	if strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-") {
		return sid
	}
	return ""
}

func (c *WindowsSignInCollector) signIn(w *windowsEvent, data map[string]string) *core.SecurityEvent {
	source := windowsAddress(data["IpAddress"])
	user, kind := data["TargetUserName"], data["LogonType"]
	var event *core.SecurityEvent
	switch w.System.EventID {
	case windowsRefused:
		event = core.NewSecurityEvent(c.tag, "auth_failure", core.SeverityMedium, "authentication failure user="+user)
	case windowsSignedIn:
		// 3 is over the network, 10 is Remote Desktop.
		ordinary := source != "" && slices.Contains([]string{"3", "10"}, kind) && user != "" && !strings.HasSuffix(user, "$") && !strings.EqualFold(user, "ANONYMOUS LOGON")
		if !ordinary && c.decoys.Match(user, data["TargetDomainName"], false) == "" {
			return nil
		}
		event = core.NewSecurityEvent(c.tag, "auth_success", core.SeverityInfo, "authentication success user="+user)
	default:
		return nil
	}
	event.Source, event.SourceIP = "collector:"+c.tag, source
	for name, value := range map[string]string{"username": user, "domain": data["TargetDomainName"], "logon_type": kind,
		"reason": data["SubStatus"], "workstation": data["WorkstationName"], "hostname": w.System.Computer, "lm_package": data["LmPackageName"], "user_sid": personSID(data["TargetUserSid"])} {
		if value != "" && value != "-" {
			event.Details[name] = value
		}
	}
	if at, err := time.Parse(time.RFC3339Nano, w.System.TimeCreated.SystemTime); err == nil {
		event.Timestamp = at.UTC()
		event.Details["event_time"] = at.UTC().Format(time.RFC3339Nano)
	}
	return event
}
