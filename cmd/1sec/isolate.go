package main

// "1sec isolate" cuts this computer off the network for a limited time. A mistake
// here can lock out the owner of a remote server. So the system itself ends it
// (not this program), a trial comes first, and its rules stand apart from the
// user's own: they only refuse, and can be removed as a whole.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	isolateDefault  = time.Hour
	isolateShortest = 5 * time.Minute
	isolateLongest  = 24 * time.Hour
	isolateTrial    = 2 * time.Minute
)

// isolation is what stays open, and until when the rest is closed.
type isolation struct {
	kept   []netip.Prefix  // both directions, every protocol
	engine []engineAddress // only from this computer to there
	ends   time.Time
}

// engineAddress is where the engine sends alerts.
type engineAddress struct {
	netip.AddrPort
	udp bool
}

func (a engineAddress) protocol() string {
	if a.udp {
		return "udp"
	}
	return "tcp"
}

// of gives the kept ranges of one address family.
func (p isolation) of(v4 bool) (out []netip.Prefix) {
	for _, r := range p.kept {
		if r.Addr().Is4() == v4 {
			out = append(out, r)
		}
	}
	return out
}

func (p isolation) secondsLeft(now time.Time) int {
	return max(1, int((p.ends.Sub(now)+time.Second-1)/time.Second))
}

// withoutNested sorts ranges and drops those inside another; firewalls refuse both together.
func withoutNested(ranges []netip.Prefix) (out []netip.Prefix) {
	ranges = slices.Clone(ranges)
	slices.SortFunc(ranges, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	for _, r := range ranges {
		if len(out) == 0 || !out[len(out)-1].Contains(r.Addr()) {
			out = append(out, r)
		}
	}
	return out
}

// engineAddresses lists where the engine sends its alerts. A name needs DNS,
// which stays closed because malware uses it to talk, so only numbers stay open.
func engineAddresses(cfg *core.Config) (open []engineAddress, closed []string) {
	add := func(host, port string, udp bool) {
		addr, err := netip.ParseAddr(host)
		number, portErr := strconv.ParseUint(port, 10, 16)
		switch {
		case host == "" || host == "localhost" || err == nil && addr.Unmap().IsLoopback():
		case err != nil || portErr != nil || number == 0 || addr.Zone() != "":
			if name := core.PlainText(host, 80); !slices.Contains(closed, name) {
				closed = append(closed, name)
			}
		default:
			if a := (engineAddress{netip.AddrPortFrom(addr.Unmap(), uint16(number)), udp}); !slices.Contains(open, a) {
				open = append(open, a)
			}
		}
	}
	// A webhook URL is a secret, so only its host is ever shown.
	addURL := func(text string) {
		if u, err := url.Parse(text); err == nil && u.Host != "" {
			add(u.Hostname(), cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443", "nats": "4222", "tls": "4222"}[u.Scheme]), false)
		}
	}
	for _, o := range cfg.Alerts.Outputs {
		if o.Address != "" {
			if host, port, err := net.SplitHostPort(o.Address); err == nil {
				add(host, port, o.Protocol == "udp")
			}
		}
		addURL(o.URL)
		if o.Type == "pagerduty" && o.URL == "" {
			add("events.pagerduty.com", "443", false)
		}
	}
	for _, hook := range cfg.Alerts.WebhookURLs {
		addURL(hook)
	}
	addURL(cfg.Alerts.AliveURL)
	if !cfg.Bus.Embedded {
		addURL(cfg.Bus.URL)
	}
	return open, closed
}

// isolateSystem is the firewall of one system.
type isolateSystem interface {
	ready() error // why it cannot work here; changes nothing
	limits() string
	apply(p isolation, now time.Time) error // replaces an earlier one, and ends by itself
	present() (bool, error)
	remove() error
}

// isolationRecord is for "status" and "end". The end itself does not need it.
type isolationRecord struct {
	Started time.Time `json:"started"`
	Ends    time.Time `json:"ends"`
	Kept    []string  `json:"kept"`
	Trial   bool      `json:"trial,omitempty"`
}

type isolator struct {
	system isolateSystem
	folder string // only administrators can use it
	closed func(string) error
	now    func() time.Time
}

func (i *isolator) recordPath() string { return filepath.Join(i.folder, "isolation.json") }

func (i *isolator) record() (r isolationRecord, found bool, err error) {
	data, err := os.ReadFile(i.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &r)
	}
	return r, err == nil, err
}

var errIsolated = errors.New("this computer is isolated already. Look at it with \"1sec isolate status\", or end it with \"1sec isolate end\"")

// start isolates the computer, or changes nothing and says why. extend goes on
// after a trial.
func (i *isolator) start(p isolation, trial, extend bool) error {
	now := i.now()
	if before, found, err := i.record(); err != nil {
		return fmt.Errorf("the record of an earlier isolation cannot be read, so end it first with \"1sec isolate end\": %w", err)
	} else if found && before.Ends.After(now) && !extend {
		if there, err := i.system.present(); err != nil || there {
			return errors.Join(errIsolated, err)
		}
	}
	if !extend { // what an earlier one left
		if err := i.system.remove(); err != nil {
			return err
		}
	}
	record := isolationRecord{Started: now.UTC(), Ends: p.ends.UTC(), Trial: trial}
	for _, r := range p.kept {
		record.Kept = append(record.Kept, r.String())
	}
	data, err := json.Marshal(record)
	if err == nil {
		err = i.closed(i.folder)
	}
	if err == nil { // first, so that "end" knows about a start that broke off
		err = core.WritePrivateFile(i.recordPath(), data)
	}
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	err = i.system.apply(p, now)
	if err == nil {
		var there bool
		if there, err = i.system.present(); err == nil && !there {
			err = errors.New("the firewall took the rules, but they are not there")
		}
	}
	if err != nil {
		if undo := i.end(); undo != nil {
			return fmt.Errorf("isolating failed, and a part of the rules may still be there. Run \"1sec isolate end\": %w", errors.Join(err, undo))
		}
		return fmt.Errorf("isolating failed, and every change was taken back: %w", err)
	}
	return nil
}

func (i *isolator) end() error {
	if err := i.system.remove(); err != nil {
		return err
	}
	if err := os.Remove(i.recordPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// endIfOver cleans up after an isolation that should have ended. The system has
// normally done it; this is the second way out.
func (i *isolator) endIfOver() (bool, error) {
	r, found, err := i.record()
	if err != nil || !found || r.Ends.After(i.now()) {
		return false, err
	}
	return true, i.end()
}
