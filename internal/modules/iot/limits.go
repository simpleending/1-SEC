package iot

// Limits that the owner sets for single values of a controller, in the file
// setpoint_limits. Every write is compared, also the first one. The check sees
// a write after it happened, so it raises an alarm and stops nothing.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxLimitFile = 8 << 20
	maxLimits    = 10_000
)

type setLimit struct {
	Device  string   `json:"device"` // name, IP or MAC address
	Name    string   `json:"name"`   // what it is, for the alert
	Address *int     `json:"address"`
	Tag     string   `json:"tag"`
	Type    string   `json:"type"`       // of the registers: uint16, int16, uint32, int32, float32
	Swap    bool     `json:"swap_words"` // the low word comes first
	UnitID  *int     `json:"unit_id"`    // one controller behind a gateway
	Scale   *float64 `json:"scale"`
	Low     *float64 `json:"low"`
	High    *float64 `json:"high"`
	Unit    string   `json:"unit"`
}

func (l *setLimit) words() int {
	if strings.HasSuffix(l.Type, "32") {
		return 2
	}
	return 1
}

type deviceLimits struct {
	registers map[int][]*setLimit // by the first register
	tags      map[string]*setLimit
}

type limitBook struct {
	devices                      map[string]*deviceLimits
	count                        int
	checked, outside, unreadable atomic.Int64
}

// LimitStatus says what the limits were used for since the start.
type LimitStatus struct {
	Configured  bool  `json:"configured"`
	Limits      int   `json:"limits"`
	Checked     int64 `json:"values_checked"`
	Outside     int64 `json:"values_outside"`
	NotReadable int64 `json:"values_not_readable"`
}

func (s *Shield) SetpointLimitStatus() LimitStatus {
	b := s.limits
	if b == nil {
		return LimitStatus{}
	}
	return LimitStatus{true, b.count, b.checked.Load(), b.outside.Load(), b.unreadable.Load()}
}

func loadLimits(settings map[string]any) (*limitBook, error) {
	path, err := textSetting(settings, "setpoint_limits")
	if err != nil || path == "" {
		return nil, err
	}
	data, err := readBounded(path, maxLimitFile)
	if err == nil {
		var book *limitBook
		if book, err = parseLimits(data); err == nil {
			return book, nil
		}
	}
	return nil, fmt.Errorf("setpoint_limits: %w", err)
}

func parseLimits(data []byte) (*limitBook, error) {
	var file struct {
		Limits []*setLimit `json:"limits"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the limits")
	}
	if len(file.Limits) == 0 || len(file.Limits) > maxLimits {
		return nil, fmt.Errorf("limits must list 1 to %d entries", maxLimits)
	}
	book := &limitBook{devices: map[string]*deviceLimits{}, count: len(file.Limits)}
	for n, l := range file.Limits {
		if err := book.add(l); err != nil {
			return nil, fmt.Errorf("limit %d: %w", n+1, err)
		}
	}
	return book, nil
}

func (b *limitBook) add(l *setLimit) error {
	if l == nil {
		return errors.New("is empty")
	}
	key := deviceKey(l.Device)
	l.Tag = tagKey(l.Tag)
	l.Name, l.Unit = core.PlainText(l.Name, 120), core.PlainText(l.Unit, 20)
	finite := func(v *float64) bool { return v == nil || !math.IsNaN(*v) && !math.IsInf(*v, 0) }
	switch {
	case key == "":
		return errors.New("device must be the name, IP or MAC address of the controller")
	case (l.Address == nil) == (l.Tag == ""):
		return errors.New("give either address or tag")
	case l.Address != nil && (*l.Address < 0 || *l.Address > 65535):
		return errors.New("address must be the register number in the message, 0 to 65535")
	case l.Address == nil && (l.Type != "" || l.Swap || l.UnitID != nil):
		return errors.New("type, swap_words and unit_id belong to address")
	case l.UnitID != nil && (*l.UnitID < 0 || *l.UnitID > 255):
		return errors.New("unit_id must be 0 to 255")
	case l.Low == nil && l.High == nil:
		return errors.New("give low, high or both")
	case !finite(l.Low) || !finite(l.High) || l.Low != nil && l.High != nil && *l.Low > *l.High:
		return errors.New("low must not be above high")
	case l.Scale != nil && (!finite(l.Scale) || *l.Scale == 0):
		return errors.New("scale must be a number other than 0")
	}
	if l.Address != nil {
		switch l.Type = cmp.Or(l.Type, "uint16"); l.Type {
		case "uint16", "int16", "uint32", "int32", "float32":
		default:
			return errors.New("type must be uint16, int16, uint32, int32 or float32")
		}
		if l.Swap && l.words() == 1 {
			return errors.New("swap_words needs a type with 32 bits")
		}
	}
	d := b.devices[key]
	if d == nil {
		d = &deviceLimits{registers: map[int][]*setLimit{}, tags: map[string]*setLimit{}}
		b.devices[key] = d
	}
	if l.Address == nil {
		if d.tags[l.Tag] != nil {
			return errors.New("this tag has a limit already")
		}
		d.tags[l.Tag] = l
		return nil
	}
	for _, other := range d.registers[*l.Address] {
		if other.UnitID == nil || l.UnitID == nil || *other.UnitID == *l.UnitID {
			return errors.New("this address has a limit already")
		}
	}
	d.registers[*l.Address] = append(d.registers[*l.Address], l)
	return nil
}

func deviceKey(name string) string {
	name = strings.TrimSpace(name)
	return cmp.Or(normalizeIP(name), normalizeMAC(name), strings.ToLower(name))
}

func tagKey(tag string) string { return strings.ToLower(strings.TrimSpace(tag)) }

var (
	registerName = regexp.MustCompile(`(?i)^\s*(holding[\s_-]*)?(registers?|reg|hr)[\s_:#-]*(\d{1,5})\s*$`)
	frontNumber  = regexp.MustCompile(`^[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?`)
)

// plainNumber reads "80", "8e1", "80 C" and "NaN". What can be read in two ways,
// such as "1,5" and "0x50", is no number.
func plainNumber(text string) (float64, bool) {
	text = strings.TrimSpace(text)
	if v, err := strconv.ParseFloat(text, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		return v, !strings.ContainsAny(text, "xX_")
	}
	front := frontNumber.FindString(text)
	rest := strings.TrimSpace(text[len(front):])
	if front == "" || strings.ContainsAny(rest, "0123456789,.;") || strings.HasPrefix(strings.ToLower(rest), "x") {
		return 0, false
	}
	v, err := strconv.ParseFloat(front, 64)
	return v, err == nil || errors.Is(err, strconv.ErrRange)
}

// limitsFor gives the limits of the controller in this event, by any of its names.
func (s *Shield) limitsFor(event *core.SecurityEvent) []*deviceLimits {
	names := []string{getStringDetail(event, "device_id"), event.DestIP, getStringDetail(event, "dest_mac")}
	if w := s.seen; w != nil && event.DestIP != "" {
		w.mu.Lock()
		if d := w.find(event.DestIP); d != nil {
			names = append(names, d.Name, d.MAC)
		}
		w.mu.Unlock()
	}
	var found []*deviceLimits
	used := map[*deviceLimits]bool{}
	for _, name := range names {
		if d := s.limits.devices[deviceKey(name)]; d != nil && !used[d] {
			used[d] = true
			found = append(found, d)
		}
	}
	return found
}

// limitCheck collects what one message does against the limits, because one
// message with ten values is one thing that happened.
type limitCheck struct {
	s               *Shield
	event           *core.SecurityEvent
	device          string
	covered         bool
	outside, unread []string
}

// checkLimits compares a write with the limits of the owner. It is true when a
// limit covers the value, so that no general range judges it a second time.
// told is true when it raised an alert.
func (s *Shield) checkLimits(event *core.SecurityEvent) (covered, told bool) {
	if s.limits == nil {
		return false, false
	}
	target, value := getStringDetail(event, "target"), getStringDetail(event, "value")
	if _, changes := orderOf(event); orderReads(event) || !changes && (event.Type == "protocol_message" || readWords.MatchString(getStringDetail(event, "command"))) {
		return false, false
	}
	address, known := -1, false
	if event.Details["address"] != nil {
		address, known = getIntDetail(event, "address"), true
	} else if m := registerName.FindStringSubmatch(target); m != nil {
		address, _ = strconv.Atoi(m[3])
		known = true
	}
	if strings.HasPrefix(tagKey(target), "coil") {
		known = false // coils have numbers of their own
	}
	c := &limitCheck{s: s, event: event, device: cmp.Or(getStringDetail(event, "device_id"), event.DestIP)}
	for _, d := range s.limitsFor(event) {
		if l := d.tags[tagKey(target)]; l != nil && target != "" {
			v, ok := plainNumber(value)
			c.judge(l, target, value, v, ok)
		}
		if known {
			c.registers(d, address, value)
		}
	}
	c.report()
	return c.covered, len(c.outside) > 0
}

// registers takes one write apart into its registers. Values are raw
// numbers from 0 to 65535, separated by commas, as in the message.
func (c *limitCheck) registers(d *deviceLimits, first int, value string) {
	event := c.event
	var words []int
	readable := true
	for part := range strings.SplitSeq(value, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < -32768 || n > 65535 {
			readable = false
			break
		}
		words = append(words, n&0xffff)
	}
	count := max(len(words), getIntDetail(event, "quantity"), 1)
	if count > 2000 { // no message writes more
		count = 2000
	}
	unit, hasUnit := getIntDetail(event, "unit_id"), event.Details["unit_id"] != nil
	for at := first - 1; at < first+count; at++ {
		for _, l := range d.registers[at] {
			if at+l.words() <= first || l.UnitID != nil && hasUnit && unit != 0 && *l.UnitID != unit { // unit 0 is for all
				continue
			}
			from := at - first
			ok := readable && from >= 0 && from+l.words() <= len(words)
			v, raw := 0.0, value
			if ok {
				v, raw = l.decode(words[from:])
			}
			c.judge(l, fmt.Sprintf("register %d", at), raw, v, ok)
		}
	}
}

func (l *setLimit) decode(words []int) (float64, string) {
	if l.words() == 1 {
		if l.Type == "int16" {
			return float64(int16(words[0])), strconv.Itoa(words[0]) // #nosec G115 -- a register has 16 bits
		}
		return float64(words[0]), strconv.Itoa(words[0])
	}
	high, low := words[0], words[1]
	if l.Swap {
		high, low = low, high
	}
	raw := fmt.Sprintf("%d, %d", words[0], words[1])
	bits := uint32(high)<<16 | uint32(low) // #nosec G115 -- a register has 16 bits
	switch l.Type {
	case "int32":
		return float64(int32(bits)), raw // #nosec G115 -- the same 32 bits with a sign
	case "float32":
		return float64(math.Float32frombits(bits)), raw
	}
	return float64(bits), raw
}

func (c *limitCheck) judge(l *setLimit, target, raw string, v float64, readable bool) {
	book := c.s.limits
	c.covered = true
	book.checked.Add(1)
	what := target
	if l.Name != "" {
		what = l.Name + " (" + target + ")"
	}
	unit := ""
	if l.Unit != "" {
		unit = " " + l.Unit
	}
	limit := ""
	switch {
	case l.Low == nil:
		limit = fmt.Sprintf("at most %g%s", *l.High, unit)
	case l.High == nil:
		limit = fmt.Sprintf("at least %g%s", *l.Low, unit)
	default:
		limit = fmt.Sprintf("%g to %g%s", *l.Low, *l.High, unit)
	}
	raw = core.PlainText(raw, 80)
	first := func(kind string) bool {
		return c.s.plant.once("limit " + kind + " " + c.device + " " + what + " " + c.event.SourceIP)
	}
	if !readable {
		book.unreadable.Add(1)
		if first("unread") {
			c.unread = append(c.unread, fmt.Sprintf("%q to %s on %s, with the limit %s", raw, what, c.device, limit))
		}
		return
	}
	if l.Scale != nil {
		v *= *l.Scale
	}
	// Seven digits are what a 32-bit number holds, so 399.99998 is 400.
	near := func(edge float64) bool { return math.Abs(v-edge) <= math.Abs(edge)*1e-7 }
	if (l.Low == nil || v >= *l.Low || near(*l.Low)) && (l.High == nil || v <= *l.High || near(*l.High)) { // false for NaN
		return
	}
	book.outside.Add(1)
	away := 0.0
	if l.Low != nil {
		away = max(away, *l.Low-v)
	}
	if l.High != nil {
		away = max(away, v-*l.High)
	}
	if c.s.plant.outOfLimit(c.device+" "+what+" "+c.event.SourceIP, away) {
		c.outside = append(c.outside, fmt.Sprintf("%s on %s to %.7g%s (in the message: %s). Your limit is %s", what, c.device, v, unit, raw, limit))
	}
}

func (c *limitCheck) report() {
	observed := *c.event
	observed.ObservationOnly = true // it is often the control room itself
	refused := ""
	if code := getStringDetail(c.event, "refused"); code != "" {
		refused = fmt.Sprintf(" The controller answered with an error (%s).", code)
	}
	list := func(all []string) string {
		if len(all) > 3 {
			return strings.Join(all[:3], "; ") + fmt.Sprintf("; and %d more values", len(all)-3)
		}
		return strings.Join(all, "; ")
	}
	if len(c.unread) > 0 {
		c.s.raiseAlert(&observed, core.SeverityMedium, "A Value With A Limit Could Not Be Checked",
			fmt.Sprintf("%s wrote %s. 1-SEC cannot tell the new value from this, for example because only a part of it was written. Look at the value in the control room.%s", c.event.SourceIP, list(c.unread), refused),
			"ot_limit_unchecked")
	}
	if len(c.outside) > 0 {
		c.s.raiseAlert(&observed, core.SeverityHigh, "Setpoint Outside Your Limit",
			fmt.Sprintf("%s set %s. The order was not stopped, so check the process now.%s MITRE ATT&CK T0836.", c.event.SourceIP, list(c.outside), refused),
			"ot_out_of_range")
	}
}
