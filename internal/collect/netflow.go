package collect

// NetFlow version 5 (Cisco), version 9 (RFC 3954) and IPFIX (RFC 7011, with the
// answers of RFC 5103), received over UDP from the routers that are named in the
// settings. UDP has no sign-in: somebody in the same network can send records
// with the address of a router. So these records are only observations.

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	flowQueue         = 2048 // datagrams
	maxFlowFields     = 200
	maxFlowTemplates  = 4096 // of all routers together
	maxFlowsPerPacket = 2000
	maxFlowPacket     = 16 << 10
	reverseEnterprise = 29305 // RFC 5103: what the answering side sent

	upAround = (1 << 32) * time.Millisecond // a router counts to here, 49 days, and starts anew
)

type flowField struct {
	id, size   int
	enterprise uint32
}

type flowTemplate struct {
	fields  []flowField
	size    int // at least
	options bool
}

// netflowReader decodes datagrams. Only one goroutine uses it.
type netflowReader struct {
	templates *lru.Cache[string, flowTemplate]
	sampled   *lru.Cache[string, bool]      // by router
	booted    *lru.Cache[string, time.Time] // when the router started; IPFIX says it in a record of its own
	joiner    *flowJoiner
	count     func(kind string) // what could not be used
}

func newNetflowReader(count func(string)) *netflowReader {
	r := &netflowReader{joiner: newFlowJoiner(90*time.Second, false), count: count}
	r.templates, _ = lru.New[string, flowTemplate](maxFlowTemplates)
	r.sampled, _ = lru.New[string, bool](1024)
	r.booted, _ = lru.New[string, time.Time](1024)
	return r
}

// packet reads one datagram. It is false when the datagram is damaged.
func (r *netflowReader) packet(from string, data []byte, now time.Time) ([]*core.SecurityEvent, bool) {
	if len(data) < 4 {
		return nil, false
	}
	switch binary.BigEndian.Uint16(data) {
	case 5:
		return r.version5(from, data, now)
	case 9, 10:
		return r.templated(from, data, now)
	}
	r.count("other_version")
	return nil, false
}

func (r *netflowReader) version5(from string, data []byte, now time.Time) ([]*core.SecurityEvent, bool) {
	const header, size = 24, 48
	count := int(binary.BigEndian.Uint16(data[2:]))
	if count == 0 || count > 30 || len(data) < header+count*size {
		return nil, false
	}
	booted := time.Unix(int64(binary.BigEndian.Uint32(data[8:])), 0).Add(-time.Duration(binary.BigEndian.Uint32(data[4:])) * time.Millisecond)
	sampled := binary.BigEndian.Uint16(data[22:])&0x3fff > 1
	var events []*core.SecurityEvent
	for i := range count {
		f := data[header+i*size:][:size]
		h := halfFlow{bytes: int(binary.BigEndian.Uint32(f[20:])), flags: int(f[37]), sampled: sampled,
			start: booted.Add(time.Duration(binary.BigEndian.Uint32(f[24:])) * time.Millisecond),
			end:   booted.Add(time.Duration(binary.BigEndian.Uint32(f[28:])) * time.Millisecond),
			pair: sensorPair{source: netip.AddrFrom4([4]byte(f[0:4])).String(), dest: netip.AddrFrom4([4]byte(f[4:8])).String(),
				sourcePort: int(binary.BigEndian.Uint16(f[32:])), destPort: int(binary.BigEndian.Uint16(f[34:])), protocol: protocolName(int(f[38]))}}
		events = append(events, r.flow(from, h, now)...)
	}
	return events, true
}

// flow cleans one record and looks for the other direction.
func (r *netflowReader) flow(from string, h halfFlow, now time.Time) []*core.SecurityEvent {
	if !hasPorts(h.pair.protocol) {
		h.pair.sourcePort, h.pair.destPort = 0, 0 // of a ping this is the kind
	}
	if h.pair.protocol != "tcp" || h.flags == 0 { // some routers always write zero
		h.flags = -1
	}
	for _, at := range []*time.Time{&h.start, &h.end} {
		if !saneTime(*at) {
			*at = now
		}
	}
	return r.joiner.add(from, h, now)
}

func (r *netflowReader) templated(from string, data []byte, now time.Time) ([]*core.SecurityEvent, bool) {
	ipfix := binary.BigEndian.Uint16(data) == 10
	header := 20
	if ipfix {
		header = 16
		if size := int(binary.BigEndian.Uint16(data[2:])); size < header || size > len(data) {
			return nil, false
		} else {
			data = data[:size]
		}
	}
	if len(data) < header {
		return nil, false
	}
	scope := fmt.Sprintf("%s %d", from, binary.BigEndian.Uint32(data[header-4:]))
	booted := time.Time{}
	if !ipfix {
		sent := time.Unix(int64(binary.BigEndian.Uint32(data[8:])), 0)
		booted = sent.Add(-time.Duration(binary.BigEndian.Uint32(data[4:])) * time.Millisecond)
	}
	var events []*core.SecurityEvent
	left := maxFlowsPerPacket
	for data = data[header:]; len(data) >= 4; {
		id, size := int(binary.BigEndian.Uint16(data)), int(binary.BigEndian.Uint16(data[2:]))
		if size < 4 || size > len(data) {
			return events, false
		}
		set := data[4:size]
		data = data[size:]
		switch {
		case id == 0 && !ipfix, id == 2 && ipfix:
			if !r.learn(scope, set, ipfix, false) {
				return events, false
			}
		case id == 1 && !ipfix, id == 3 && ipfix:
			if !r.learn(scope, set, ipfix, true) {
				return events, false
			}
		case id >= 256:
			template, ok := r.templates.Get(scope + " " + protocolNumber(id))
			if !ok {
				r.count("waiting_for_template")
				continue
			}
			for len(set) >= template.size && len(set) > 0 && left > 0 {
				left--
				values, rest, ok := template.read(set)
				if !ok {
					return events, false
				}
				set = rest
				if values.sampling > 1 {
					r.sampled.Add(from, true)
				}
				if template.options {
					if values.booted.Year() > 2000 && values.booted.Before(now.Add(5*time.Minute)) {
						r.booted.Add(scope, values.booted)
					}
					continue
				}
				if at, ok := r.booted.Get(scope); ok && ipfix {
					booted = at
					if past := now.Add(5 * time.Minute).Sub(at.Add(values.upFirst)); past > 0 {
						booted = at.Add(past.Truncate(upAround))
					}
				}
				h, ok := values.half(booted)
				if !ok {
					r.count("no_addresses") // for example of a switch: only network cards
					continue
				}
				_, h.sampled = r.sampled.Get(from)
				events = append(events, r.flow(scope, h, now)...)
			}
		}
	}
	return events, true
}

func protocolNumber(id int) string { return fmt.Sprintf("#%d", id) }

// learn keeps the templates of one set.
func (r *netflowReader) learn(scope string, set []byte, ipfix, options bool) bool {
	for len(set) >= 4 {
		id, count := int(binary.BigEndian.Uint16(set)), int(binary.BigEndian.Uint16(set[2:]))
		set = set[4:]
		if id == 0 { // filler at the end
			return true
		}
		if ipfix && count == 0 {
			r.templates.Remove(scope + " " + protocolNumber(id)) // withdrawn
			continue
		}
		if options {
			if len(set) < 2 {
				return false
			}
			if !ipfix { // version 9 gives the two lengths in bytes
				count = count/4 + int(binary.BigEndian.Uint16(set))/4
			}
			set = set[2:]
		}
		if id < 256 || count == 0 || count > maxFlowFields {
			return false
		}
		t := flowTemplate{options: options}
		for range count {
			if len(set) < 4 {
				return false
			}
			f := flowField{id: int(binary.BigEndian.Uint16(set)), size: int(binary.BigEndian.Uint16(set[2:]))}
			set = set[4:]
			if ipfix && f.id&0x8000 != 0 {
				if len(set) < 4 {
					return false
				}
				f.id, f.enterprise = f.id&0x7fff, binary.BigEndian.Uint32(set)
				set = set[4:]
			}
			if f.size == 65535 && ipfix {
				t.size++
			} else {
				t.size += f.size
			}
			t.fields = append(t.fields, f)
		}
		if t.size == 0 {
			return false // it would fit any number of times
		}
		r.templates.Add(scope+" "+protocolNumber(id), t)
	}
	return true
}

// flowValues are the fields that are used.
type flowValues struct {
	source, dest                 netip.Addr
	sourcePort, destPort         int
	protocol, flags, answerFlags int
	bytes, answer                uint64
	hasAnswer, hasFlags          bool
	first, last                  time.Time
	upFirst, upLast              time.Duration // since the router started
	hasUp                        bool
	booted                       time.Time
	sampling                     uint64
}

// read takes one record off data.
func (t flowTemplate) read(data []byte) (v flowValues, rest []byte, ok bool) {
	for _, f := range t.fields {
		size := f.size
		if size == 65535 { // the length stands in front of the value
			if len(data) < 1 {
				return v, nil, false
			}
			size, data = int(data[0]), data[1:]
			if size == 255 {
				if len(data) < 2 {
					return v, nil, false
				}
				size, data = int(binary.BigEndian.Uint16(data)), data[2:]
			}
		}
		if len(data) < size {
			return v, nil, false
		}
		v.set(f, data[:size])
		data = data[size:]
	}
	return v, data, true
}

func (v *flowValues) set(f flowField, raw []byte) {
	number := uint64(0)
	if len(raw) <= 8 {
		for _, b := range raw {
			number = number<<8 | uint64(b)
		}
	}
	if f.enterprise == reverseEnterprise {
		switch f.id {
		case 1, 85:
			v.answer, v.hasAnswer = number, true
		case 6:
			v.answerFlags = int(number & 0xff)
		}
		return
	}
	if f.enterprise != 0 {
		return
	}
	address := func(to *netip.Addr) {
		if a, ok := netip.AddrFromSlice(raw); ok && !a.IsUnspecified() {
			*to = a.Unmap()
		}
	}
	switch f.id {
	case 1, 85:
		v.bytes = max(v.bytes, number)
	case 4:
		v.protocol = int(number & 0xff)
	case 6:
		v.flags, v.hasFlags = int(number&0xff), true
	case 7:
		v.sourcePort = int(number & 0xffff)
	case 11:
		v.destPort = int(number & 0xffff)
	case 8, 27:
		address(&v.source)
	case 12, 28:
		address(&v.dest)
	case 22:
		v.upFirst, v.hasUp = time.Duration(number&0xffffffff)*time.Millisecond, true
	case 21:
		v.upLast = time.Duration(number&0xffffffff) * time.Millisecond
	case 34, 50, 305, 306:
		if f.id != 305 || v.sampling == 0 { // 305 packets counted, 306 left out
			v.sampling = max(v.sampling, number)
		}
		if f.id == 306 && number > 0 {
			v.sampling = number + 1
		}
	case 150:
		v.first = time.Unix(int64(number&0xffffffff), 0)
	case 151:
		v.last = time.Unix(int64(number&0xffffffff), 0)
	case 152:
		v.first = time.UnixMilli(int64(number & (1<<48 - 1)))
	case 153:
		v.last = time.UnixMilli(int64(number & (1<<48 - 1)))
	case 160:
		v.booted = time.UnixMilli(int64(number & (1<<48 - 1)))
	}
}

func (v flowValues) half(booted time.Time) (halfFlow, bool) {
	if !v.source.IsValid() || !v.dest.IsValid() {
		return halfFlow{}, false
	}
	if !v.booted.IsZero() {
		booted = v.booted
	}
	if v.hasUp && !booted.IsZero() {
		v.first, v.last = booted.Add(v.upFirst), booted.Add(v.upLast)
	}
	h := halfFlow{start: v.first, end: v.last, bytes: int(min(v.bytes, 1<<50)), flags: -1, // #nosec G115 -- below the limit
		pair: sensorPair{source: v.source.String(), dest: v.dest.String(), sourcePort: v.sourcePort, destPort: v.destPort, protocol: protocolName(v.protocol)}}
	if v.hasFlags {
		h.flags = v.flags
	}
	if v.hasAnswer && v.answer > 0 {
		answer := h
		answer.pair, answer.bytes, answer.flags = h.pair.turned(), int(min(v.answer, 1<<50)), -1 // #nosec G115 -- below the limit
		if v.answerFlags != 0 {
			answer.flags = v.answerFlags
		}
		h.both = &answer
	}
	return h, true
}

// NetflowCollector listens for the records of routers.
type NetflowCollector struct {
	listen, tag string
	senders     []netip.Prefix
	conn        *net.UDPConn
	work        sync.WaitGroup
	cancel      context.CancelFunc
}

func NewNetflowCollector(listen string, senders []string, tag string) *NetflowCollector {
	c := &NetflowCollector{listen: listen, tag: cmp.Or(tag, "netflow")}
	for _, entry := range senders {
		if prefix, err := core.ParseAddressRange(entry); err == nil { // checked with the settings
			c.senders = append(c.senders, prefix)
		}
	}
	return c
}

func (c *NetflowCollector) Name() string { return "netflow:" + c.listen }

type flowPacket struct {
	from string
	data []byte
}

func (c *NetflowCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	address, err := net.ResolveUDPAddr("udp", c.listen)
	if err != nil {
		return err
	}
	if c.conn, err = net.ListenUDP("udp", address); err != nil {
		return err
	}
	_ = c.conn.SetReadBuffer(4 << 20) // best effort
	counters, _ := ctx.Value(fileCountersKey{}).(*fileCounters)
	witness, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	count := func(kind string) { counters.skip("netflow " + kind) }
	ctx, c.cancel = context.WithCancel(ctx)
	queue := make(chan flowPacket, flowQueue)
	c.work.Go(func() { c.receive(ctx, queue, count, witness, logger) })
	c.work.Go(func() {
		defer witness.stop()
		c.publish(queue, newNetflowReader(count), counters, witness, bus, logger)
	})
	logger.Info().Str("addr", c.listen).Int("senders", len(c.senders)).Msg("NetFlow listener started")
	return nil
}

func (c *NetflowCollector) receive(ctx context.Context, queue chan<- flowPacket, count func(string), witness *sourceWitness, logger zerolog.Logger) {
	defer close(queue)
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()
	buffer := make([]byte, 65535)
	told := false
	for {
		n, from, err := c.conn.ReadFromUDPAddrPort(buffer)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			witness.check(true, false, false)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		sender := from.Addr().Unmap().WithZone("")
		if !slices.ContainsFunc(c.senders, func(p netip.Prefix) bool { return p.Contains(sender) }) {
			count("other_sender")
			if !told {
				told = true
				logger.Warn().Str("sender", sender.String()).Msg("flow records from a computer that is not in senders are not read; more of them are only counted")
			}
			continue
		}
		if n > maxFlowPacket {
			count("too_large")
			continue
		}
		select {
		case queue <- flowPacket{sender.String(), slices.Clone(buffer[:n])}:
		default:
			count("dropped")
		}
	}
}

func (c *NetflowCollector) publish(queue <-chan flowPacket, reader *netflowReader, counters *fileCounters, witness *sourceWitness, bus *core.EventBus, logger zerolog.Logger) {
	send := func(events []*core.SecurityEvent) bool {
		ok := true
		for _, event := range events {
			ok = publishCollectedEvent(bus, flowEvent(event, "netflow", c.tag), logger) && ok
		}
		return ok
	}
	evidence := counters.start()
	defer evidence.stop()
	if evidence != nil {
		evidence.source = witness
	}
	tick := time.NewTicker(readerTTL / 3)
	defer tick.Stop()
	for {
		select {
		case packet, open := <-queue:
			if !open {
				send(reader.joiner.flush(time.Now().Add(time.Hour)))
				return
			}
			events, ok := reader.packet(packet.from, packet.data, time.Now())
			if !ok {
				reader.count("damaged")
			}
			ok = send(events) && ok
			evidence.line(ok)
		case now := <-tick.C:
			send(reader.joiner.flush(now))
			evidence.health(false)
		}
	}
}

func (c *NetflowCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	c.work.Wait()
	return nil
}

// flowEvent signs an event with its source.
func flowEvent(event *core.SecurityEvent, kind, tag string) *core.SecurityEvent {
	event.Source, event.ObservationOnly = "collector:"+tag, true
	event.Details["reported_by"] = kind
	return event
}
