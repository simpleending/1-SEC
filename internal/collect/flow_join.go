package collect

// Routers and clouds write one record for each direction of a connection, and
// one more record every few minutes while it stays open. flowJoiner puts the
// two directions together and tells a new connection from a continued one.

import (
	"cmp"
	"fmt"
	"strconv"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	flagACK        = 0x10
	waitingFlows   = 16384
	rememberedFlow = 65536
	flowMemory     = time.Hour
	lowestClient   = 32768 // computers take the port of a new connection from here up
)

// halfFlow is one direction of a connection.
type halfFlow struct {
	pair       sensorPair // as in the packets: source sent them
	start, end time.Time
	bytes      int
	flags      int  // all TCP flags together, or -1 when the record has none
	sampled    bool // only some packets were counted
	both       *halfFlow
}

type waitingFlow struct {
	half halfFlow
	at   time.Time
}

type seenFlow struct {
	at, start time.Time
	bytes     int
}

type flowJoiner struct {
	wait time.Duration
	// complete says that the source always writes both directions, so a missing
	// one means that nobody answered.
	complete bool

	mu      sync.Mutex
	waiting *lru.Cache[string, *waitingFlow]
	seen    *lru.Cache[string, seenFlow]
}

func newFlowJoiner(wait time.Duration, complete bool) *flowJoiner {
	j := &flowJoiner{wait: wait, complete: complete}
	j.waiting, _ = lru.New[string, *waitingFlow](waitingFlows)
	j.seen, _ = lru.New[string, seenFlow](rememberedFlow)
	return j
}

func flowKey(scope string, p sensorPair) string {
	return fmt.Sprintf("%s %s %d %s %d %s", scope, p.source, p.sourcePort, p.dest, p.destPort, p.protocol)
}

func (p sensorPair) turned() sensorPair {
	p.source, p.dest, p.sourcePort, p.destPort = p.dest, p.source, p.destPort, p.sourcePort
	return p
}

// add takes one record. Scope names who wrote it.
func (j *flowJoiner) add(scope string, h halfFlow, now time.Time) []*core.SecurityEvent {
	j.mu.Lock()
	defer j.mu.Unlock()
	if h.both != nil {
		return j.finish(h, h.both, now)
	}
	back := flowKey(scope, h.pair.turned())
	if w, ok := j.waiting.Peek(back); ok {
		j.waiting.Remove(back)
		return j.finish(w.half, &h, now)
	}
	key := flowKey(scope, h.pair)
	if w, ok := j.waiting.Peek(key); ok { // the next part of the same direction
		if !h.start.Equal(w.half.start) || h.bytes != w.half.bytes {
			w.half.bytes += h.bytes
			if h.flags >= 0 {
				w.half.flags = max(w.half.flags, 0) | h.flags
			}
			if h.end.After(w.half.end) {
				w.half.end = h.end
			}
		}
		return nil
	}
	var early []*core.SecurityEvent
	if j.waiting.Len() >= waitingFlows {
		if _, oldest, ok := j.waiting.RemoveOldest(); ok {
			early = j.finish(oldest.half, nil, now)
		}
	}
	j.waiting.Add(key, &waitingFlow{h, now})
	return early
}

// flush gives up on the other direction of everything that waited long enough.
func (j *flowJoiner) flush(now time.Time) (events []*core.SecurityEvent) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for {
		_, oldest, ok := j.waiting.GetOldest()
		if !ok || now.Sub(oldest.at) < j.wait {
			return events
		}
		j.waiting.RemoveOldest()
		events = append(events, j.finish(oldest.half, nil, now)...)
	}
}

// asks reports that the source of this direction began the connection.
func (h halfFlow) asks() bool { return h.flags > 0 && h.flags&flagSYN != 0 && h.flags&flagACK == 0 }

// toServer guesses the same from the ports.
func (p sensorPair) toServer() (yes, sure bool) {
	from, to := p.sourcePort, p.destPort
	switch {
	case to < 1024 && from >= 1024, to < lowestClient && from >= lowestClient:
		return true, true
	case from < 1024 && to >= 1024, from < lowestClient && to >= lowestClient:
		return false, true
	}
	return to <= from, false
}

// finish makes the event of one connection. b is the other direction, if known.
func (j *flowJoiner) finish(a halfFlow, b *halfFlow, now time.Time) []*core.SecurityEvent {
	first, sure := a.pair.toServer()
	switch {
	case a.asks():
		first = true
	case b != nil && b.asks():
		first = false
	case !sure && b != nil && !a.start.Equal(b.start):
		first = a.start.Before(b.start)
	}
	client, server := &a, b
	p := a.pair
	if !first {
		client, server, p = b, &a, p.turned()
	}
	sampled := a.sampled || b != nil && b.sampled

	state := ""
	if client != nil && !sampled {
		silent := server == nil || p.protocol == "tcp" && server.flags >= 0 && server.flags&flagSYN == 0
		switch {
		case p.protocol == "tcp" && client.asks() && silent,
			j.complete && server == nil && client.flags < 0 && p.destPort > 0 && p.destPort < lowestClient:
			state = "S0"
			if server != nil && server.flags&flagRST != 0 {
				state = "REJ"
			}
		}
	}

	start, end, total := a.start, a.end, a.bytes
	if b != nil {
		total += b.bytes
		if b.start.Before(start) {
			start = b.start
		}
		if b.end.After(end) {
			end = b.end
		}
	}
	continued := client != nil && client.flags >= 0 && client.flags&flagSYN == 0 && p.protocol == "tcp"
	if state == "" {
		key := flowKey("", p)
		if last, ok := j.seen.Peek(key); ok && now.Sub(last.at) < flowMemory {
			if last.bytes == total && last.start.Sub(start).Abs() < 2*time.Second {
				return nil // a second router, or the second network card, saw the same
			}
			continued = true
		}
		j.seen.Add(key, seenFlow{now, start, total})
	}

	known := client != nil && server != nil && !sampled
	sent, received := 0, 0
	if known {
		sent, received = client.bytes, server.bytes
	}
	event := p.connection(state, start, end.Sub(start), sent, received, known, "")
	if client != nil && server == nil && !sampled {
		event.Details["bytes_transferred"] = client.bytes
	}
	if continued {
		event.Type = "network_flow" // the part of a connection that is known already
		event.Summary = "part of " + event.Summary
	}
	return []*core.SecurityEvent{event}
}

// protocolName writes the number of an IP protocol as the other readers do.
func protocolName(number int) string {
	names := map[int]string{1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmp6", 132: "sctp"}
	return cmp.Or(names[number], strconv.Itoa(number))
}

func hasPorts(protocol string) bool {
	return protocol == "tcp" || protocol == "udp" || protocol == "sctp"
}
