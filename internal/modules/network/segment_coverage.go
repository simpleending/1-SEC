package network

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxSegments  = 256
	coverageNote = "Covers only the declared segments. Seen means at least one flow or DNS event named a source address in the segment; it does not mean all traffic there is visible."
)

type segment struct {
	name              string
	prefix            netip.Prefix
	lastFlow, lastDNS time.Time
}

type segmentCoverage struct {
	mu         sync.Mutex
	segments   []segment
	staleAfter time.Duration
	since      time.Time
	outside    int64
}

// SegmentStatus is what one declared segment has produced since start.
type SegmentStatus struct {
	Name     string
	CIDR     string
	State    string // seen, not_seen or stale
	LastFlow time.Time
	LastDNS  time.Time
}

// SegmentCoverageStatus is empty when no segments are declared.
type SegmentCoverageStatus struct {
	Enabled       bool
	Since         time.Time
	StaleAfter    time.Duration
	Seen          int
	NotSeen       int
	Stale         int
	OutsideEvents int64 // flow or DNS events whose source is in no declared segment
	Segments      []SegmentStatus
	Note          string
}

func newSegmentCoverage(settings map[string]interface{}) (*segmentCoverage, error) {
	block, err := settingsBlock(settings, "segment_coverage", "segments", "stale_after_minutes")
	if block == nil || err != nil {
		return nil, err
	}
	minutes, err := wholeSetting(block, "segment_coverage", "stale_after_minutes", 60, 1, 525600)
	if err != nil {
		return nil, err
	}
	list, ok := block["segments"].([]interface{})
	if !ok || len(list) == 0 || len(list) > maxSegments {
		return nil, fmt.Errorf("segment_coverage.segments must list 1 to %d segments", maxSegments)
	}
	c := &segmentCoverage{staleAfter: time.Duration(minutes) * time.Minute, since: time.Now()}
	names, ranges := map[string]bool{}, map[netip.Prefix]bool{}
	for _, raw := range list {
		entry, ok := raw.(map[string]interface{})
		if !ok || len(entry) != 2 {
			return nil, errors.New("each segment_coverage segment needs exactly a name and a cidr")
		}
		name, _ := entry["name"].(string)
		cidr, _ := entry["cidr"].(string)
		if name = strings.TrimSpace(name); name == "" || len(name) > 128 || names[name] {
			return nil, errors.New("segment_coverage names must be unique text of 1 to 128 bytes")
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() || ranges[prefix] {
			return nil, fmt.Errorf("segment_coverage segment %q needs a unique network address in CIDR form", name)
		}
		names[name], ranges[prefix] = true, true
		c.segments = append(c.segments, segment{name: name, prefix: prefix})
	}
	return c, nil
}

func (c *segmentCoverage) record(event *core.SecurityEvent) {
	if c == nil {
		return
	}
	dns := false
	switch event.Type {
	case "network_connection", "connection_established", "network_flow", "iot_network":
	case "dns_query", "dns_response":
		dns = true
	default:
		return
	}
	// Only the source counts: a destination address shows that a segment was
	// contacted, not that anything there is being observed.
	addr, ok := parseEventAddr(event.SourceIP)
	if !ok {
		return
	}
	// Replayed history must not look current, nor a wrong clock push past now.
	at := time.Now()
	if !event.Timestamp.IsZero() && event.Timestamp.Before(at) {
		at = event.Timestamp
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	inside := false
	for i := range c.segments {
		s := &c.segments[i]
		if !s.prefix.Contains(addr) {
			continue
		}
		inside = true
		last := &s.lastFlow
		if dns {
			last = &s.lastDNS
		}
		if at.After(*last) {
			*last = at
		}
	}
	if !inside {
		c.outside++
	}
}

func (g *Guardian) SegmentCoverageStatus() SegmentCoverageStatus {
	if g.segments == nil {
		return SegmentCoverageStatus{}
	}
	return g.segments.status(time.Now())
}

func (c *segmentCoverage) status(now time.Time) SegmentCoverageStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := SegmentCoverageStatus{Enabled: true, Since: c.since, StaleAfter: c.staleAfter, OutsideEvents: c.outside, Note: coverageNote}
	for _, s := range c.segments {
		row := SegmentStatus{Name: s.name, CIDR: s.prefix.String(), LastFlow: s.lastFlow, LastDNS: s.lastDNS}
		last := s.lastFlow
		if s.lastDNS.After(last) {
			last = s.lastDNS
		}
		switch {
		case last.IsZero():
			row.State = "not_seen"
			out.NotSeen++
		case now.Sub(last) > c.staleAfter:
			row.State = "stale"
			out.Stale++
		default:
			row.State = "seen"
			out.Seen++
		}
		out.Segments = append(out.Segments, row)
	}
	return out
}
