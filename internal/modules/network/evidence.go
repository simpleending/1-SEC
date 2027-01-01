package network

// Evidence implements core.EvidenceReporter.
func (g *Guardian) Evidence() map[string]any {
	return map[string]any{"threat_intelligence": g.ThreatIntelStatus(), "segment_coverage": g.SegmentCoverageStatus(), "firewall_logs": g.FirewallLogStatus(), "countries": g.geoFence.status()}
}
