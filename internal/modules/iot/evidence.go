package iot

// Evidence implements core.EvidenceReporter.
func (s *Shield) Evidence() map[string]any {
	return map[string]any{"device_inventory": s.DeviceInventoryStatus(), "device_list": s.DeviceListStatus(), "setpoint_limits": s.SetpointLimitStatus()}
}
