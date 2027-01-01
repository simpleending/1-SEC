package iot

import "errors"

// ownSettings are what the owner says about the network in the settings.
type ownSettings struct {
	seen               *deviceWatch
	zones              *zoneMap
	allowed, forbidden []flowRule
	limits             *limitBook
	makers             makerNames
}

func readOwnSettings(settings map[string]any) (own ownSettings, err error) {
	if own.zones, err = loadZones(settings); err != nil {
		return own, err
	}
	if own.allowed, err = loadFlows(settings, "allowed_flows", own.zones); err != nil {
		return own, err
	}
	if own.forbidden, err = loadFlows(settings, "forbidden_flows", own.zones); err != nil {
		return own, err
	}
	if own.limits, err = loadLimits(settings); err != nil {
		return own, err
	}
	if own.makers, err = loadMakers(settings); err != nil {
		return own, err
	}
	own.seen, err = loadDeviceWatch(settings)
	return own, err
}

// ValidateSettings checks the settings without starting anything.
func ValidateSettings(settings map[string]any) error {
	if _, err := readOwnSettings(settings); err != nil {
		return errors.New("modules.iot_shield.settings: " + err.Error())
	}
	return nil
}
