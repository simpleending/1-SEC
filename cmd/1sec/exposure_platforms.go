package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ExpectedSeen is an observation, not the overall result for the asset.
// Other rows still participate in the version and freshness checks.
type rolloutPlatform struct {
	Arch         string `json:"arch"`
	Train        string `json:"release_train,omitempty"`
	ExpectedSeen bool   `json:"expected_seen"`
}

type rolloutPlatformKey struct {
	asset       int
	arch, train string
}

// Index only the requested pairs. The list on each asset keeps roster order.
type rolloutPlatformIndex map[rolloutPlatformKey]int

// The roster has already been checked as one complete JSON document.
// Decode the supplied lists in roster order with one streaming decoder.
// This bounds allocations for large lists without a new decoder per asset.
func readPlatformPlans(assets []rolloutAsset, plans []io.Reader) (rolloutPlatformIndex, error) {
	if len(plans) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(io.MultiReader(plans...))
	dec.DisallowUnknownFields()
	index := make(rolloutPlatformIndex, len(plans))
	for n := range assets {
		if assets[n].RequiredPlatforms == nil {
			continue
		}
		if err := index.read(n, dec, &assets[n]); err != nil {
			return nil, fmt.Errorf("asset at position %d: %w", n+1, err)
		}
	}
	return index, nil
}

func (index rolloutPlatformIndex) read(n int, dec *json.Decoder, asset *rolloutAsset) error {
	if token, err := dec.Token(); err != nil || token != json.Delim('[') || !dec.More() {
		return errors.New("required_platforms must be a nonempty list")
	}
	// An architecture may have multiple specific trains or one unrestricted
	// entry. Allowing both would let one observation stand for two entries.
	hasTrain := make(map[string]bool)
	var entry struct {
		Arch  string
		Train json.RawMessage `json:"release_train"`
	}
	for dec.More() {
		if len(index) == versionPageLimit*versionRowLimit {
			return fmt.Errorf("at most %d required platforms across the roster", versionPageLimit*versionRowLimit)
		}
		entry.Arch, entry.Train = "", nil
		pos := len(asset.RequiredPlatforms) + 1
		if dec.Decode(&entry) != nil || !versionText(entry.Arch) {
			return fmt.Errorf("invalid required platform at position %d", pos)
		}
		var train string
		if entry.Train != nil && (json.Unmarshal(entry.Train, &train) != nil || !versionText(train)) {
			return fmt.Errorf("invalid release_train at platform position %d", pos)
		}
		key := rolloutPlatformKey{n, entry.Arch, train}
		if _, ok := index[key]; ok {
			return fmt.Errorf("duplicate required platform at position %d", pos)
		}
		if specific, ok := hasTrain[entry.Arch]; ok && specific != (train != "") {
			return fmt.Errorf("overlapping release train requirements at position %d", pos)
		}
		hasTrain[entry.Arch] = train != ""
		index[key] = len(asset.RequiredPlatforms)
		asset.RequiredPlatforms = append(asset.RequiredPlatforms, rolloutPlatform{Arch: entry.Arch, Train: train})
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return errors.New("invalid required_platforms list")
	}
	return nil
}

// Called only for timely observations at the requested version.
func (index rolloutPlatformIndex) record(n int, m versionMatch, a *rolloutAsset) {
	key := rolloutPlatformKey{n, m.Arch, m.Train}
	i, ok := index[key]
	if !ok && m.Train != "" {
		key.train = ""
		i, ok = index[key]
	}
	if ok {
		a.RequiredPlatforms[i].ExpectedSeen = true
	}
}

func (a *rolloutAsset) platformsCovered() bool {
	for _, p := range a.RequiredPlatforms {
		if !p.ExpectedSeen {
			return false
		}
	}
	return true
}
