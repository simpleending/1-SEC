package activityhistory

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

type projectionScope uint8

const (
	envelopeScope projectionScope = iota
	activityScope
	groupScope
)

// Check only fields that the existing typed projection recognizes. Unknown
// fields intentionally remain opaque, including objects nested inside them.
// The standard JSON decoder supplies syntax checking and decoded key names;
// EqualFold matches its case-insensitive field-name fallback. Do not archive
// skipped values or surface them in validation errors.
func uniqueProjectedKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := uniqueObject(dec, envelopeScope); err != nil {
		return errInvalid
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errInvalid
	}
	return nil
}

// Decoder validates each skipped JSON value before supplying its bytes. Do
// not copy or retain those bytes just to check the enclosing field names.
type ignoredJSON struct{}

func (*ignoredJSON) UnmarshalJSON([]byte) error { return nil }

func uniqueObject(dec *json.Decoder, scope projectionScope) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return errInvalid
	}
	var names []string
	switch scope {
	case envelopeScope:
		names = []string{"status", "activity"}
	case activityScope:
		names = []string{"retained", "retained_relationship_conflicts", "total_groups", "groups"}
	case groupScope:
		names = []string{"relationship", "provenance", "samples", "kinds", "first_receipt", "last_receipt"}
	default:
		return errInvalid
	}
	var seen uint8
	var ignored ignoredJSON
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return errInvalid
		}
		field := -1
		for i, name := range names {
			if strings.EqualFold(key, name) {
				field = i
				break
			}
		}
		if field >= 0 {
			bit := uint8(1) << field
			if seen&bit != 0 {
				return errInvalid
			}
			seen |= bit
		}
		switch {
		case scope == envelopeScope && field == 1:
			if err := uniqueObject(dec, activityScope); err != nil {
				return errInvalid
			}
		case scope == activityScope && field == 3:
			if err := uniqueGroups(dec); err != nil {
				return errInvalid
			}
		default:
			if err := dec.Decode(&ignored); err != nil {
				return errInvalid
			}
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return errInvalid
	}
	return nil
}

func uniqueGroups(dec *json.Decoder) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('[') {
		return errInvalid
	}
	for n := 0; dec.More(); n++ {
		if n == 32 || uniqueObject(dec, groupScope) != nil {
			return errInvalid
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim(']') {
		return errInvalid
	}
	return nil
}
