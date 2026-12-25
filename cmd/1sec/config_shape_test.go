package main

import "testing"

func TestConfigShape(t *testing.T) {
	for yaml, ok := range map[string]bool{
		"":                       true,
		"server: {port: 8080}":   true,
		"server: {port: banana}": false,
		"server: {prot: 8080}":   false,
		"modules: {iot_shield: {enabled: false, settings: {any_name: 1}}}": true,
	} {
		if err := configShape([]byte(yaml)); (err == nil) != ok {
			t.Errorf("%q: %v", yaml, err)
		}
	}
}
