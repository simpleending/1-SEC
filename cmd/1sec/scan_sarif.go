package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// scanResult is one line of a folder scan in the SARIF form, which code hosts
// show beside the file.
type scanResult struct {
	rule, title, help string // help is an https address or ""
	severity          string // critical, high, medium, low or unknown
	message           string
	file              string
	line              int
	fingerprint       string
}

func (r scanResult) level() string {
	switch r.severity {
	case "critical", "high", "unknown":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

// scanSARIF writes results with their rules and places. Anything that was not
// checked goes along as a notice of the tool.
func scanSARIF(w io.Writer, results []scanResult, unchecked []string) error {
	type text struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID         string         `json:"id"`
		Short      text           `json:"shortDescription"`
		Help       string         `json:"helpUri,omitempty"`
		Properties map[string]any `json:"properties,omitempty"`
	}
	// GitHub orders alerts by this number.
	score := map[string]string{"critical": "9.5", "high": "8.0", "unknown": "7.0", "medium": "5.5", "low": "2.0"}
	rules, place := []rule{}, map[string]int{}
	list := []map[string]any{}
	for _, r := range results {
		at, known := place[r.rule]
		if !known {
			at = len(rules)
			place[r.rule] = at
			item := rule{ID: r.rule, Short: text{oneLine(r.title)}, Help: r.help, Properties: map[string]any{"tags": []string{"security"}}}
			if s := score[r.severity]; s != "" {
				item.Properties["security-severity"] = s
			}
			rules = append(rules, item)
		}
		result := map[string]any{"ruleId": r.rule, "ruleIndex": at, "level": r.level(), "message": text{oneLine(r.message)}}
		if r.file != "" {
			result["locations"] = []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": (&url.URL{Path: strings.ReplaceAll(r.file, "\\", "/")}).String()},
				"region":           map[string]int{"startLine": max(r.line, 1)},
			}}}
		}
		if r.fingerprint != "" {
			result["partialFingerprints"] = map[string]string{"onesec/v1": r.fingerprint}
		}
		list = append(list, result)
	}
	notices := []any{}
	for _, u := range unchecked {
		notices = append(notices, map[string]any{"level": "warning", "message": text{"not checked: " + oneLine(u)}})
	}
	data, err := json.MarshalIndent(map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":        map[string]any{"driver": map[string]any{"name": "1sec", "version": version, "rules": rules}},
			"results":     list,
			"invocations": []any{map[string]any{"executionSuccessful": true, "toolExecutionNotifications": notices}},
		}},
	}, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}
