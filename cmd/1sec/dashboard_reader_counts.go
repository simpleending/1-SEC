package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The full snapshot keeps the original one-line format. For a bounded
// frame, reserve one line and expand it only if every field will fit.
func layoutReaderCounts(width int, impaired, waiting, active, unconfirmed uint64) (string, []string) {
	const heading = "File readers"
	if width == 0 || width >= len("File readers   impaired 0   waiting 0   active 0   unconfirmed 0") {
		full := fmt.Sprintf("File readers   impaired %d   waiting %d   active %d   unconfirmed %d", impaired, waiting, active, unconfirmed)
		if width == 0 || len(full) <= width {
			return full, nil
		}
	}
	impairedText := "impaired " + strconv.FormatUint(impaired, 10)
	waitingText := "waiting " + strconv.FormatUint(waiting, 10)
	activeText := "active " + strconv.FormatUint(active, 10)
	unconfirmedText := "unconfirmed " + strconv.FormatUint(unconfirmed, 10)
	fields := []string{heading, impairedText, waitingText, activeText, unconfirmedText}
	if compact := strings.Join(fields, " "); len(compact) <= width {
		return compact, nil
	}

	// Even the longest label and a 20-digit value fit in 32 cells.
	rows := []string{heading}
	for _, field := range fields[1:] {
		n := len(rows) - 1
		if len(rows[n])+1+len(field) <= width {
			rows[n] += " " + field
		} else {
			rows = append(rows, field)
		}
	}

	// When height is limited, name both problems even if a count is too long.
	if impaired > 0 && unconfirmed > 0 {
		if both := "Readers " + impairedText + " " + unconfirmedText; len(both) <= width {
			return both, rows
		}
		return "Readers: impaired + unconfirmed", rows
	}
	primary := activeText
	switch {
	case impaired > 0:
		primary = impairedText
	case unconfirmed > 0:
		primary = unconfirmedText
	case waiting > 0:
		primary = waitingText
	}
	if one := "Readers " + primary + " + more"; len(one) <= width {
		return one, rows
	}
	label, _, _ := strings.Cut(primary, " ")
	return "Readers: " + label + " + more", rows
}
