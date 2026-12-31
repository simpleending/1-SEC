package runtime

import (
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const maxShownCommandBytes = 2048 // alerts print at most 200

// shownCommandLine is the text an alert may contain. Checks always run on the
// full command line, so hiding a value can never hide an attack.
func shownCommandLine(event *core.SecurityEvent, line string) string {
	if event.Source != processMonitorSource && event.Type != "external_finding" && getStringDetail(event, "reported_by") == "" {
		return line
	}
	if len(line) > maxShownCommandBytes {
		line = line[:maxShownCommandBytes]
		// A value cut in half may no longer look like a secret, so drop it.
		line = line[:strings.LastIndexAny(line, " \t\r\n")+1] + "..."
	}
	return cleanProcessText(core.RedactCommandLine(line), maxCommandLineBytes)
}
