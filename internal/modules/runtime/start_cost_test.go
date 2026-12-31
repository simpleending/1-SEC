package runtime

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Every program that starts on a Linux host passes these checks.
func BenchmarkProgramStart(b *testing.B) {
	for name, line := range map[string]string{
		"short":    "cat /etc/hostname",
		"compiler": "/usr/lib/gcc/x86_64-linux-gnu/13/cc1 " + strings.Repeat("-I/usr/include/some/path -DNAME=value ", 40),
	} {
		b.Run(name, func(b *testing.B) {
			w := &Watcher{pipeline: makeCapturingPipeline().pipeline, procMon: NewProcessMonitor()}
			for b.Loop() {
				event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "")
				event.Source = processMonitorSource
				event.Details["process_name"], event.Details["parent_process"], event.Details["command_line"] = "cat", "bash", line
				_ = w.HandleEvent(event)
			}
		})
	}
}
