//go:build !linux || (!amd64 && !arm64)

package runtime

import "context"

func watchKernelCalls(_ context.Context, l callListener) {
	l.status("unavailable", "not_supported_here", 0)
}

func (w *Watcher) watchHidden(_ context.Context, _ *processSensor, set func(func(*HiddenProgramStatus))) {
	set(func(h *HiddenProgramStatus) { h.State, h.Reason = "unavailable", "not_supported_here" })
}
