//go:build !linux || (!amd64 && !arm64)

package runtime

import "context"

func watchKernelCalls(_ context.Context, l callListener) {
	l.status("unavailable", "not_supported_here", 0)
}
