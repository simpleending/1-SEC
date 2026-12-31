//go:build !linux

package runtime

import "context"

func watchSensitiveFiles(_ context.Context, g *fileGuard) { g.set("unavailable", 0) }
