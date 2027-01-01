//go:build !windows

package restore

import "context"

var shadowCopies func(ctx context.Context, folder string) ([]Copy, error)
