//go:build !windows

package collect

import (
	"context"
	"errors"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

var errWindowsOnly = errors.New("windows_signins reads the Security log of Windows and works only there")

// WindowsSignInsProblem says why the Security log cannot be read, or returns nil.
func WindowsSignInsProblem() error { return errWindowsOnly }

func (c *WindowsSignInCollector) Start(context.Context, *core.EventBus, zerolog.Logger) error {
	return errWindowsOnly
}
