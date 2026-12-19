package installownership

import "errors"

var (
	ErrUnsupported = errors.New("this installation is not managed by the Linux 1-SEC installer; nothing was removed")
	ErrBusy        = errors.New("1-SEC is running or another maintenance operation holds the installation lock; nothing was removed")
)

// Plan describes the exact executable covered by the receipt. No service,
// credential, rule, configuration, or runtime state is an owned file here.
type Plan struct {
	Path    string
	Version string
	Removed bool
}
