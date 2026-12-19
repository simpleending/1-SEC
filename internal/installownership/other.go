//go:build !linux

package installownership

func Supported() bool                          { return false }
func FreshInstall(scope, version string) error { return ErrUnsupported }
func RuntimeLease() (func(), error)            { return func() {}, nil }
func Uninstall(apply bool) (Plan, error)       { return Plan{}, ErrUnsupported }
