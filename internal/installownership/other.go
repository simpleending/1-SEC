//go:build !linux

package installownership

import "io"

func Supported() bool                          { return false }
func FreshInstall(scope, version string) error { return ErrUnsupported }
func Managed() bool                            { return false }
func RuntimeLease() (func(), error)            { return portableRuntimeLease() }
func Uninstall(apply bool) (Plan, error)       { return Plan{}, ErrUnsupported }

func UpgradeFromInstaller(string, string, func(string) error) error { return ErrUnsupported }
func CheckUpgrade(string) error                                     { return ErrUnsupported }
func Upgrade(string, string, io.Reader, func(string) error) error   { return ErrUnsupported }
