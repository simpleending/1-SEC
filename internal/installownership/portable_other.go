//go:build !linux && !windows && !darwin

package installownership

import "io"

func Portable() bool                        { return false }
func portableRuntimeLease() (func(), error) { return func() {}, nil }

type PortableUpdate struct{ Backup string }

func BeginPortable() (*PortableUpdate, error)                     { return nil, ErrUnsupported }
func (*PortableUpdate) Close() error                              { return nil }
func (*PortableUpdate) VerifyCurrent(io.Reader) error             { return ErrUnsupported }
func (*PortableUpdate) Apply(io.Reader, func(string) error) error { return ErrUnsupported }
