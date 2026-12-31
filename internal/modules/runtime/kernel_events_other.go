//go:build !linux

package runtime

import "errors"

func openKernelFeed() (kernelFeed, error) {
	return nil, errors.New("kernel process events require Linux")
}

func listenFirst() func() { return func() {} }
