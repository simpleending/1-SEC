//go:build !linux && !windows && !darwin

package runtime

import "errors"

const usbSupported = false

func listRemovableStorage() ([]storageDevice, error) {
	return nil, errors.New("not available on this system")
}
