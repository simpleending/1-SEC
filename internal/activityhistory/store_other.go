//go:build !linux

package activityhistory

import "errors"

func withStore(string, func([]byte) ([]byte, error)) error {
	return errors.New("private activity history storage is supported on Linux only")
}
