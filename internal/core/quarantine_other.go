//go:build !windows

package core

import "os"

func prepareQuarantine(dir string) error { return os.MkdirAll(dir, 0700) }
