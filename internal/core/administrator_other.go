//go:build !windows

package core

import "os"

func runsAsAdministrator() bool { return os.Geteuid() == 0 }

// The file already belongs to root and only root can read it.
func restrictToAdministrators(string) error { return nil }
