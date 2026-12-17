//go:build !windows && !linux && !darwin

package core

import (
	"errors"
	"os"
)

func openPrivateFleetRetireLeaf(*os.Root, string) (*os.File, error) {
	return nil, errors.New("private Fleet retirement storage unsupported")
}

func privateFleetRetireOwner(*os.File, os.FileInfo, bool) bool { return false }
