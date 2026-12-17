//go:build !windows && !linux && !darwin

package aiengine

import (
	"errors"
	"os"
)

func privateOpenRouterTicket(*os.File, os.FileInfo) bool { return false }
func privateOpenRouterRoot(*os.File, os.FileInfo) bool   { return false }

func openOpenRouterLocalGrant(*os.Root, string) (*os.File, error) {
	return nil, errors.New("local smoke approvals are unsupported on this platform")
}

func lockOpenRouterTicket(*os.File, int64) (func(), error) {
	return nil, errors.New("durable smoke tickets are unsupported on this platform")
}
