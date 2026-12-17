//go:build linux || darwin

package aiengine

import (
	"os"
	"testing"
)

func exampleRouterLockTicket(t *testing.T, a openRouterSmokeApproval) *os.Root {
	t.Helper()
	root, _ := exampleRouterTicket(t, a)
	return root
}
