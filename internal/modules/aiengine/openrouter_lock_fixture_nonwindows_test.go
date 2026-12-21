//go:build linux || darwin

package aiengine

import (
	"os"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func exampleRouterLockTicket(t *testing.T, a openRouterSmokeApproval) *os.Root {
	t.Helper()
	root, _ := exampleRouterTicket(t, a)
	return root
}

func routerFixtureDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeRouterFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := core.RestrictPrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
}
