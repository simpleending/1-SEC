package api

import (
	"github.com/1sec-project/1sec/internal/exposure"
	"testing"
)

func TestExposureNamedRoleBoundaries(t *testing.T) {
	s := operatorServer(t)
	s.engine.Config.Operators.RequireNamed = true
	cfg := exposure.Config{Enabled: true, Tenant: "fixture-team", Assets: []exposure.AssetConfig{{ID: "node", Kind: "host"}}}
	m, e := exposure.Open(cfg, t.TempDir(), exposure.Options{})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s.engine.Exposure = m
	viewer := operatorKey(t, s, "fixture-viewer", "viewer")
	admin := operatorKey(t, s, "fixture-admin", "administrator")
	for _, c := range []struct {
		key, method, path string
		want              int
	}{{viewer, "GET", exposurePath, 200}, {viewer, "POST", exposurePath + "/inventory", 403}, {viewer, "POST", exposurePath + "/decisions", 403}, {admin, "POST", exposurePath + "/inventory", 400}, {"test-key", "GET", exposurePath, 403}} {
		r := operatorRequest(s, c.method, c.path, c.key, "{}")
		if r.Code != c.want {
			t.Fatalf("%s %s: %d expected %d: %s", c.method, c.path, r.Code, c.want, r.Body.String())
		}
	}
}
