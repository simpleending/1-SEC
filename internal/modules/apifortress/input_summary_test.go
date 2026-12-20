package apifortress

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceRoutePartition(t *testing.T) {
	route := func(tenant, id string) responseEndpoint {
		e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "catalog")
		e.RequestID = id
		e.Details["tenant_id"] = tenant
		r, ok := responseRoute(e, "GET", "/catalog")
		if !ok {
			t.Fatal("missing route")
		}
		return r
	}
	if route("east", "1") == route("west", "1") || route("east", "2") != route("east", "3") {
		t.Fatal("route not scoped to tenant")
	}
}
