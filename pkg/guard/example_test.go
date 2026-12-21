package guard_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/1sec-project/1sec/pkg/guard"
)

// A local simulation of a fixed route. Replace the fixture callback with
// trusted authentication, current revocation and peer checks in the gateway.
func ExampleGuard_Protect() {
	active := true
	verify := func(r *http.Request) (guard.Identity, error) {
		if !active {
			return guard.Identity{}, errors.New("session inactive")
		}
		return guard.Identity{Operator: "team/reporting-job", SourceIP: "192.0.2.8"}, nil
	}
	g, err := guard.New([]string{"192.0.2.8"}, []guard.Grant{{
		Operator: "team/reporting-job", Target: "team/catalog", Action: "read",
		Expires: time.Now().Add(15 * time.Minute), PerMinute: 6,
	}}, verify)
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	read := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("GET /team/catalog", g.Protect(http.MethodGet, "team/catalog", "read", read))
	for _, enabled := range []bool{true, false} {
		active = enabled
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/team/catalog", nil))
		fmt.Println(w.Code)
	}
	// Output:
	// 204
	// 403
}
