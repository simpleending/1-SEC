package apifortress

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func startedWith(t *testing.T, folder string, settings map[string]any) (*Fortress, *[]*core.Alert) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = folder
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	alerts := &[]*core.Alert{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 10000)
	pipeline.AddHandler(func(a *core.Alert) { *alerts = append(*alerts, a) })
	f := New()
	if err := f.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Stop() })
	return f, alerts
}

func row(list core.APIRouteList, method, path string) *core.APIRoute {
	for i, r := range list.Routes {
		if r.Method == method && r.Path == path {
			return &list.Routes[i]
		}
	}
	return nil
}

func TestListOfRoutes(t *testing.T) {
	folder := t.TempDir()
	f, _ := startedWith(t, folder, lockedSettings(t))
	browser := map[string]any{"User-Agent": "curl/8"}
	signed := map[string]any{"Authorization": "REDACTED"}
	order := apiCall("POST", "/orders?coupon=SECRET1", 201, signed)
	order.Details["content_type"] = "application/json"
	order.Details["body"] = `{"card":"4111111111111111","items":[1],"note":"SECRET2"}`
	customer := apiCall("GET", "/customers/77", 200, signed)
	answer := core.NewSecurityEvent("gateway", "http_response", core.SeverityInfo, "answer")
	answer.Source = "gateway"
	answer.Details = map[string]any{"method": "GET", "path": "/customers/77", "status_code": 200, "response_body": `{"mail":"anna.secret3@shop.example","card":"4929 1177 3321 5562"}`}
	for _, e := range []*core.SecurityEvent{
		apiCall("GET", "/invoices/1", 200, signed), apiCall("GET", "/invoices/2", 200, browser), apiCall("GET", "/invoices/3", 500, signed),
		order, customer, answer,
		apiCall("GET", "/reset/Zk3vTq8LmPx92hRtYwAb", 200, browser),
		apiCall("GET", "/users/anna.secret4@shop.example/mails", 200, browser),
		apiCall("GET", "/not-there", 404, browser), apiCall("GET", "/app.js", 200, browser), apiCall("GET", "/static/a.png?v=3", 200, browser),
		apiCall("GET", "/no-status", 0, browser), apiCall("GET", "/%zz", 200, browser),
	} {
		_ = f.HandleEvent(e)
	}
	list := f.APIRoutes()
	if r := row(list, "GET", "/invoices/{id}"); r == nil || r.Group != "declared" || r.Calls != 3 || r.Errors != 1 || r.SignIn != "mixed" {
		t.Errorf("declared: %+v", r)
	}
	if r := row(list, "POST", "/orders"); r == nil || r.Group != "not declared" || r.SignIn != "always" ||
		strings.Join(r.Parameters, " ") != "coupon" || strings.Join(r.Fields, " ") != "card items note" {
		t.Errorf("not declared: %+v", r)
	}
	if r := row(list, "GET", "/customers/{id}"); r == nil || strings.Join(r.PersonalData, ", ") != "card numbers, mail addresses" {
		t.Errorf("personal data: %+v", r)
	}
	if r := row(list, "DELETE", "/invoices/{id}"); r == nil || r.Group != "declared, never used" || r.Calls != 0 {
		t.Errorf("never used: %+v", r)
	}
	if row(list, "GET", "/reset/{id}") == nil || row(list, "GET", "/users/{id}/mails") == nil {
		t.Errorf("a key or a mail address in the address must not be kept: %+v", list.Routes)
	}
	for _, r := range list.Routes {
		if strings.Contains(r.Path, "not-there") || strings.Contains(r.Path, "static") || strings.Contains(r.Path, ".js") || strings.Contains(r.Path, "no-status") {
			t.Errorf("%s is no route", r.Path)
		}
	}
	_ = f.Stop()
	data, err := os.ReadFile(filepath.Join(folder, "api-routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "secret", "41111111", "4929 1177", "49291177", "Zk3v"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the file holds the value %s", secret)
		}
	}

	// After a restart the list is there, and a known route is no news.
	again, alerts := startedWith(t, folder, lockedSettings(t))
	if r := row(again.APIRoutes(), "POST", "/orders"); r == nil || r.Calls != 1 || len(r.Fields) != 3 {
		t.Errorf("after a restart: %+v", r)
	}
	again.apiRegistry.learningStart = time.Now().Add(-2 * time.Hour)
	_ = again.HandleEvent(apiCall("POST", "/orders", 201, signed))
	_ = again.HandleEvent(apiCall("DELETE", "/invoices/9", 204, signed)) // declared
	_ = again.HandleEvent(apiCall("GET", "/wp-old.php", 404, signed))    // nothing is there
	if got := ofType(*alerts, "shadow_api"); len(got) != 0 {
		t.Errorf("no news: %s", got[0].Description)
	}
	_ = again.HandleEvent(apiCall("GET", "/debug/vars", 200, signed))
	if got := ofType(*alerts, "shadow_api"); len(got) != 1 {
		t.Errorf("a new route: %d alerts", len(got))
	}
}

func TestListOfRoutesStaysSmall(t *testing.T) {
	folder := t.TempDir()
	f, _ := startedWith(t, folder, nil)
	for range 30 {
		_ = f.HandleEvent(apiCall("GET", "/shop/cart", 200, nil))
	}
	for i := range 300 {
		_ = f.HandleEvent(apiCall("GET", fmt.Sprintf("/shop/%s", strings.Repeat("x", i%40+1)+string(rune('a'+i%26))), 200, nil))
	}
	list := f.APIRoutes()
	if len(list.Routes) > 52 || row(list, "GET", "/shop/{name}") == nil || row(list, "GET", "/shop/cart") == nil {
		t.Errorf("%d routes", len(list.Routes))
	}
	many := make([]string, 0, 300)
	for i := range 300 {
		many = append(many, fmt.Sprintf("f%d=1", i))
	}
	_ = f.HandleEvent(apiCall("GET", "/search?"+strings.Join(many, "&")+"&<b>=1&"+strings.Repeat("y", 200)+"=1", 200, nil))
	if r := row(f.APIRoutes(), "GET", "/search"); r == nil || len(r.Parameters) != maxRouteNames {
		t.Errorf("names: %+v", r)
	}
	inv := f.inventory
	for i := range maxRoutes + 500 {
		inv.record(routeUse{method: "GET", path: fmt.Sprintf("/%s/%s/%s", word(i/400), word(i%400/20), word(i%20)), status: 200})
	}
	if list = f.APIRoutes(); len(list.Routes) > maxRoutes || !list.Full {
		t.Errorf("%d routes, full %v", len(list.Routes), list.Full)
	}
}

// word makes names without numbers, which would count as record numbers.
func word(i int) string {
	return strings.Map(func(r rune) rune { return r - '0' + 'a' }, fmt.Sprintf("%05d", i))
}

func TestDamagedListOfRoutes(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "api-routes.json")
	for _, text := range []string{"{", `{"version":9}`, `{"version":1,"routes":[{"method":"GET","path":"/a\u001b[31m"},{"method":"<b>","path":"/x"},null]}`} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		f, _ := startedWith(t, folder, nil)
		if list := f.APIRoutes(); len(list.Routes) != 0 {
			t.Errorf("%s: %+v", text, list.Routes)
		}
		_ = f.HandleEvent(apiCall("GET", "/b", 200, nil))
		_ = f.Stop()
		var saved struct{ Routes []any }
		if data, _ := os.ReadFile(path); json.Unmarshal(data, &saved) != nil || len(saved.Routes) != 1 {
			t.Errorf("%s: not written anew", text)
		}
	}
}
