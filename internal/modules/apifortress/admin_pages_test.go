package apifortress

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Somebody signed in from another address, so sign-ins are reported here.
func adminVisit(t *testing.T, ip, method, path string) (core.Severity, bool) {
	t.Helper()
	in := core.NewSecurityEvent("auth", "login_success", core.SeverityInfo, "signed in")
	in.SourceIP = "198.51.100.4"
	e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
	e.SourceIP = ip
	e.Details["method"], e.Details["path"], e.Details["status_code"] = method, path, 200
	got := ofType(sendAll(t, nil, in, e), "auth_bypass_stateful")
	if len(got) == 0 {
		return 0, false
	}
	return got[0].Severity, true
}

func TestAdminPagesBehindHarmlessNames(t *testing.T) {
	const away = "93.184.20.9"
	for _, c := range []struct{ ip, method, path, want string }{
		// Changing the password of somebody else is work of an administrator.
		{away, "POST", "/admin/users/reset-password", "CRITICAL"},
		{away, "POST", "/admin/api/users/reset_password", "CRITICAL"},
		{away, "POST", "/admin/users/password/reset", "CRITICAL"},
		{away, "PUT", "/admin/accounts/reset-password", "CRITICAL"},
		{away, "POST", "/admin/v1/users/password/reset/", "CRITICAL"},
		// The server opens the page in front and ignores the rest.
		{away, "GET", "/admin/users.php/static/a.css", "CRITICAL"},
		{away, "GET", "/admin.php/static/a.css", "CRITICAL"},
		{away, "GET", "/admin/users/css/a.css", "CRITICAL"},
		{away, "GET", "/admin/users/7/css/a.css", "CRITICAL"},
		{away, "GET", "/admin/plugins/users/css/a.css", "CRITICAL"},
		{away, "GET", "/admin/export/img/x.js", "CRITICAL"},
		{away, "GET", "/admin/export/img/x.png", "CRITICAL"},
		{away, "GET", "/admin/users.php/a.png", "CRITICAL"},
		{away, "GET", "/admin/app.json.js", "CRITICAL"},
		{away, "GET", "/admin/index.php.css", "CRITICAL"},
		{away, "GET", "/admin/pricing/css/a.css", "MEDIUM"}, // a name that says nothing
		{away, "GET", "/admin/photos/7.jpg", "LOW"},
		// Nobody knows who it was.
		{"", "GET", "/admin/users", "LOW"},
		{"", "POST", "/admin/users", "MEDIUM"},
		{"", "PUT", "/admin/users/7", "MEDIUM"},
		{"", "PATCH", "/admin/users/7", "MEDIUM"},
		{"", "DELETE", "/admin/users/7", "MEDIUM"},
		// Everybody may do these.
		{away, "POST", "/admin/reset-password", ""},
		{away, "POST", "/admin/auth/reset-password", ""},
		{away, "POST", "/admin/forgot-password", ""},
		{away, "GET", "/admin/users/password/new", ""},
		{away, "GET", "/admin/users/reset-password", ""},
		{away, "POST", "/admin/users/sign_in", ""},
		{away, "POST", "/admin/api/auth/login", ""},
		{away, "GET", "/admin/static/app.css", ""},
		{away, "GET", "/static/admin/css/base.css", ""},
		{away, "GET", "/admin/_next/static/chunks/main-1a2b3c.js", ""},
		{away, "GET", "/admin/plugins/jquery/js/jquery.min.js", ""},
		{away, "GET", "/admin/themes/dark/css/app.css", ""},
		{away, "GET", "/admin/assets/users/list.js", ""},
		{away, "GET", "/admin/users.3f2a91bc.js", ""}, // one part of a program, loaded before the sign-in
		{away, "GET", "/admin/main.js.map", ""},
	} {
		severity, found := adminVisit(t, c.ip, c.method, c.path)
		got := ""
		if found {
			got = severity.String()
		}
		if got != c.want {
			t.Errorf("%s %s from %q: %q, want %q", c.method, c.path, c.ip, got, c.want)
		}
	}
}
