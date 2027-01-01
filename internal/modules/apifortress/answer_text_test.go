package apifortress

import (
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func answerAlerts(t *testing.T, settings map[string]any, path string, status int, bodies ...string) []string {
	t.Helper()
	f, alerts := startedWith(t, t.TempDir(), settings)
	for _, body := range bodies {
		e := core.NewSecurityEvent("web", "http_response", core.SeverityInfo, "answer")
		e.SourceIP, e.Details = "93.184.20.9", map[string]any{"method": "GET", "path": path, "status_code": status, "response_body": body}
		_ = f.HandleEvent(e)
	}
	var out []string
	for _, a := range *alerts {
		if strings.Contains(a.Title, "Visitor") || strings.Contains(a.Title, "Accounts") {
			out = append(out, a.Title+" "+a.Severity.String())
		}
	}
	return out
}

func TestTextsThatAnAnswerShouldNotHold(t *testing.T) {
	const database, program, files, accounts, php = "Database Error Shown To A Visitor MEDIUM", "Program Error Shown To A Visitor MEDIUM", "List Of Files Shown To A Visitor MEDIUM", "Server Gave Out Its List Of Accounts HIGH", "PHP Settings Shown To A Visitor MEDIUM"
	for _, c := range []struct {
		status     int
		body, want string
	}{
		{500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''1''' at line 1", database},
		{500, `{"error":"ORA-01756: quoted string not properly terminated"}`, database},
		{503, "SQLSTATE[42000]: Syntax error or access violation: 1064", database},
		{500, `org.postgresql.util.PSQLException: ERROR: unterminated quoted string at or near "'"`, database},
		{200, "<b>Warning</b>:  mysqli_fetch_array() expects parameter 1 to be mysqli_result in <b>/var/www/html/a.php</b> on line <b>12</b><br />", database},
		{200, "SQLSTATE[HY000] [2002] Connection refused in /var/www/app/Db.php on line 31", database},
		{500, "java.lang.NullPointerException\n\tat com.shop.Cart.add(Cart.java:42)\n\tat com.shop.Main.run(Main.java:9)", program},
		{500, "Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 12, in index\n    return 1/0", program},
		{500, "TypeError: x is undefined\n    at handler (/srv/app/server.js:12:5)\n    at next (/srv/app/node_modules/express/lib/router.js:1:2)", program},
		{400, "System.Exception: bad\r\n   at Shop.Cart.Add(Int32 id) in C:\\src\\Cart.cs:line 12\r\n", program},
		{200, "<br />\n<b>Notice</b>:  Undefined index: id in <b>/var/www/html/a.php</b> on line <b>12</b><br />", program},
		{200, `<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><a href="/">Parent Directory</a> <a href="db.sql">db.sql</a>`, files},
		{200, "<title>Directory listing for /</title><a href=\"../\">../</a>", files},
		{200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n", accounts},
		{200, "<html><head><title>PHP 8.3.1 - phpinfo()</title></head>", php},
	} {
		if got := strings.Join(answerAlerts(t, nil, "/shop/7?id=1", c.status, c.body, c.body), ","); got != c.want {
			t.Errorf("%d %.80q: %q, want %q", c.status, c.body, got, c.want)
		}
	}
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, "<article><h1>How to fix 'You have an error in your SQL syntax'</h1>Check the quotes.</article>"}, {200, `{"title":"ORA-01756 explained","body":"quoted string not properly terminated means a quote is missing"}`},
		{200, "<pre>java.lang.NullPointerException\n\tat com.shop.Cart.add(Cart.java:42)</pre> What does this error of my program mean?"}, {200, "Traceback (most recent call last):\n  File \"a.py\", line 1, in x\n is how Python begins an error."},
		{500, "Internal Server Error. Please try again later."}, {500, `{"error":"something went wrong","id":"5f2b"}`}, {404, "The page you asked for was not found on line or offline."}, {503, "<h1>Service Unavailable</h1>No server is available to handle this request."},
		{200, "<title>Index of names</title><h1>Index of names</h1><a href='/a'>A</a>"}, {200, "<title>Index of /r/golang posts</title> Latest posts"}, {200, "The file /etc/passwd holds lines such as root:x:0:0:root:/root:/bin/bash and daemon:x:1:1:daemon:/usr/sbin"},
		{200, "root:x:0:0:root:/root:/bin/bash"}, {200, "<title>What phpinfo() tells you</title>"}, {400, "Please look at line 12 of your file"}, {422, `{"errors":[{"message":"Syntax error: unexpected token","line":12}]}`}, {500, ""},
	} {
		if got := answerAlerts(t, nil, "/shop/7", c.status, c.body); len(got) != 0 {
			t.Errorf("%d %.80q: %v", c.status, c.body, got)
		}
	}
	exception := map[string]any{"exceptions": []any{map[string]any{"path": "/mirror/*", "rules": []any{"security_misconfiguration"}, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "public mirror"}}}
	list := `<title>Index of /mirror/a</title><a href="../">../</a>`
	if got := answerAlerts(t, exception, "/mirror/a", 200, list); len(got) != 0 {
		t.Errorf("excepted: %v", got)
	}
	if got := answerAlerts(t, exception, "/backup/a", 200, list); len(got) != 1 {
		t.Errorf("another folder: %v", got)
	}
}
