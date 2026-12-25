package injection

import (
	"context"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func shellAlerts(t *testing.T, events ...*core.SecurityEvent) (worst core.Severity, found bool) {
	t.Helper()
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
	pipeline.AddHandler(func(a *core.Alert) {
		if a.Type == "web_shell_upload" || a.Type == "web_shell_command" {
			worst, found = max(worst, a.Severity), true
		}
	})
	s := New()
	if err := s.Start(context.Background(), nil, pipeline, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, e := range events {
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return worst, found
}

func webEvent(kind string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("web", kind, core.SeverityInfo, "")
	e.SourceIP = "93.184.20.9"
	for key, value := range details {
		e.Details[key] = value
	}
	return e
}

func TestScriptUploadedAsPicture(t *testing.T) {
	for name, details := range map[string]map[string]any{
		"php as png":            {"filename": "me.php", "content_type": "image/png"},
		"windows trailing dot":  {"filename": "report.aspx. ", "mime_type": "application/pdf"},
		"into the photo folder": {"filename": "x.jsp", "upload_path": "/srv/site/images/x.jsp"},
		"two endings":           {"filename": "holiday.phtml.jpg", "content_type": "image/jpeg"},
	} {
		if s, _ := shellAlerts(t, webEvent("file_upload", details)); s < core.SeverityMedium {
			t.Errorf("%s: %s", name, s)
		}
	}
	for name, details := range map[string]map[string]any{
		"a real picture":            {"filename": "beach.jpg", "content_type": "image/jpeg"},
		"a certificate":             {"filename": "root.cer", "content_type": "application/pdf"},
		"a web address in the name": {"filename": "shop.example.pl.png", "content_type": "image/png"},
		"a developer deploys code":  {"filename": "index.php", "content_type": "text/x-php", "upload_path": "/srv/app/public/index.php"},
	} {
		if s, _ := shellAlerts(t, webEvent("file_upload", details)); s >= core.SeverityMedium {
			t.Errorf("%s: %s", name, s)
		}
	}
}

func TestWebShellCalls(t *testing.T) {
	call := func(path, query string, status int) *core.SecurityEvent {
		return webEvent("http_request", map[string]any{"method": "GET", "path": path, "query": query, "status_code": status})
	}
	if s, _ := shellAlerts(t, call("/files/a.php", "c=id", 200)); s != core.SeverityCritical {
		t.Errorf("command in the upload folder: %s", s)
	}
	if s, _ := shellAlerts(t, call("/help.jsp?exec=net+user", "", 200)); s < core.SeverityHigh {
		t.Errorf("command in the path: %s", s)
	}
	upload := webEvent("file_upload", map[string]any{"filename": "cv.php", "content_type": "application/pdf"})
	if s, _ := shellAlerts(t, upload, call("/media/2026/cv.php", "", 200)); s != core.SeverityCritical {
		t.Errorf("uploaded script opened: %s", s)
	}
	for name, e := range map[string]*core.SecurityEvent{
		"an ordinary page":        call("/index.php", "page=2&q=ls", 200),
		"a command word as value": call("/search.aspx", "run=directory", 200),
		"not a script":            call("/api/jobs", "command=whoami", 200),
		"a picture from uploads":  call("/uploads/cat.jpg", "c=id", 200),
	} {
		if _, found := shellAlerts(t, e); found {
			t.Errorf("%s: reported", name)
		}
	}
}
