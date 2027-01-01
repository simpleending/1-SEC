package injection

import (
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

// sendFile gives the alerts for a form with one file.
func sendFile(t *testing.T, path, name, media, data string, change func(map[string]any)) []string {
	t.Helper()
	alerts := core.NewAlertPipeline(zerolog.Nop(), 100)
	s := startedShieldWithPipeline(t, alerts)
	e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
	e.SourceIP = "93.184.20.9"
	e.Details = map[string]any{"method": "POST", "path": path, "headers": map[string]any{"Content-Type": "multipart/form-data; boundary=xYx"},
		"body": "--xYx\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nMy picture\r\n--xYx\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" + name + "\"\r\nContent-Type: " + media + "\r\n\r\n" + data + "\r\n--xYx--\r\n"}
	if change != nil {
		change(e.Details)
	}
	_ = s.HandleEvent(e)
	var out []string
	for _, a := range alerts.GetAlerts(core.SeverityInfo, 20) {
		if a.Type == "web_shell_upload" || a.Type == "malicious_file_upload" {
			out = append(out, a.Type+" "+a.Severity.String())
		}
	}
	return out
}

const pictureHead = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00"

func TestFilesInsideAForm(t *testing.T) {
	for _, c := range []struct{ path, name, media, data, want string }{
		{"/profile", "me.php", "image/png", "<?php system($_GET['c']); ?>", "web_shell_upload HIGH"},
		{"/upload", "tool.jsp", "application/octet-stream", "<% Runtime %>", "web_shell_upload HIGH"},
		{"/profile", "me.php.jpg", "image/jpeg", "\xff\xd8\xff\xe0 picture", "web_shell_upload MEDIUM"},
		{"/profile", "me.png", "image/png", pictureHead + "<?php eval($_POST[1]); ?>", "malicious_file_upload CRITICAL"},
		{"/profile", "me.png", "image/png", "\ufffdPNG\r\n\x1a\n\ufffd\ufffd<?php eval($_POST[1]); ?>", "malicious_file_upload CRITICAL"},
		{"/profile", "me.gif", "image/gif", "<?php eval($_POST[1]); ?>", "malicious_file_upload CRITICAL"},
		{"/cv", "cv.pdf", "application/pdf", "#!/bin/sh\nrm -rf /tmp/x", "malicious_file_upload CRITICAL"},
	} {
		if got := strings.Join(sendFile(t, c.path, c.name, c.media, c.data, nil), ","); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for _, c := range []struct{ path, name, media, data string }{
		{"/upload", "me.png", "image/png", pictureHead + strings.Repeat("\x00\x01\x02 pixels", 50)},
		{"/upload", "me.png", "image/png", "\ufffdPNG\r\n\x1a\n" + strings.Repeat("\ufffd\ufffdx", 200)}, // bytes that JSON could not carry
		{"/upload", "me.jpg", "image/jpeg", "\xff\xd8\xff\xe1 a phone picture"}, {"/upload", "notes.txt", "text/plain", "Learn <?php echo 1; ?> today"}, {"/upload", "list.csv", "text/csv", "a,b\n1,2\n"},
		{"/upload", "book.pdf", "application/pdf", "%PDF-1.7\n1 0 obj\n"}, {"/upload", "archive.zip", "application/zip", "PK\x03\x04\x14\x00\x00\x00\x08\x00" + strings.Repeat("\x00", 16) + "\x05\x00\x00\x00a.txt"}, {"/repo/commit", "index.php", "text/x-php", "<?php echo 'my site'; ?>"},
		{"/upload", "", "application/octet-stream", ""}, {"/upload", "setup.exe", "application/octet-stream", "MZ\x90\x00"}, {"/upload", "data.json", "application/json", `{"a":1}`}, {"/upload", "me.webp", "image/webp", "RIFF\x24\x00\x00\x00WEBPVP8 "},
	} {
		if got := sendFile(t, c.path, c.name, c.media, c.data, nil); len(got) != 0 {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// A cut body still shows the script, and raises no alarm for the missing end.
	cut := func(d map[string]any) {
		d["body"] = strings.TrimSuffix(d["body"].(string), "\r\n--xYx--\r\n")
	}
	if got := sendFile(t, "/p", "me.png", "image/png", pictureHead+"<?php eval(1);", cut); strings.Join(got, ",") != "malicious_file_upload CRITICAL" {
		t.Errorf("cut, with a script: %v", got)
	}
	if got := sendFile(t, "/p", "me.webp", "image/webp", "RIFF\xff\xff\x00\x00WEBPVP8 ", cut); len(got) != 0 {
		t.Errorf("cut, ordinary: %v", got)
	}
}
