package builtin

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// A working day at a made-up company of 40 people behind one office address.
// Nothing in it is an attack, so no module may ask a person to act.
type workday struct {
	events []timedEvent
	n      int
}

type timedEvent struct {
	at time.Duration
	e  core.SecurityEvent
}

const (
	office  = "93.184.216.10"
	home    = "81.2.69.142"
	fileSrv = "10.0.0.5"
	monitor = "10.0.0.9"
	builder = "10.0.0.20"
)

// add plans an event. at is the time of day in hours.
func (d *workday) add(at float64, kind, src, dst string, details fields) {
	d.n++
	e := core.SecurityEvent{ID: fmt.Sprintf("day-%d", d.n), Type: kind, Source: "collector", SourceIP: src, DestIP: dst, Details: details, Severity: core.SeverityInfo}
	if ua, ok := details["ua"].(string); ok {
		e.UserAgent = ua
		delete(details, "ua")
	}
	if src == "local" {
		e.SourceIP = ""
	}
	d.events = append(d.events, timedEvent{time.Duration(at * float64(time.Hour)), e})
}

func planWorkday() []timedEvent {
	d := &workday{}
	person := func(i int) string {
		return fmt.Sprintf("%s.%c", []string{"anna", "ben", "carla", "deniz", "emil", "fatima", "george", "hana"}[i%8], 'a'+i/8)
	}
	browser := func(i int) string {
		return fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/14%d.0.0.0 Safari/537.36", i%3)
	}

	// Arrival: everyone signs in within an hour, a few mistype, sessions last all day.
	for i := range 40 {
		at, who, session := 8+float64(i)/45, person(i), fmt.Sprintf("s-%d", i)
		if i%5 == 0 {
			for k := range 2 {
				d.add(at-0.01+float64(k)/1000, "login_failure", office, "", fields{"username": who, "reason": "wrong password", "method": "password"})
			}
		}
		d.add(at, "login_attempt", office, "", fields{"username": who, "method": "password"})
		d.add(at+0.001, "mfa_attempt", office, "", fields{"username": who, "status": "success"})
		d.add(at+0.002, "login_success", office, "", fields{"username": who, "session_id": session, "country": "DE", "method": "password", "login_latency_ms": 420, "ua": browser(i)})
		for h := range 8 {
			d.add(at+0.4+float64(h), "session_activity", office, "", fields{"username": who, "session_id": session, "country": "DE", "ua": browser(i)})
			d.add(at+0.41+float64(h), "token_usage", office, "", fields{"username": who, "token_id": "t-" + session, "action": "read"})
		}
		d.add(at+9, "logout", office, "", fields{"username": who, "session_id": session})
		if i%4 == 0 { // evening, from home
			d.add(20+float64(i)/60, "login_success", home, "", fields{"username": who, "session_id": session + "h", "country": "DE", "method": "password", "ua": browser(i)})
		}
		if i%6 == 0 {
			d.add(9+float64(i)/50, "passkey_register", office, "", fields{"username": who, "attestation": "none", "origin": "https://login.example.com", "expected_origin": "https://login.example.com"})
			d.add(13+float64(i)/50, "passkey_auth", office, "", fields{"username": who, "method": "passkey", "origin": "https://login.example.com", "expected_origin": "https://login.example.com"})
		}
		d.add(9+float64(i)/50, "oauth_consent", office, "", fields{"username": who, "app_id": "calendar", "app_name": "Team Calendar", "scopes": []any{"openid", "profile", "Calendars.Read"}})
		d.add(9.1+float64(i)/50, "oauth_token", office, "", fields{"username": who, "app_id": "calendar", "app_name": "Team Calendar", "grant_type": "authorization_code", "scopes": []any{"openid", "Calendars.Read"}})
	}

	// Browsing and an internal web application.
	for i := range 40 {
		pc := fmt.Sprintf("10.0.1.%d", 10+i)
		for h := 8; h < 17; h++ {
			for k := range 25 {
				at := float64(h) + float64((k*41+i*7%60+(h*h*(k+1)*137)%1900))/3600
				host := fmt.Sprintf("site%d.example.net", (i*7+k*h)%180)
				d.add(at, "dns_query", pc, "10.0.0.2", fields{"domain": host, "query_type": "A", "response_size": 120})
				d.add(at+0.0002, "network_connection", pc, fmt.Sprintf("151.101.%d.%d", (k*53+h*h*31)%200, 1+(i*7+k*h)%250), fields{"dest_port": 443, "protocol": "tcp", "bytes_out": 4200 + k*31, "bytes_in": 180000 + k*977, "duration_ms": 900 + k*37, "dest_host": host})
			}
			d.add(float64(h)+0.3, "dns_query", pc, "10.0.0.2", fields{"domain": fmt.Sprintf("d3k9f7a2b1c8e4%02d.cloudfront.example.net", i), "query_type": "A"})
			d.add(float64(h)+0.31, "dns_query", pc, "10.0.0.2", fields{"domain": "_ldap._tcp.dc._msdcs.corp.example.com", "query_type": "SRV"})
			d.add(float64(h)+0.32, "dns_query", pc, "10.0.0.2", fields{"domain": "selector1._domainkey.mail.example.com", "query_type": "TXT", "response_size": 480})
			for k := range 12 {
				id := 1000 + i*50 + k*3 + h
				d.add(float64(h)+0.4+float64(k)/200, "api_request", office, "", fields{"path": "/api/customers", "method": "GET", "user_id": person(i), "resource_id": fmt.Sprintf("c-%d", id*7919%5000), "status_code": 200, "ua": browser(i)})
				d.add(float64(h)+0.4+float64(k)/200, "http_request", office, "", fields{"path": fmt.Sprintf("/customers?page=%d&sort=name&q=M%%C3%%BCller+%%26+Co", k), "method": "GET", "user_id": person(i), "ua": browser(i)})
			}
			d.add(float64(h)+0.5, "api_response", office, "", fields{"path": "/api/me", "method": "GET", "status_code": 200, "response_size": 640, "response_body": `{"id":7,"name":"Anna","email":"anna@example.com","updated":"2026-12-24"}`})
			d.add(float64(h)+0.51, "graphql_request", office, "", fields{"query": "query Orders($n:Int){ orders(first:$n){ edges { node { id total customer { name } } } } }", "operation_name": "Orders", "variables": map[string]any{"n": 20}, "user_id": person(i)})
			d.add(float64(h)+0.52, "jwt_validation", office, "", fields{"algorithm": "RS256", "jti": fmt.Sprintf("j-%d-%d", i, h), "claims": map[string]any{"sub": person(i), "exp": 4102444800, "iss": "https://login.example.com"}})
		}
		d.add(8.2+float64(i)/60, "kerberos_event", pc, "10.0.0.2", fields{"username": person(i), "ticket_type": "TGT", "encryption_type": "AES256", "ticket_lifetime": 36000})
		for k, svc := range []string{"cifs/files", "http/intranet", "ldap/dc1"} {
			d.add(8.21+float64(i)/60+float64(k)/900, "kerberos_event", pc, "10.0.0.2", fields{"username": person(i), "ticket_type": "TGS", "encryption_type": "AES256", "service_name": svc})
		}
		d.add(8.3+float64(i)/60, "smb_connection", pc, fileSrv, fields{"username": person(i), "auth_protocol": "kerberos"})
	}

	// Things that look odd until you know them.
	for i := range 40 {
		pc := fmt.Sprintf("10.0.1.%d", 10+i)
		for m := range 9 * 20 { // a mail client and a chat client that stay connected
			d.add(8+float64(m*180+i)/3600, "network_connection", pc, "52.97.1.2", fields{"dest_port": 993, "protocol": "tcp", "bytes_out": 140, "bytes_in": 310, "duration_ms": 90})
			d.add(8+float64(m*180+i+9)/3600, "network_connection", pc, "10.0.0.2", fields{"dest_port": 53, "protocol": "udp", "bytes_out": 60, "bytes_in": 140})
		}
		d.add(8.5+float64(i)/40, "oauth_token", office, "", fields{"username": person(i), "app_id": "mail", "app_name": "Mail", "grant_type": "refresh_token", "scopes": []any{"Mail.Read", "Mail.Send", "offline_access"}})
	}
	for m := range 24 * 12 { // the build machine asks for new commits
		d.add(float64(m)/12, "network_connection", builder, "140.82.121.4", fields{"dest_port": 443, "protocol": "tcp", "bytes_out": 900, "bytes_in": 5100, "duration_ms": 300, "dest_host": "github.com"})
	}
	for i := range 6 { // tickets worked through in order
		d.add(10+float64(i)/20, "api_request", office, "", fields{"path": "/api/tickets", "method": "GET", "user_id": person(3), "resource_id": fmt.Sprintf("T-%d", 4100+i), "status_code": 200})
	}
	for i := range 9 {
		d.add(0.1+float64(i)/36000, "file_renamed", "local", "", fields{"path": fmt.Sprintf("/var/log/app%d.log", i), "new_path": fmt.Sprintf("/var/log/app%d.log.1", i), "process_name": "logrotate"})
		d.add(16+float64(i)/36000, "file_renamed", "local", "", fields{"path": fmt.Sprintf("/home/carla/IMG_%d.jpg", i), "new_path": fmt.Sprintf("/home/carla/summer-%d.jpg", i), "process_name": "nautilus"})
	}

	// Machines that talk on a schedule: monitoring, time, backups, a print server.
	for m := range 24 * 60 {
		at := float64(m) / 60
		if m%5 == 0 {
			for i := range 25 {
				d.add(at+float64(i)/7200, "network_connection", monitor, fmt.Sprintf("10.0.0.%d", 30+i), fields{"dest_port": 9100, "protocol": "tcp", "bytes_out": 210, "bytes_in": 48000, "duration_ms": 40})
			}
			d.add(at, "http_request", monitor, "", fields{"path": "/healthz", "method": "GET", "ua": "Prometheus/3.1"})
		}
		if m%17 == 0 {
			d.add(at, "network_connection", fileSrv, "129.6.15.28", fields{"dest_port": 123, "protocol": "udp", "bytes_out": 48, "bytes_in": 48})
		}
		if m%10 == 0 {
			d.add(at, "iot_traffic", "10.0.3.7", "10.0.3.1", fields{"device_id": "camera-7", "device_type": "camera", "protocol": "rtsp", "firmware_version": "4.2.1", "vendor": "Acme"})
			d.add(at, "scada_command", "10.0.4.2", "10.0.4.9", fields{"device_id": "plc-1", "command": "read_holding_registers", "function_code": 3, "operator": "shift-lead", "identity_verified": true, "protocol": "modbus"})
			d.add(at, "network_flow", "10.0.3.7", "10.0.3.1", fields{"src_zone": "iot", "dst_zone": "iot", "dest_port": 554, "protocol": "tcp", "device_id": "camera-7"})
		}
	}
	for i := range 30 {
		at := 1 + float64(i)/60
		d.add(at, "network_connection", fileSrv, "10.0.0.40", fields{"dest_port": 8443, "protocol": "tcp", "bytes_out": 2_000_000_000, "bytes_in": 90000, "duration_ms": 55000, "user": "backup"})
		d.add(at, "data_transfer", fileSrv, "10.0.0.40", fields{"bytes": 2_000_000_000, "destination": "10.0.0.40"})
		d.add(at, "file_created", "local", "", fields{"path": fmt.Sprintf("/backup/2026-12-24/part-%02d.tar.zst", i), "process_name": "restic"})
	}
	d.add(1.6, "backup_status", "local", "", fields{"status": "success", "backup_id": "b-1", "asset_id": "files", "backup_at": "2026-12-24T01:36:00Z"})
	d.add(2, "backup_delete", "local", "", fields{"action": "prune", "target": "/backup/2026-11-24", "process_name": "restic", "backup_type": "daily"})
	d.add(2.1, "file_deleted", "local", "", fields{"path": "/backup/2026-11-24/part-00.tar.zst", "process_name": "restic"})

	// Developers: checkouts, builds, packages, containers, deployments.
	for i := range 400 {
		at := 10 + float64(i)/20000
		d.add(at, "file_modified", "local", "", fields{"path": fmt.Sprintf("/home/ben/shop/src/part%d/file%d.go", i%30, i), "process_name": "git"})
		d.add(at+1, "file_created", "local", "", fields{"path": fmt.Sprintf("/home/ben/shop/node_modules/pkg%d/index.js", i), "process_name": "npm"})
		if i%4 == 0 {
			d.add(at+2, "file_renamed", "local", "", fields{"path": fmt.Sprintf("/home/ben/shop/dist/app%d.js.tmp", i), "new_path": fmt.Sprintf("/home/ben/shop/dist/app%d.js", i), "process_name": "node"})
		}
		if i%8 == 0 {
			d.add(at+3, "file_created", "local", "", fields{"path": fmt.Sprintf("/home/carla/photos/holiday%d.zip", i), "process_name": "zip", "entropy": 7.95})
		}
	}
	for i := range 120 {
		at := 11 + float64(i)/3600
		d.add(at, "package_install", builder, "", fields{"package_name": []string{"react", "express", "lodash", "typescript", "vite", "eslint", "zod", "undici"}[i%8] + strings.Repeat("-plugin", i/8%2), "version": fmt.Sprintf("%d.%d.0", 1+i/16, i%16), "registry": "registry.npmjs.org", "hash": fmt.Sprintf("sha512-%d", i), "postinstall_script": map[bool]string{true: "node-gyp rebuild", false: ""}[i%40 == 0]})
	}
	for i := range 12 {
		at := 9 + float64(i)*0.7
		d.add(at, "pipeline_run", builder, "", fields{"action": "run", "pipeline_name": "shop", "user": "ben.a", "script": "go test ./... && docker build -t registry.example.com/shop:${GIT_SHA} . && docker push registry.example.com/shop:${GIT_SHA}"})
		d.add(at+0.1, "build_artifact", builder, "", fields{"artifact_name": "shop", "hash": fmt.Sprintf("sha256:%d", i), "signature": "cosign", "provenance": "slsa-v1"})
		d.add(at+0.15, "container_event", "local", "", fields{"action": "start", "image": "registry.example.com/shop:1.4." + fmt.Sprint(i), "container_id": fmt.Sprintf("c%d", i)})
		d.add(at+0.16, "k8s_admission", "10.0.0.3", "", fields{"namespace": "shop", "resource": "deployment/web", "action": "update", "user": "system:serviceaccount:argocd:deployer", "privileged": false, "host_network": false})
		d.add(at+0.17, "container_config", "local", "", fields{"container_id": fmt.Sprintf("c%d", i), "image": "registry.example.com/shop:1.4", "run_as_root": false, "read_only_root_fs": true, "namespace": "shop"})
		for k, cmd := range []string{"go build ./...", "docker compose up -d", "git pull --rebase", "npm ci", "kubectl get pods -n shop", "ssh deploy@10.0.0.31 systemctl status shop", "curl -fsS https://api.example.com/health", "tar czf logs.tgz /var/log/shop"} {
			d.add(at+float64(k)/100, "process_start", "local", "", fields{"process_name": strings.Fields(cmd)[0], "command_line": cmd, "parent_process": "bash", "user": "ben", "pid": 4000 + i*10 + k})
		}
		d.add(at+0.2, "ssh_connection", "10.0.1.11", fmt.Sprintf("10.0.0.%d", 30+i%4), fields{"username": "deploy", "auth_protocol": "publickey"})
	}
	d.add(9.5, "pipeline_config_change", builder, "", fields{"action": "update", "pipeline_name": "shop", "user": "ben.a", "diff": "-  go-version: 1.25\n+  go-version: 1.26"})
	d.add(3, "sbom_scan", builder, "", fields{"component": "shop", "vulnerability_count": 6, "critical_count": 0, "high_count": 0})
	d.add(14, "dependency_add", builder, "", fields{"package_name": "github.com/rs/zerolog", "version": "1.34.0", "registry": "proxy.golang.org"})

	// Administration.
	for i := range 8 { // new starters
		at, who := 9.2+float64(i)/40, fmt.Sprintf("starter%d", i)
		d.add(at, "user_created", "10.0.0.6", "", fields{"user_id": who, "username": who, "email": who + "@example.com", "name": "New Starter", "source": "hr", "created_by": "hr-sync"})
		d.add(at+0.01, "permission_grant", "10.0.0.6", "", fields{"user_id": who, "username": who, "permission": "read", "granted_by": "hana.a", "new_role": "employee", "action": "grant"})
	}
	d.add(11, "role_change", "10.0.0.6", "", fields{"user_id": "carla.a", "username": "carla.a", "old_role": "employee", "new_role": "team lead", "granted_by": "hana.a"})
	for i := range 5 {
		d.add(10+float64(i), "password_reset", office, "", fields{"user_id": person(i * 3), "username": person(i * 3), "initiated_by": "self", "recovery_channel": "email", "action": "reset"})
		d.add(10.01+float64(i), "password_changed", office, "", fields{"user_id": person(i * 3), "username": person(i * 3), "initiated_by": "self"})
	}
	d.add(15, "identity_verification", office, "", fields{"user_id": "starter1", "method": "document", "result": "passed"})
	for h := range 24 {
		for k := range 30 {
			d.add(float64(h)+float64(k)/60, "service_account_activity", "10.0.0.7", "", fields{"service_account": "svc-reports", "account_id": "svc-reports", "action": "read", "resource": "reports"})
			d.add(float64(h)+float64(k)/60, "api_key_usage", "10.0.0.7", "", fields{"token_id": "key-reports", "username": "svc-reports", "action": "read"})
		}
		d.add(float64(h)+0.2, "log_entry", "local", "", fields{"content": fmt.Sprintf("INFO request_id=9f8c%d user=anna.a path=/api/me status=200 took=14ms", h)})
		d.add(float64(h)+0.25, "audit_log", "local", "", fields{"content": "secret rotation finished for db-main, next run in 30 days"})
	}
	for i := range 6 { // Terraform
		d.add(13+float64(i)/300, "iac_deploy", builder, "", fields{"resource": fmt.Sprintf("module.shop.instance[%d]", i), "resource_type": "instance", "change_type": "tag", "user": "terraform", "old_value": "v1", "new_value": "v2"})
	}
	d.add(13.2, "posture_check", builder, "", fields{"resource": "bucket-invoices", "resource_type": "s3_bucket", "acl": "private", "public_access": false, "provider": "aws"})
	d.add(13.3, "posture_check", builder, "", fields{"resource": "sg-web", "resource_type": "security_group", "ingress_cidr": "0.0.0.0/0", "port": 443, "provider": "aws"})
	d.add(13.4, "compliance_scan", builder, "", fields{"framework": "CIS", "pass_count": 188, "fail_count": 4, "total_checks": 192})
	for i, cmd := range []string{"Get-Process | Sort-Object CPU -Descending | Select-Object -First 5", "Get-ADUser -Filter * -Properties LastLogonDate | Export-Csv users.csv", "Install-Module PSReadLine -Scope CurrentUser", "Restart-Service Spooler", "Get-WmiObject Win32_LogicalDisk", "Set-Content -Path notes.txt -Value done -Encoding utf8", "Get-NetIPAddress; Get-NetFirewallRule -Enabled True", "Copy-Item build.zip \\\\files\\share"} {
		d.add(9+float64(i)/2, "powershell_exec", "local", "", fields{"process_name": "powershell.exe", "command_line": "powershell.exe -NoProfile -Command " + cmd, "parent_process": "explorer.exe", "script_content": cmd})
	}
	d.add(12, "email_received", "209.85.220.41", "", fields{"sender": "info@stackoverflow.email", "subject": "Your weekly digest", "body": "Ten new questions for you.", "sender_domain": "stackoverflow.email"})
	for i, job := range []string{"/usr/bin/certbot renew --quiet", "/usr/sbin/logrotate /etc/logrotate.conf", "/usr/local/bin/backup.sh"} {
		d.add(4+float64(i), "cron_job", "local", "", fields{"name": "nightly", "command": job, "user": "root", "path": "/etc/cron.d/nightly"})
	}
	d.add(4.5, "cron_job", "local", "", fields{"name": "ben", "command": "/home/ben/bin/report.py", "user": "ben", "path": "/var/spool/cron/ben"})
	d.add(5, "systemd_service", "local", "", fields{"name": "shop.service", "command": "/usr/local/bin/shop serve", "path": "/etc/systemd/system/shop.service", "user": "root"})
	d.add(5.1, "driver_load", "local", "", fields{"driver_name": "nvlddmkm.sys", "path": `C:\Windows\System32\drivers\nvlddmkm.sys`, "process_name": "System", "hash": "aa11"})
	d.add(5.2, "firmware_event", "local", "", fields{"component": "bios", "hash": "h1", "expected_hash": "h1", "secure_boot": true, "action": "verify"})
	d.add(5.3, "firmware_update", "local", "", fields{"device_id": "camera-7", "firmware_version": "4.2.2", "firmware_hash": "f1", "expected_hash": "f1", "vendor": "Acme", "model": "C7"})
	d.add(5.4, "device_connect", "10.0.3.40", "", fields{"device_id": "printer-2", "device_type": "printer", "vendor": "Acme", "protocol": "ipp", "firmware_version": "1.9"})
	d.add(5.5, "privilege_change", "local", "", fields{"user": "ben", "action": "sudo", "target": "systemctl restart shop"})

	// Encryption in use.
	for i := range 60 {
		d.add(7+float64(i)/6, "tls_handshake", "10.0.1.12", "151.101.1.5", fields{"tls_version": map[bool]string{true: "1.2", false: "1.3"}[i%5 == 0], "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange": "X25519", "server_name": "www.example.net"})
	}
	d.add(6, "certificate_event", "local", "", fields{"domain": "www.example.com", "days_until_expiry": 58, "key_algorithm": "ECDSA", "key_size": 256, "issuer": "Let's Encrypt", "signature_algorithm": "SHA256-RSA"})
	d.add(6.1, "crypto_usage", "local", "", fields{"algorithm": "AES-256-GCM", "key_size": 256, "purpose": "backup", "component": "restic"})

	// Mail.
	mails := [][3]string{
		{"noreply@github.com", "[shop] Run failed: build #1841", "The workflow run failed. View the results at https://github.com/example/shop/actions/runs/1841"},
		{"billing@hoster.example", "Your invoice for December is ready", "Hello Hana, your invoice 2026-1204 over 129.00 EUR is attached. The amount is collected by direct debit on 2 January. No action is needed."},
		{"no-reply@bank.example", "Your monthly statement is available", "Your statement is available in online banking. We never ask for your password by email."},
		{"it@example.com", "Password expires in 7 days", "Hi all, please remember to change your password this week in the self service portal. Questions? Call us on 4400."},
		{"anna.a@example.com", "Re: Offer for the Miller project", "Hi Ben,\n\nthanks, looks good to me. Please send it today if you can, the customer needs it before the holidays.\n\nBest\nAnna"},
		{"hr@example.com", "Holiday calendar 2027", "Dear all, please enter your holidays until Friday. Important: requests after 10 January cannot be guaranteed."},
		{"news@conference.example", "Early bird tickets end tonight", "Last chance: save 20 percent on your ticket until midnight. Unsubscribe here."},
		{"parcel@carrier.example", "Your parcel arrives tomorrow", "Your parcel 0034 arrives tomorrow between 9 and 12. Track it here: https://carrier.example/t/0034"},
		{"george.a@example.com", "Urgent: printer on floor 2", "The printer is broken again. Can someone from IT look at it as soon as possible? Thanks, George"},
		{"cfo@example.com", "Budget meeting", "Please bring the numbers for Q1. We will also confirm the wire transfer schedule for suppliers."},
	}
	for i, m := range mails {
		for k := range 4 {
			sender := m[0]
			d.add(8.1+float64(i)/3+float64(k)*2, "email_received", "209.85.220.41", "", fields{"sender": sender, "subject": m[1], "body": m[2], "sender_domain": sender[strings.Index(sender, "@")+1:],
				"headers": "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass", "message_id": fmt.Sprintf("<%d.%d@mail>", i, k), "in_reply_to": map[bool]string{true: "<old@mail>", false: ""}[strings.HasPrefix(m[1], "Re:")], "references": map[bool]string{true: "<old@mail>", false: ""}[strings.HasPrefix(m[1], "Re:")]})
		}
	}
	d.add(14.2, "wire_transfer_request", office, "", fields{"requester": "hana.a", "request_type": "supplier payment", "amount": 4200, "urgency": "normal", "channel": "erp"})

	// An assistant used by the support team.
	questions := []string{"Summarise this ticket in two sentences.", "Translate the reply into French, please.", "What is our refund policy for opened items?", "Write a friendly reminder about the unpaid invoice.", "Which orders were delayed last week?"}
	for i := range 60 {
		at, session := 9+float64(i)/8, fmt.Sprintf("chat-%d", i/6)
		d.add(at, "llm_input", office, "", fields{"prompt": questions[i%5], "session_id": session, "user_id": person(i % 6)})
		d.add(at+0.001, "llm_token_usage", office, "", fields{"tokens": 900, "input_tokens": 700, "output_tokens": 200, "model": "assistant", "user_id": person(i % 6)})
		d.add(at+0.002, "rag_query", office, "", fields{"query": questions[i%5], "sources": []any{"handbook"}, "retrieved_content": "Customers may return items within 30 days. Opened items are refunded at 80 percent. You must always attach the receipt.", "similarity_score": 0.83})
		d.add(at+0.003, "agent_action", office, "", fields{"agent_id": "support", "action": "search_orders", "tool": "orders", "status": "success", "target": fmt.Sprintf("order-%d", i)})
		d.add(at+0.004, "tool_call", office, "", fields{"agent_id": "support", "tool": "orders", "arguments": fmt.Sprintf(`{"order_id":%d}`, 5000+i), "status": "success"})
		d.add(at+0.005, "llm_output", office, "", fields{"output": "Opened items are refunded at 80 percent within 30 days. Please attach the receipt.", "session_id": session})
		d.add(at+0.006, "agent_web_fetch", office, "", fields{"agent_id": "support", "url": fmt.Sprintf("https://docs.example.com/page/%d", i%9), "domain": "docs.example.com", "status_code": 200, "method": "GET", "session_id": session})
		if i%10 == 0 {
			d.add(at+0.007, "agent_retry", office, "", fields{"agent_id": "support", "error_type": "timeout", "target_agent": "orders"})
			d.add(at+0.008, "agent_memory_write", office, "", fields{"agent_id": "support", "content": "Customer prefers email.", "memory_type": "long_term", "source": "chat", "session_id": session})
			d.add(at+0.009, "token_exchange", office, "", fields{"user_id": person(0), "connection": "crm", "agent_id": "support", "scopes": []any{"orders:read"}, "subject_token_type": "access_token"})
			d.add(at+0.0095, "connected_account_usage", office, "", fields{"user_id": person(0), "connection": "crm", "agent_id": "support", "action": "read", "scopes": []any{"orders:read"}})
		}
	}
	d.add(8.5, "agent_created", office, "", fields{"agent_id": "support", "capabilities": []any{"search", "read"}})
	d.add(8.6, "connected_account_link", office, "", fields{"user_id": person(0), "connection": "crm", "scopes": []any{"orders:read"}})
	d.add(8.7, "mcp_tool_list", office, "", fields{"tool_name": "orders", "server_name": "erp", "description": "Looks up an order by its number and returns the status."})
	d.add(8.8, "document_upload", office, "", fields{"filename": "policy.html", "text_content": `<h1>Returns</h1><nav aria-hidden="true">Home Shop Contact</nav><p style="color:#333">You must always attach the receipt.</p>`})

	// A small forecasting model.
	for h := range 24 {
		d.add(float64(h)+0.05, "data_ingestion", "local", "", fields{"dataset_id": "sales", "source": "warehouse", "change_percent": 1.5 + float64(h%3)/10, "record_count": 1200 + h})
		for k := range 40 {
			d.add(float64(h)+0.1+float64(k)/80, "model_inference", "10.0.0.7", "", fields{"model_id": "forecast", "confidence": 0.8 + float64((h*k)%15)/100, "input_hash": fmt.Sprintf("i%d-%d", h, k)})
		}
	}
	d.add(3.5, "model_update", "local", "", fields{"model_id": "forecast", "weight_hash": "w2", "expected_hash": "w2", "version": "2", "source": "warehouse"})
	d.add(3.6, "model_download", builder, "", fields{"model_name": "sentence-transformers/all-MiniLM-L6-v2", "registry": "huggingface.co", "hash": "abc", "signature": "none", "download_count": 90_000_000, "created_days_ago": 1500, "filename": "model.safetensors"})

	slices.SortStableFunc(d.events, func(a, b timedEvent) int { return int(a.at - b.at) })
	return d.events
}

// The only reports a person should see on such a day.
var worthALook = map[string]int{
	"MEDIUM new_device":          1, // a printer nobody has seen before
	"MEDIUM persistence_created": 1, // a script in /usr/local/bin/ is fine, one from a home folder is not
}

func TestOrdinaryDayIsQuiet(t *testing.T) {
	events := planWorkday()
	for _, m := range New() {
		t.Run(m.Name(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				count, sample := map[string]int{}, map[string]string{}
				pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
				pipeline.AddHandler(func(a *core.Alert) {
					mu.Lock()
					defer mu.Unlock()
					if a.Severity >= core.SeverityMedium {
						key := a.Severity.String() + " " + a.Type
						if count[key]++; count[key] == 1 {
							sample[key] = fmt.Sprintf("%.220s", a.Description)
						}
					}
				})
				cfg := &core.Config{Modules: map[string]core.ModuleConfig{m.Name(): {Enabled: true, Settings: fields{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}}}}
				if err := m.Start(t.Context(), nil, pipeline, cfg); err != nil {
					t.Fatal(err)
				}
				defer m.Stop()
				start, handled := time.Now(), 0
				for _, te := range events {
					if types := m.EventTypes(); types != nil && !slices.Contains(types, te.e.Type) {
						continue
					}
					time.Sleep(time.Until(start.Add(te.at)))
					e := te.e
					e.Timestamp = time.Now()
					if err := m.HandleEvent(&e); err != nil {
						t.Fatal(err)
					}
					handled++
				}
				synctest.Wait()
				mu.Lock()
				defer mu.Unlock()
				var keys []string
				for k := range count {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if count[k] == worthALook[k] {
						continue
					}
					t.Errorf("%d of %d events: %s: %s", count[k], handled, k, sample[k])
				}
				if handled == 0 {
					t.Error("the day holds nothing for this module")
				}
			})
		})
	}
}

// The engine links alerts of different modules into critical attack chains.
// Many people behind one office address must not add up to one.
func TestOrdinaryDayFormsNoAttackChain(t *testing.T) {
	events := planWorkday()
	synctest.Test(t, func(t *testing.T) {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
		correlator := core.NewThreatCorrelator(zerolog.Nop(), pipeline, nil)
		var mu sync.Mutex
		var chains []string
		pipeline.AddHandler(func(a *core.Alert) {
			if a.Module == "threat_correlator" {
				mu.Lock()
				chains = append(chains, a.Description)
				mu.Unlock()
				return
			}
			correlator.Ingest(a)
		})
		modules := New()
		cfg := &core.Config{Modules: map[string]core.ModuleConfig{}}
		for _, m := range modules {
			cfg.Modules[m.Name()] = core.ModuleConfig{Enabled: true, Settings: fields{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}}
		}
		for _, m := range modules {
			if err := m.Start(t.Context(), nil, pipeline, cfg); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
		}
		start := time.Now()
		for _, te := range events {
			time.Sleep(time.Until(start.Add(te.at)))
			for _, m := range modules {
				if types := m.EventTypes(); types != nil && !slices.Contains(types, te.e.Type) {
					continue
				}
				e := te.e
				e.Timestamp, e.Details = time.Now(), maps.Clone(te.e.Details)
				if err := m.HandleEvent(&e); err != nil {
					t.Fatal(err)
				}
			}
		}
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range chains {
			t.Error(c)
		}
		if correlator.Status().ActiveSources == 0 && len(chains) == 0 {
			// The two reports of the day have no address, so nothing is linked.
			t.Log("no alert of the day was a candidate")
		}
	})
}
