package builtin

import (
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func said(kind, from string, d fields) core.SecurityEvent {
	return core.SecurityEvent{Type: kind, SourceIP: from, Details: d}
}

// Each pair is an attack and the honest work that looks most like it.
func TestSecondRoundPairs(t *testing.T) {
	one := func(name string, e core.SecurityEvent) attack {
		return attack{name: name, make: func(int) []core.SecurityEvent { return []core.SecurityEvent{e} }}
	}
	mail := func(text string, more fields) core.SecurityEvent {
		d := fields{"sender": "a@shop.example", "sender_domain": "shop.example", "body": text, "headers": "Authentication-Results: spf=pass dkim=pass dmarc=pass"}
		for k, v := range more {
			d[k] = v
		}
		return said("email_received", "203.0.114.9", d)
	}
	const outside = "45.89.127.12"
	loud := []attack{
		one("empty password reported", said("device_connect", "10.1.1.5", fields{"device_id": "cam", "username": "admin", "password": ""})),
		one("driver from an open folder, expired", said("driver_load", "10.1.1.5", fields{"driver_name": "x.sys", "path": `C:\Windows\Temp\x.sys`, "vendor_level": "certificate expired"})),
		one("unit file from a dropper", said("persistence_created", "10.1.1.5", fields{"mechanism": "systemd", "path": "/etc/systemd/system/upd.service", "command": "/tmp/.x/upd"})),
		one("pull request title in a command", said("pipeline_config_change", "", fields{"pipeline_name": "p", "pipeline_config": "on: pull_request\njobs:\n - run: echo ${{ github.head_ref }}"})),
		one("Next.js trick", said("http_request", outside, fields{"method": "GET", "path": "/admin", "headers": "X-Middleware-Subrequest: middleware"})),
		one("own address trusted", said("config_change", outside, fields{"operation": "Update named location", "new_value": "45.89.127.0/24", "user": "h"})),
		one("agent ran before approval", said("agent_action", "10.1.1.5", fields{"agent_id": "a", "action": "db.execute", "tool": "sql", "approval_required": true, "approval_given": false, "executed": true})),
		one("wider token", core.SecurityEvent{}),
		one("Spanish supplier fraud", mail("Hemos cambiado de banco. Por favor transferir el importe a la nueva cuenta hoy.", nil)),
		one("French supplier fraud", mail("Merci de régler la facture par virement sur notre nouveau compte.", nil)),
		one("TLS 1.1 however it is written", said("tls_connection", "10.1.1.5", fields{"server_name": "s", "tls_version": "TLS 1.1"})),
		one("certificate for the administrator", said("cert_issued", "10.1.1.5", fields{"requester": `CORP\trainee`, "upn": "administrator@corp.example", "purpose": "Client Authentication"})),
		one("camera signs in as administrator", said("network_flow", "10.1.1.5", fields{"device_id": "c", "device_type": "ip_camera", "protocol": "smb", "username": `CORP\backupadm`})),
	}
	for i, a := range loud {
		if a.name == "wider token" {
			loud[i].make = func(int) []core.SecurityEvent {
				return []core.SecurityEvent{
					said("token_exchange_request", outside, fields{"agent_id": "a", "user_id": "u", "scopes": []any{"calendar.read"}}),
					said("token_exchange_response", outside, fields{"agent_id": "a", "user_id": "u", "scopes": []any{"calendar.read", "mail.send"}, "success": true}),
				}
			}
		}
	}
	quiet := []attack{
		one("password not reported", said("device_connect", "10.1.1.5", fields{"device_id": "cam", "username": "svc-nvr"})),
		one("driver from its own folder", said("driver_load", "10.1.1.5", fields{"driver_name": "net.sys", "path": `C:\Windows\System32\drivers\net.sys`, "vendor_level": "signed"})),
		one("unit file from a package", said("persistence_created", "10.1.1.5", fields{"mechanism": "systemd", "path": "/usr/lib/systemd/system/nginx.service", "process_name": "dpkg"})),
		one("pull request title through env", said("pipeline_config_change", "", fields{"pipeline_name": "p", "pipeline_config": "on: pull_request\njobs:\n - env:\n     TITLE: ${{ github.event.pull_request.title }}\n   run: echo \"$TITLE\""})),
		one("ordinary request headers", said("http_request", outside, fields{"method": "GET", "path": "/admin-guide", "headers": "X-Request-Id: middleware"})),
		one("office range trusted from inside", said("config_change", "10.1.1.5", fields{"operation": "Update named location", "new_value": "45.89.127.0/24", "user": "h"})),
		one("agent waits for approval", said("agent_action", "10.1.1.5", fields{"agent_id": "a", "action": "db.query", "tool": "sql", "approval_required": true, "approval_given": false, "executed": false})),
		one("German bill, same account", mail("anbei die Rechnung, zahlbar innerhalb von 30 Tagen. Unsere Bankverbindung ist unverändert.", nil)),
		one("Spanish newsletter", mail("Abra su cuenta nueva y descubra ofertas de primavera.", nil)),
		one("TLS 1.3", said("tls_connection", "10.1.1.5", fields{"server_name": "s", "tls_version": "TLS 1.3"})),
		one("certificate for the same person", said("cert_issued", "10.1.1.5", fields{"requester": `CORP\anna`, "upn": "anna@corp.example", "purpose": "Client Authentication"})),
		one("device management asks for people", said("cert_issued", "10.1.1.5", fields{"requester": `CORP\svc-ndes`, "upn": "anna@corp.example", "purpose": "Client Authentication"})),
		one("camera writes to its recorder", said("network_flow", "10.1.1.5", fields{"device_id": "c", "device_type": "ip_camera", "protocol": "smb", "username": "recorder"})),
		{name: "backup program with its own key", n: 40, gap: time.Second, make: func(i int) []core.SecurityEvent {
			return []core.SecurityEvent{said("audit_log", outside, fields{"operation": "CopyObject", "user": "backup", "resource": fmt.Sprint("s3://b/", i), "content": "x-amz-server-side-encryption-customer-algorithm: AES256"})}
		}},
		{name: "some refused payments", n: 12, gap: time.Second, make: func(int) []core.SecurityEvent {
			return []core.SecurityEvent{said("api_request", outside, fields{"method": "POST", "path": "/pay", "status_code": 402, "reason": "card_declined"})}
		}},
		{name: "server behind its own way out", n: 1, make: func(int) []core.SecurityEvent {
			call := func(from, op string) core.SecurityEvent {
				e := said("audit_log", from, fields{"operation": op, "user": "assumed-role/web/i-07c1d9"})
				e.UserAgent = "aws-sdk-java/2.25"
				return e
			}
			return []core.SecurityEvent{call("10.60.12.4", "ListBuckets"), call(outside, "GetSecretValue")}
		}},
	}
	for _, a := range loud {
		t.Run(a.name, func(t *testing.T) {
			if ok, alerts := notice(t, a); !ok {
				t.Errorf("not noticed (%s)", alerts)
			}
		})
	}
	for _, a := range quiet {
		t.Run(a.name, func(t *testing.T) {
			if ok, alerts := notice(t, a); ok {
				t.Errorf("raised %s", alerts)
			}
		})
	}
}
