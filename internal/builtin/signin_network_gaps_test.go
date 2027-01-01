package builtin

import (
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func seen(kind, from, agent string, d fields) core.SecurityEvent {
	return core.SecurityEvent{Type: kind, SourceIP: from, UserAgent: agent, Details: d}
}

func each(name, want string, n int, gap time.Duration, one func(i int) []core.SecurityEvent) pair {
	return pair{name, want, attack{name: name, n: n, gap: gap, make: one}}
}

func TestSignInGaps(t *testing.T) {
	const out, in = "45.89.127.12", "10.1.1.5"
	home := func(i int) string { return fmt.Sprintf("94.41.%d.17", i) }
	sprayed := func(i int) core.SecurityEvent {
		return seen("login_failure", home(i), "curl-like/1", fields{"username": fmt.Sprint("p", i), "reason": "invalid_password", "tls_fingerprint": "t13d1516h2_aaaa"})
	}
	// A guesser and a phone differ only in what they are and how they keep time.
	retries := func(name, want, agent string, pause func(i int) time.Duration) pair {
		return each(name, want, 25, 0, func(i int) []core.SecurityEvent {
			time.Sleep(pause(i))
			kind := "login_failure"
			if i == 24 {
				kind = "login_success"
			}
			return []core.SecurityEvent{seen(kind, out, agent, fields{"username": "anna", "reason": "invalid_password"})}
		})
	}
	code := func(app, agent, scope string) core.SecurityEvent {
		return seen("oauth_token", out, agent, fields{"username": "anna", "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "app_name": app, "scopes": []any{scope, "offline_access"}, "country_code": "RU"})
	}
	saml := func(agent, until string, more fields) core.SecurityEvent {
		claims := fields{"NotBefore": "2026-12-01T00:00:00Z", "NotOnOrAfter": until}
		for k, v := range more {
			claims[k] = v
		}
		return seen("saml_response", out, agent, fields{"username": "globaladmin@corp.example", "claims": map[string]any(claims)})
	}
	xml := func(until string) string {
		return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a"><saml:Conditions NotBefore="2026-12-01T00:00:00Z" NotOnOrAfter="` + until + `"/></saml:Assertion></samlp:Response>`
	}
	token := func(d fields) core.SecurityEvent { return seen("jwt_validation", out, "curl/8", d) }
	reset := func(more fields) core.SecurityEvent {
		d := fields{"username": "s.lind", "user_id": "00u9"}
		for k, v := range more {
			d[k] = v
		}
		return said("password_reset", in, d)
	}
	passkey := said("passkey_register", out, fields{"username": "s.lind", "status": "success"})
	factor := said("user_updated", out, fields{"username": "s.lind", "user_id": "00u9", "actor": "s.lind", "actor_id": "00u9", "action": "user.mfa.factor.activate"})

	tell(t, []pair{
		many("one program, a new address for each account", "password_spray", 30, 7*time.Minute, sprayed),
		each("everyone mistypes once, then gets in", "", 30, 7*time.Minute, func(i int) []core.SecurityEvent {
			ok := sprayed(i)
			ok.Type = "login_success"
			return []core.SecurityEvent{sprayed(i), ok}
		}),
		each("a browser that most people get in with", "", 100, 3*time.Minute, func(i int) []core.SecurityEvent {
			e := sprayed(i)
			if i%4 != 0 {
				e.Type, e.Details["username"] = "login_success", fmt.Sprint("fine", i)
			}
			return []core.SecurityEvent{e}
		}),

		retries("mail program with an old password", "", "iPhone Mail (22F76)", func(int) time.Duration { return 5 * time.Minute }),
		retries("guesser with an uneven pace, as a mail program", "post_bruteforce_login", "iPhone Mail (22F76)", func(i int) time.Duration { return time.Duration(200+i*37%200) * time.Second }),
		retries("evenly paced script", "HIGH post_bruteforce_login", "python-requests/2", func(int) time.Duration { return 5 * time.Minute }),

		story("script gets a mail token in the name of an Office program", "HIGH device_code_takeover", code("Microsoft Office", "python-httpx/0.28", "Mail.ReadWrite")),
		story("command line tool without mail rights", "", code("Microsoft Azure CLI", "python-requests/2", "user_impersonation")),
		story("own script, mail rights, nothing read", "", code("Mail Archiver", "Python-urllib/3.12", "Mail.Read")),
		story("a television signs in", "", code("Microsoft Office", "Mozilla/5.0", "Mail.Read")),
		each("own app of a script, then reads everything", "HIGH device_code_takeover", 30, time.Second, func(i int) []core.SecurityEvent {
			if i == 0 {
				return []core.SecurityEvent{code("Sync", "python-requests/2", "Mail.Read")}
			}
			return []core.SecurityEvent{said("token_usage", out, fields{"username": "anna", "action": "graph_messages_list"})}
		}),

		story("answer valid for ten days", "HIGH saml_suspicious_claims", saml("Mozilla/5.0", "2026-12-11T00:00:00Z", nil)),
		story("answer for an hour, started at the identity provider", "", saml("Mozilla/5.0", "2026-12-01T01:00:00Z", fields{"InResponseTo": ""})),
		story("script posts an unasked answer for an administrator", "HIGH saml_suspicious_claims", saml("python-requests/2", "2026-12-01T01:00:00Z", fields{"InResponseTo": ""})),
		story("long validity in the XML itself", "saml_suspicious_claims", said("saml_response", out, fields{"username": "bo", "saml_response": xml("2026-12-09T00:00:00Z")})),

		story("unsigned token accepted", "CRITICAL unsigned_token", token(fields{"claims": map[string]any{"alg": "None"}, "status": "accepted"})),
		story("unsigned token, told only in the reason", "unsigned_token", token(fields{"reason": "alg=none"})),
		story("unsigned token refused", "", token(fields{"alg": "none", "status": "rejected", "reason": "alg none is not allowed"})),
		story("signed token", "", token(fields{"algorithm": "RS256", "status": "accepted"})),

		story("help desk reset without a name, then a passkey", "HIGH account_handover",
			said("password_changed", in, fields{"username": "s.lind", "method": "helpdesk_reset", "action": "reset"}),
			said("mfa_attempt", in, fields{"username": "s.lind", "action": "factor_removed_all", "method": "helpdesk", "status": "success"}),
			passkey),
		story("identity provider records of the same", "HIGH account_handover",
			reset(fields{"actor": "it.desk", "action": "user.account.reset_password"}), factor),
		story("own reset under the mail address, then a passkey", "", reset(fields{"actor": "s.lind@corp.example"}), passkey),
		story("expired password, then a passkey", "", reset(fields{"actor": "system"}), passkey),
		story("temporary password replaced by the caller first", "HIGH account_handover",
			reset(fields{"initiated_by": "it.desk"}),
			said("password_changed", out, fields{"username": "s.lind", "user_id": "00u9", "actor": "s.lind"}),
			factor),
		story("own reset in the identity provider", "", reset(fields{"actor": "s.lind", "actor_id": "00u9", "action": "user.account.reset_password"}), factor),
		story("factor removed, not added", "LOW mfa_removed", reset(fields{"actor": "it.desk"}),
			said("user_updated", out, fields{"username": "s.lind", "user_id": "00u9", "action": "user.mfa.factor.deactivate"})),
	})
}

func TestNetworkGaps(t *testing.T) {
	const out, desk, server, dc = "194.26.29.110", "10.30.5.88", "10.12.0.77", "10.0.0.10"
	half := func(i int) core.SecurityEvent {
		return sent("network_connection", out, "52.29.44.10", fields{"dest_port": 20, "protocol": "tcp", "packet_anomalies": []any{"syn_without_ack"}})
	}
	share := func(name, user string) func(int) core.SecurityEvent {
		return func(i int) core.SecurityEvent {
			return sent("network_connection", desk, fmt.Sprintf("10.30.6.%d", i), fields{"dest_port": 445, "protocol": "tcp", "service_name": name, "username": user})
		}
	}
	ticket := func(service string) core.SecurityEvent {
		return sent("network_connection", desk, dc, fields{"auth_protocol": "kerberos", "ticket_type": "TGS-REQ", "encryption_type": "RC4-HMAC", "service_name": service, "username": "k", "dest_port": 88})
	}
	tunnel := sent("network_connection", server, "167.99.41.200", fields{"dest_port": 443, "dest_host": "x.example.net", "service_name": "reverse-tunnel"})
	control := func(port int) core.SecurityEvent {
		return sent("network_connection", server, "10.0.0.11", fields{"dest_port": port, "username": "administrator"})
	}
	copyAll := func(from, user string) core.SecurityEvent {
		return sent("network_connection", from, dc, fields{"protocol": "dcerpc", "service_name": "drsuapi", "technique": "DsGetNCChanges", "username": user, "dest_host": "dc01.corp.example"})
	}

	tell(t, []pair{
		many("two hundred half-open connections in a minute", "half_open_flood", 200, 200*time.Millisecond, half),
		many("a few half-open connections", "", 60, 200*time.Millisecond, half),
		each("half-open connections spread over hours", "", 150, 0, func(i int) []core.SecurityEvent {
			time.Sleep(time.Duration(20+i*37%90) * time.Second) // no beat that looks like a beacon
			return []core.SecurityEvent{half(i)}
		}),

		many("laptop opens shares everywhere", "HIGH share_sweep", 120, 500*time.Millisecond, share("smb", "t.berger")),
		many("a team's few servers", "", 30, time.Second, share("smb", "t.berger")),
		many("vulnerability scanner named by the sensor", "", 120, time.Second, share("nessus-weekly", "")),
		many("a person with a scanner's name on the record", "share_sweep", 120, time.Second, share("nessus-weekly", "t.berger")),

		many("tickets for many services in network records", "kerberoasting", 12, time.Second, func(i int) core.SecurityEvent { return ticket(fmt.Sprintf("MSSQLSvc/db%d", i)) }),
		many("an old program and its one service", "", 12, time.Second, func(int) core.SecurityEvent { return ticket("cifs/nas") }),

		story("tunnel, then remote desktop", "tunnel_remote_access", tunnel, control(3389)),
		story("remote desktop without a tunnel", "", control(3389)),
		story("tunnel host asks an internal web page", "", tunnel, control(443)),

		story("a laptop copies the directory", "CRITICAL dcsync", copyAll(desk, "j.ortiz-adm")),
		story("a laptop's computer account copies the directory", "CRITICAL dcsync", copyAll(desk, "LAPTOP7$")),
		story("controller to controller by name", "", copyAll("10.0.0.11", "DC02$")),
		each("a known controller copies, no account named", "", 4, time.Second, func(i int) []core.SecurityEvent {
			if i < 3 {
				return []core.SecurityEvent{sent("network_connection", fmt.Sprintf("10.0.3.%d", i), "10.0.0.11", fields{"dest_port": 88, "auth_protocol": "kerberos"})}
			}
			return []core.SecurityEvent{copyAll("10.0.0.11", "")}
		}),
	})
}

func TestDeviceCodeFromANewCountry(t *testing.T) {
	const out = "45.89.127.12"
	before := said("login_success", "80.152.10.7", fields{"username": "anna", "country": "DE"})
	code := func(kind, country string) core.SecurityEvent {
		return seen(kind, out, "Mozilla/5.0", fields{"username": "anna", "auth_method": "device_code", "scopes": "Files.Read.All", "country": country})
	}
	tell(t, []pair{
		story("token goes to a country never used", "device_code_takeover", before, code("oauth_token", "RU")),
		story("the same told as a sign-in", "device_code_takeover", before, code("login_success", "RU")),
		story("token stays at home", "", before, code("oauth_token", "DE")),
	})
}
