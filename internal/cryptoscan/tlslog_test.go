package cryptoscan

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Records in the form that the manuals of Suricata and Zeek show.
func TestTLSLog(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for name, tt := range map[string]struct{ record, events string }{
		"Suricata with a certificate": {`{"event_type":"tls","src_ip":"10.0.0.1","tls":{"subject":"C=US, O=Shop, CN=shop.test","issuerdn":"C=US, O=Test CA, CN=Test CA","serial":"0C:00","fingerprint":"4f:a4","sni":"www.shop.test","version":"TLSv1","notbefore":"2026-01-04T10:48:43","notafter":"2026-12-31T00:00:00"}}`,
			`[{tls_connection map[server_name:www.shop.test tls_version:TLS 1.0]} {certificate_event map[days_until_expiry:-2 domain:www.shop.test fingerprint:4f:a4 issuer:C=US, O=Test CA, CN=Test CA lifetime_days:360 server_name:www.shop.test]}]`},
		"Suricata with TLS 1.3": {`{"event_type":"tls","tls":{"sni":"shop.test","version":"TLS 1.3","ja3":{},"ja4":"t13d"}}`, `[{tls_connection map[server_name:shop.test tls_version:TLS 1.3]}]`},
		"Zeek ssl.log": {`{"ts":1,"uid":"C1","id.orig_h":"10.0.0.1","version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA","curve":"secp256r1","server_name":"old.test","resumed":false,"established":true}`,
			`[{tls_connection map[cipher_suite:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA key_exchange:secp256r1 server_name:old.test tls_version:TLS 1.2]}]`},
		"Zeek hybrid": {`{"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"X25519MLKEM768"}`, `[{tls_connection map[cipher_suite:TLS_AES_128_GCM_SHA256 key_exchange:X25519MLKEM768 tls_version:TLS 1.3]}]`},
		"Zeek x509.log": {`{"ts":1,"fingerprint":"ab12","certificate.version":3,"certificate.subject":"CN=shop.test,O=Shop","certificate.issuer":"CN=CA","certificate.not_valid_before":1700000000,"certificate.not_valid_after":1798977600,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha1WithRSAEncryption","certificate.key_type":"rsa","certificate.key_length":1024,"san.dns":["www.shop.test"]}`,
			`[{certificate_event map[days_until_expiry:2 domain:www.shop.test fingerprint:ab12 issuer:CN=CA key_algorithm:rsa key_size:1024 lifetime_days:1145 signature_algorithm:sha1WithRSAEncryption]}]`},
		"Suricata alert":    {`{"event_type":"alert","tls":{"version":"TLSv1"}}`, "[]"},
		"Zeek conn.log":     {`{"uid":"C1","proto":"tcp","service":"ssl"}`, "[]"},
		"unknown version":   {`{"event_type":"tls","tls":{"version":"0x7f1c"}}`, "[]"},
		"failed handshake":  {`{"server_name":"x.test","established":false}`, "[]"},
		"date out of range": {`{"certificate.subject":"CN=a","certificate.not_valid_after":1e300}`, "[]"},
		"wrong types":       {`{"event_type":"tls","tls":{"version":5,"sni":[],"notafter":{}}}`, "[]"},
	} {
		var record map[string]any
		if err := json.Unmarshal([]byte(tt.record), &record); err != nil {
			t.Fatal(name, err)
		}
		if got := fmt.Sprint(TLSLog(record, now)); got != tt.events {
			t.Errorf("%s: %s", name, got)
		}
	}
}
