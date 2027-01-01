package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/maildomain"
)

func TestCertificateOutput(t *testing.T) {
	day := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	list := &maildomain.CertificateList{Domain: "company.example", Source: "crt.sh"}
	for i := range 60 {
		list.Certificates = append(list.Certificates, maildomain.Certificate{Names: []string{fmt.Sprintf("n%d.company.example", i), "b", "c", "d", "e", "f"}, Issuer: "Good CA", From: day, To: day.AddDate(0, 3, 0)})
	}
	show := func(a certificateAnswer, asJSON bool) string {
		var out bytes.Buffer
		writeCertificates(&out, a, asJSON)
		return out.String()
	}
	text := show(certificateAnswer{CertificateList: list, FirstLook: true}, false)
	wants(t, text, "60 certificates", "crt.sh", "the rest was not read", "2027-01-02 to 2027-04-02  n0.company.example, b, c, d and 2 more by Good CA", "10 more. Use --json", "first look")
	a := certificateAnswer{CertificateList: list, New: []maildomain.NewCertificate{
		{Name: "vpn.company.example", Issuer: "Other CA", From: day, KnownAs: []string{"Good CA"}},
		{Name: "pay.company.example", Issuer: "Good CA", From: day, FirstOne: true},
	}}
	text = show(a, false)
	wants(t, text, "vpn.company.example by Other CA (before: Good CA)", "pay.company.example by Good CA (no certificate before)", "somebody else controls that name")
	if strings.Contains(text, "n0.company.example") || strings.Contains(text, "earlier looks") {
		t.Error(text)
	}
	a.Strange = true
	wants(t, show(a, false), "The earlier looks did not ask crt.sh")
	wants(t, show(a, true), `"source": "crt.sh"`, `"new": [`, `"new_name": true`, `"earlier_issuers"`, `"other_service": true`)
}

func TestCertificateOptions(t *testing.T) {
	for _, args := range [][]string{
		{"company.example", "--remember", "x.json"}, {"company.example", "--certificates", "--list-names"}, {"company.example", "--certificates", "--age"}, {"company.example", "--certificates", "--report", "x"},
	} {
		if _, problems, code := agentCommand(t, "", append([]string{"check", "domain"}, args...)...); code == 0 || !strings.Contains(problems, "--") {
			t.Errorf("%v: %d %s", args, code, problems)
		}
	}
}
