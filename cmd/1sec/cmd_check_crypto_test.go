package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/cryptoscan"
)

func TestCryptoReports(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	reports := []cryptoscan.Report{{Kind: "tls", Target: "a.test:443", Gaps: []string{"SSLv3 cannot be tested"}, Findings: []cryptoscan.Finding{
		{ID: "tls-connection", Status: cryptoscan.Pass, Detail: "TLS 1.3"},
		{ID: "cert-dates", Status: cryptoscan.Fail, Severity: cryptoscan.Critical, Detail: "ran out", Fix: "Renew it."},
		{ID: "cert-chain", Status: cryptoscan.NotKnown, Detail: "no list", Fix: "Name a CA file."},
	}}}
	var table, data bytes.Buffer
	writeCryptoReports(&table, FormatTable, reports)
	for _, want := range []string{"TLS of a.test:443", "FAIL critical", "UNKNOWN", "Renew it.", "Name a CA file.", "SSLv3 cannot be tested", "1 pass, 1 fail, 1 unknown. Unknown is not a pass."} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("%q is missing in\n%s", want, table.String())
		}
	}
	writeCryptoReports(&data, FormatJSON, reports)
	var doc struct {
		Reports []cryptoscan.Report
		Summary map[string]int
	}
	if err := json.Unmarshal(data.Bytes(), &doc); err != nil || doc.Summary["fail"] != 1 || doc.Reports[0].Findings[1].Fix != "Renew it." {
		t.Errorf("%v %s", err, data.String())
	}
}

func TestCryptoPlanOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var empty, full bytes.Buffer
	writeCryptoPlan(&empty, FormatJSON, nil, cryptoscan.PlanSource)
	if !strings.Contains(empty.String(), `"steps": []`) {
		t.Error(empty.String())
	}
	writeCryptoPlan(&full, FormatTable, cryptoscan.Plan([]cryptoscan.Report{{Target: "a.test:443", Findings: []cryptoscan.Finding{{ID: "tls-hybrid-exchange", Title: "Key exchange", Status: cryptoscan.Fail, Fix: "Update it."}}}}), cryptoscan.PlanSource)
	for _, want := range []string{"2. Turn on key exchange", "a.test:443", "Do: Update it.", "NIST IR 8547"} {
		if !strings.Contains(full.String(), want) {
			t.Errorf("%q is missing in\n%s", want, full.String())
		}
	}
}

func TestOtherChecksStayWhereTheyWere(t *testing.T) {
	for _, args := range [][]string{nil, {"--host"}, {"--json"}, {"TLS"}} {
		if cryptoCheck(args) || cryptoExport(args) {
			t.Errorf("%v was taken", args)
		}
	}
}
