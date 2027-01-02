package collect

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// sqlXML is a record as SQL Server writes it: the texts have no names.
func sqlXML(provider string, id int, texts ...string) string {
	text := windowsXML(applicationLog, provider, id, 7, time.Now())
	data := ""
	for _, t := range texts {
		data += "<Data>" + xmlText(t) + "</Data>"
	}
	return strings.Replace(text, "<EventData>", "<EventData>"+data+"<Binary>184800000E000000</Binary>", 1)
}

func TestSQLServerSignIns(t *testing.T) {
	const wrong, client = " Reason: Password did not match that for the login provided.", " [CLIENT: 203.0.113.9]"
	for name, tc := range map[string]struct {
		record string
		want   string
	}{
		"wrong password":   {sqlXML("MSSQLSERVER", 18456, "sa", wrong, client), "auth_failure sa 203.0.113.9 MSSQLSERVER"},
		"named instance":   {sqlXML("MSSQL$SQLEXPRESS", 18456, "sa", wrong, client), "auth_failure sa 203.0.113.9 SQLEXPRESS"},
		"German":           {sqlXML("MSSQLSERVER", 18456, "sa", " Ursache: Das Kennwort stimmt nicht.", client), "auth_failure sa 203.0.113.9 MSSQLSERVER"},
		"this computer":    {sqlXML("MSSQLSERVER", 18456, "sa", wrong, " [CLIENT: <local machine>]"), "auth_failure sa  MSSQLSERVER"},
		"locked":           {sqlXML("MSSQLSERVER", 18486, "sa", client), "auth_failure sa 203.0.113.9 MSSQLSERVER"},
		"with SQL":         {sqlXML("MSSQLSERVER", 18454, "app", client), "auth_success app 203.0.113.9 MSSQLSERVER"},
		"with Windows":     {sqlXML("MSSQLSERVER", 18453, `CORP\ana`, " [CLIENT: fe80::1%4]"), `auth_success CORP\ana fe80::1 MSSQLSERVER`},
		"address as name":  {sqlXML("MSSQLSERVER", 18456, "x [CLIENT: 192.0.2.1]", wrong, client), "auth_failure x [CLIENT: 192.0.2.1] 203.0.113.9 MSSQLSERVER"},
		"another program":  {sqlXML("Backup", 18456, "sa", wrong, client), ""},
		"no address":       {sqlXML("MSSQLSERVER", 18456, "sa", wrong), ""},
		"nothing in there": {sqlXML("MSSQLSERVER", 18456), ""},
	} {
		r := decodeWindowsRecord(tc.record)
		if r == nil {
			t.Fatal(name)
		}
		got := ""
		for _, e := range newWindowsParser("windows", []string{"sqlserver"}).parse(r, time.Now(), &WindowsLogStatus{}, func(f func()) { f() }) {
			instance, _ := e.Details["instance"].(string)
			got += fmt.Sprintf("%s %v %s %s", e.Type, e.Details["username"], e.SourceIP, instance)
			if !e.ObservationOnly || e.Details["service"] != "sqlserver" {
				t.Error(name, e)
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
