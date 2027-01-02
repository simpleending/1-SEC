package collect

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// sqlClient is the last text of a record: where the sign-in came from. Only the
// server fills it, and it is the same in every language.
var sqlClient = regexp.MustCompile(`^\s*\[CLIENT: ([^\]]*)\]\s*$`)

// sqlServer reads the sign-ins of Microsoft SQL Server from the Application log.
// The numbers and texts are those of its table sys.messages. The name comes from
// whoever signs in, and every program may write into this log under any name, so
// these events never block an address.
func (p *windowsParser) sqlServer(r *windowsRecord) *core.SecurityEvent {
	provider := strings.ToUpper(r.event.System.Provider.Name)
	instance, named := strings.CutPrefix(provider, "MSSQL$")
	fields := r.event.EventData.Data
	if provider != "MSSQLSERVER" && !named || len(fields) < 2 {
		return nil
	}
	from := sqlClient.FindStringSubmatch(fields[len(fields)-1].Value)
	if from == nil {
		return nil
	}
	user := strings.TrimSpace(fields[0].Value)
	kind, severity, said := "auth_failure", core.SeverityMedium, "SQL Server refused a sign-in"
	if r.id == 18453 || r.id == 18454 {
		kind, severity, said = "auth_success", core.SeverityInfo, "sign-in at SQL Server"
	}
	event := p.event(r, kind, said, "username", user, "service", "sqlserver", "instance", instance)
	event.Severity, event.SourceIP = severity, windowsAddress(strings.TrimSpace(from[1]))
	return event
}
