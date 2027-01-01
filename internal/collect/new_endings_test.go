package collect

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
)

// Each tool has its own words for a file that was encrypted and renamed.
func TestRenamedFilesReachTheRansomwareCheck(t *testing.T) {
	kinds := []string{"docx", "xlsx", "jpg"}
	for name, tool := range map[string]struct {
		parse     func(record) ([]*core.SecurityEvent, bool)
		now, gone string
	}{
		"sysmon": {parseSysmon,
			`{"winlog":{"event_id":"11","provider_name":"Microsoft-Windows-Sysmon","computer_name":"pc1","event_data":{"Image":"C:\\x\\a.exe","ProcessId":"812","TargetFilename":"C:\\d\\%s.k7x2q"}}}`,
			`{"winlog":{"event_id":"26","provider_name":"Microsoft-Windows-Sysmon","computer_name":"pc1","event_data":{"Image":"C:\\x\\a.exe","ProcessId":"812","TargetFilename":"C:\\d\\%s"}}}`},
		"osquery": {parseOsquery,
			`{"name":"files","hostIdentifier":"pc1","action":"added","columns":{"target_path":"/d/%s.k7x2q","action":"MOVED_TO"}}`,
			`{"name":"files","hostIdentifier":"pc1","action":"added","columns":{"target_path":"/d/%s","action":"MOVED_FROM"}}`},
		"wazuh": {parseWazuh,
			`{"rule":{"level":5,"description":"File added to the system.","id":"554"},"agent":{"name":"pc1"},"syscheck":{"path":"/d/%s.k7x2q","event":"added"}}`,
			`{"rule":{"level":7,"description":"File deleted.","id":"553"},"agent":{"name":"pc1"},"syscheck":{"path":"/d/%s","event":"deleted"}}`},
	} {
		module := ransomware.New()
		pipeline := startModule(t, module, map[string]any{})
		for n := range 40 {
			for _, line := range []string{tool.now, tool.gone} {
				var r record
				if err := json.Unmarshal(fmt.Appendf(nil, line, fmt.Sprintf("a%d.%s", n, kinds[n%3])), &r); err != nil {
					t.Fatal(err)
				}
				events, ok := tool.parse(r)
				if !ok {
					t.Fatalf("%s: line refused", name)
				}
				for _, e := range events {
					if err := module.HandleEvent(e); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		if got := alertTypes(pipeline); got["strange_ending"] != 1 || len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}
}
