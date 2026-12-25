package runtime

import "testing"

func TestEncodedPowerShellCommandLine(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       bool
	}{
		{"powershell", "powershell -nop -w hidden -enc SQBFAFgAIAA=", true},
		{"powershell.exe", `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand SQBFAFgAIAA=`, true},
		{"pwsh", "pwsh -e SQBFAFgAIAA=", true},
		{"", "powershell /ec SQBFAFgAIAA=", true},
		{"powershell", "powershell -Encoding utf8 -File report.ps1", false},
		{"powershell", "powershell Get-Content a.txt -Encoding Unicode1", false},
		{"powershell", "powershell -ExecutionPolicy RemoteSigned -File a.ps1", false},
		{"grep", "grep -e SQBFAFgAIAA= notes.txt", false},
	} {
		if got := isEncodedPowerShell(c.name, c.line); got != c.want {
			t.Errorf("%q: got %v", c.line, got)
		}
	}
}
