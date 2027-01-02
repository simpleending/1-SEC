package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeMail(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const forgedMail = `Received: from bulk.elsewhere.example by mx.harborline.example with ESMTP
Authentication-Results: mx.harborline.example; spf=fail smtp.mailfrom=bulk.elsewhere.example; dmarc=fail (p=reject) header.from=harborline.example
From: Tom <tom@harborline.example>
To: anna@harborline.example
Subject: private subject

Private words. The plan is on the intranet.
`

func TestCheckMail(t *testing.T) {
	path := writeMail(t, "a.mbox", "From x Mon\n"+forgedMail+"\nFrom y Mon\nFrom: li@partner.example\nTo: anna@harborline.example\nSubject: Hi\n\nSee you.\n\nFrom z Mon\nbroken\n")
	report, err := checkMail(path, map[string]any{"mail": map[string]any{"servers": []any{"mx.harborline.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Messages != 2 || report.Look != 1 || report.Failed != 1 || report.Results[0].Checked != "failed" || report.Results[0].Findings[0].Type != "own_domain_forged" || report.Results[1].Checked != "unknown" {
		t.Errorf("%+v", report)
	}
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		writeMailReport(&out, report, asJSON)
		text := out.String()
		if strings.Contains(strings.ToLower(text), "private") || !strings.Contains(text, "tom@harborline.example") {
			t.Errorf("output: %s", text)
		}
		if asJSON && !json.Valid(out.Bytes()) {
			t.Error("no JSON")
		}
		if !asJSON && !strings.Contains(text, "2 messages read, 1 need a look, 0 in part, 1 not readable.") {
			t.Errorf("the sum is missing: %s", text)
		}
	}
	// Nobody named the server, so its line proves nothing.
	report, err = checkMail(path, map[string]any{})
	if err != nil || report.Look != 0 || report.Results[0].Checked != "unknown" {
		t.Errorf("%+v %v", report, err)
	}
	if _, err := checkMail(path, map[string]any{"mail": map[string]any{"server": []any{"x"}}}); err == nil {
		t.Error("a wrong setting was accepted")
	}
	if _, err := checkMail(filepath.Join(t.TempDir(), "none"), map[string]any{}); err == nil {
		t.Error("a missing file is no error")
	}
}

// What "1sec check mail" and its relatives add to the completion scripts.
var checkThingCompletions = map[string]string{
	"bash": `    if [[ "${COMP_WORDS[1]}" == check && "${COMP_WORDS[2]}" =~ ^(mail|media|domain|directory|services)$ && COMP_CWORD -gt 2 ]]; then
        case "${cur}" in
            --*) COMPREPLY=( $(compgen -W "--server --selector --no-look-alikes --age --list-names --report --certificates --remember --dns-server --user --ldif --starttls --ca-file --base --ordinary --root --json --format --config" -- "${cur}") ) ;;
            *) COMPREPLY=( $(compgen -f -- "${cur}") ) ;;
        esac
        return 0
    fi
`,
	"zsh": `                    (( CURRENT == 2 )) && _values 'one thing' 'mail[Look for fraud in mail files]' 'media[Show what a file says about its origin]' 'domain[Say who can write mail in your name]' 'directory[Check the settings of an Active Directory]' 'services[Check the settings of database and web servers]'
                    (( CURRENT > 2 )) && [[ $words[2] == (mail|media|domain|directory|services) ]] && _arguments '*:file:_files' '--server:value:' '--selector:value:' '--no-look-alikes' '--age' '--list-names' '--report:file:_files' '--certificates' '--remember:file:_files' '--dns-server:value:' '--user:value:' '--ldif:file:_files' '--starttls' '--ca-file:file:_files' '--base:value:' '--ordinary' '--root:folder:_files -/' && return
`,
	"fish": `complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a mail -d 'Look for fraud in mail files'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a media -d 'Show what a file says about its origin'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a domain -d 'Say who can write mail in your name'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l server -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l selector -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l no-look-alikes
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l age
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l list-names
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l certificates
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l remember -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l report -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l dns-server -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a directory -d 'Check the settings of an Active Directory'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l user -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ldif -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l base -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ordinary
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a services -d 'Check the settings of database and web servers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l root -r
`,
	"powershell": `                @('mail', 'media', 'domain', 'directory', 'services', '--server', '--selector', '--no-look-alikes', '--age', '--list-names', '--report', '--certificates', '--remember', '--dns-server', '--user', '--ldif', '--starttls', '--ca-file', '--base', '--ordinary', '--root') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
`,
}
