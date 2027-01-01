package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/auth"
)

type passwordRow struct {
	Line int    `json:"line"`
	Name string `json:"name,omitempty"`
	auth.LeakAnswer
}

const maxPasswordRows = 1_000_000

// cmdCheckPasswords looks up a file of password hashes in the list of leaked
// passwords. The hashes are never printed.
func cmdCheckPasswords(configPath, file string, outFmt OutputFormat) {
	cfg, err := core.LoadConfig(configPath)
	if err != nil {
		errorf("loading config: %v", err)
	}
	leaked, err := auth.NewLeakedPasswords(cfg.GetModuleSettings(auth.ModuleName))
	if err != nil {
		errorf("auth_fortress.settings.%v", err)
	}
	if leaked == nil {
		errorf("set auth_fortress.settings.leaked_passwords.hash_file in %s first; see docs/identity.md", configPath)
	}
	in := io.Reader(os.Stdin)
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			errorf("%v", err)
		}
		defer f.Close()
		in = f
	}
	rows, err := checkPasswords(context.Background(), leaked, in)
	if err != nil {
		errorf("%v", err)
	}
	count := map[string]int{}
	for _, row := range rows {
		count[row.Answer]++
	}
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(map[string]any{"passwords": rows, "total": len(rows), "summary": count}, "", "  ")
		fmt.Println(string(data))
	} else {
		tbl := NewTable(os.Stdout, "LINE", "NAME", "ANSWER", "SEEN", "REASON")
		for _, row := range rows {
			if row.Answer != "not_found" {
				tbl.AddRow(fmt.Sprint(row.Line), row.Name, row.Answer, fmt.Sprint(row.Seen), row.Reason)
			}
		}
		tbl.Render()
		fmt.Printf("\n%d checked: %d found, %d not found, %d unknown. Only found and unknown are listed.\n", len(rows), count["found"], count["not_found"], count["unknown"])
		fmt.Println("Found means that many people know this password. It does not mean that the account was broken into.")
	}
	if count["found"] > 0 {
		os.Exit(1)
	}
}

// looksLikeHash keeps the first half of an LM:NT pair out of the output.
var looksLikeHash = regexp.MustCompile(`^(\$|\{|(0x)?[0-9A-Fa-f]{32,}$)`)

// checkPasswords reads one hash in each line, alone or after a name. In lines
// with more fields, such as name:number:LM:NT:::, the last hash counts.
func checkPasswords(ctx context.Context, leaked *auth.LeakedPasswords, in io.Reader) ([]passwordRow, error) {
	rows := []passwordRow{}
	lines := bufio.NewScanner(in)
	for n := 1; lines.Scan(); n++ {
		text := strings.TrimSpace(lines.Text())
		if text == "" || text[0] == '#' {
			continue
		}
		if len(rows) == maxPasswordRows {
			return nil, fmt.Errorf("the file has more than %d hashes", maxPasswordRows)
		}
		fields := strings.Split(text, ":")
		row := passwordRow{Line: n, LeakAnswer: auth.LeakAnswer{Answer: "unknown", Reason: "no SHA-1 or NTLM hash in this line"}}
		for i := len(fields) - 1; i >= 0; i-- {
			if answer, err := leaked.Check(ctx, fields[i]); err == nil {
				row.LeakAnswer = answer
				if i > 0 && !looksLikeHash.MatchString(strings.TrimSpace(fields[0])) {
					row.Name = fields[0]
				}
				break
			}
		}
		rows = append(rows, row)
	}
	if lines.Err() != nil {
		return nil, fmt.Errorf("reading the file of hashes: %w", lines.Err())
	}
	return rows, nil
}
