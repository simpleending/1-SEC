package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// cmdEnforceUndo removes the block of one address or range.
func cmdEnforceUndo(args []string) {
	fs := flag.NewFlagSet("enforce undo", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("name one blocked address, range or moved mail, for example: 1sec enforce undo 203.0.113.5")
	}
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	if err := undoBlock(base, resolveAPIKey(*apiKey, *configPath), fs.Arg(0), os.Stdout); err != nil {
		errorf("%v", err)
	}
}

func undoBlock(base, key, address string, out io.Writer) error {
	if strings.HasPrefix(address, core.MailIDPrefix) {
		if _, err := apiPost(base+"/api/v1/enforce/rollback/"+url.PathEscape(address), nil, key, 70*time.Second); err != nil {
			return fmt.Errorf("the mail could not be put back: %w", err)
		}
		fmt.Fprintf(out, "%s The mail is back in its mailbox. 1-SEC does not move it again.\n", green("✓"))
		return nil
	}
	wanted, err := core.ParseAddressRange(address)
	if err != nil {
		return fmt.Errorf("%q is not an address such as 203.0.113.5 or a range such as 203.0.113.0/24", shortLine(address, 60))
	}
	target := wanted.String()
	if wanted.IsSingleIP() {
		target = wanted.Addr().String()
	}
	body, err := apiGet(base+"/api/v1/enforce/history?limit=10000", key, 15*time.Second)
	if err != nil {
		return err
	}
	var history struct {
		Records []struct {
			ID, Action, Status, Target string
			Rollback                   *struct{} `json:"rollback"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &history); err != nil {
		return fmt.Errorf("reading the history: %w", err)
	}
	// An address can be blocked alone and also with its network, so all of them end.
	var ended []string
	seen, already := map[string]bool{}, false
	for _, r := range history.Records { // newest first
		if r.Action != "block_ip" || r.Status != "SUCCESS" || seen[r.Target] {
			continue
		}
		network, err := core.ParseAddressRange(r.Target)
		if r.Target != target && (err != nil || !wanted.IsSingleIP() || !network.Contains(wanted.Addr())) {
			continue
		}
		seen[r.Target] = true
		if r.Rollback != nil {
			already = true
			continue
		}
		if _, err := apiPost(base+"/api/v1/enforce/rollback/"+r.ID, nil, key, 30*time.Second); err != nil {
			return fmt.Errorf("the block of %s could not be removed: %w", oneLine(r.Target), err)
		}
		ended = append(ended, oneLine(r.Target))
	}
	if len(ended) == 0 {
		if already {
			return fmt.Errorf("the last block of %s was already taken back", target)
		}
		// The history starts with the engine, but a block can be older.
		body, err := apiPost(base+"/api/v1/enforce/rollback/"+target, nil, key, 30*time.Second)
		if err != nil {
			return fmt.Errorf("the block of %s could not be removed: %w", target, err)
		}
		var answer struct {
			Target string `json:"target"`
		}
		if json.Unmarshal(body, &answer) == nil && answer.Target != "" {
			ended = append(ended, oneLine(answer.Target))
		}
	}
	fmt.Fprintf(out, "%s The block of %s is removed. 1-SEC can block it again after new attacks.\n", green("✓"), target)
	for _, other := range ended {
		if other != target && strings.Contains(other, "/") {
			fmt.Fprintf(out, "  It was blocked with %s, and that whole block ended too.\n", other)
		}
	}
	if !wanted.IsSingleIP() {
		fmt.Fprintln(out, "  Addresses in it that attacked stay blocked on their own until their time is over. A person can block the range again at any time; 1-SEC does not do it by itself for a day.")
	}
	return nil
}
