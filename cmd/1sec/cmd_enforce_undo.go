package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

// cmdEnforceUndo removes the block of one address, or takes back one record.
func cmdEnforceUndo(args []string) {
	fs := flag.NewFlagSet("enforce undo", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("name one blocked address, for example: 1sec enforce undo 203.0.113.5")
	}
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	if err := undoBlock(base, resolveAPIKey(*apiKey, *configPath), fs.Arg(0), os.Stdout); err != nil {
		errorf("%v", err)
	}
}

func undoBlock(base, key, address string, out io.Writer) error {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return fmt.Errorf("%q is not an address such as 203.0.113.5", shortLine(address, 60))
	}
	target := ip.Unmap().String()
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
	for _, r := range history.Records { // newest first
		if r.Action != "block_ip" || r.Status != "SUCCESS" {
			continue
		}
		network, err := netip.ParsePrefix(r.Target) // an IPv6 address can be blocked with its network
		if r.Target != target && (err != nil || !network.Contains(ip.Unmap())) {
			continue
		}
		if r.Rollback != nil {
			return fmt.Errorf("the last block of %s was already taken back", target)
		}
		if _, err := apiPost(base+"/api/v1/enforce/rollback/"+r.ID, nil, key, 30*time.Second); err != nil {
			return fmt.Errorf("the block of %s could not be removed: %w", target, err)
		}
		fmt.Fprintf(out, "%s The block of %s is removed. 1-SEC can block it again after new attacks.\n", green("✓"), target)
		return nil
	}
	// The history starts with the engine, but a block can be older.
	if _, err := apiPost(base+"/api/v1/enforce/rollback/"+target, nil, key, 30*time.Second); err != nil {
		return fmt.Errorf("the block of %s could not be removed: %w", target, err)
	}
	fmt.Fprintf(out, "%s The block of %s is removed. 1-SEC can block it again after new attacks.\n", green("✓"), target)
	return nil
}
