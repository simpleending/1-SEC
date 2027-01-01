package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// cmdEnforceBlock blocks one address or an IPv4 range that a person names.
func cmdEnforceBlock(args []string) {
	fs := flag.NewFlagSet("enforce block", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	length := fs.String("for", "1h", "How long the block lasts, such as 30m, 12h or 7d")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("name one address or IPv4 range, for example: 1sec enforce block 203.0.113.0/24 --for 2h")
	}
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	if err := blockByHand(base, resolveAPIKey(*apiKey, *configPath), fs.Arg(0), *length, remoteSeat(), os.Stdout); err != nil {
		errorf("%v", err)
	}
}

func blockByHand(base, key, word, length string, seat netip.Addr, out io.Writer) error {
	target, err := core.ParseAddressRange(word)
	if err != nil {
		return fmt.Errorf("%q is not an address or a range such as 203.0.113.0/24", shortLine(word, 60))
	}
	if seat.IsValid() && target.Contains(seat) {
		return fmt.Errorf("you work from %s, and %s would cut you off", seat, target)
	}
	payload, err := json.Marshal(map[string]string{"target": word, "duration": length})
	if err != nil {
		return err
	}
	resp, err := doPost(base+"/api/v1/enforce/block", key, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var done core.HandBlock
	if err := readAnswer(resp, &done); err != nil {
		return err
	}
	what := oneLine(done.Target)
	if done.Addresses > 0 {
		what += fmt.Sprintf(" (%d addresses)", done.Addresses)
	}
	if done.DryRun {
		fmt.Fprintf(out, "%s Nothing is blocked, because enforcement.dry_run is on. Without it, %s would be blocked until %s.\n",
			yellow("⚠"), what, done.Ends.Local().Format(time.DateTime))
		return nil
	}
	fmt.Fprintf(out, "%s %s is blocked until %s. To end it earlier: 1sec enforce undo %s\n", green("✓"), what, done.Ends.Local().Format(time.DateTime), oneLine(done.Target))
	if done.Effect != core.EffectRulePresent {
		fmt.Fprintln(out, "  The firewall took the rule, but it could not be read back. Check that the block works.")
	}
	return nil
}
