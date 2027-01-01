package core

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

// Effects read back from the firewall by a query separate from the change.
const (
	EffectRulePresent = "rule_present"
	EffectRuleMissing = "rule_missing"
	EffectUnchecked   = "unchecked"
)

type blockEffectKey struct{}

// blockRule asks the firewall whether the deny rule for ip exists. A query that
// fails for any reason other than "no such rule" leaves the effect unchecked.
func blockRule(ctx context.Context, goos string, run commandRunner, ip string) string {
	var err error
	missing := 1 // exit status meaning "no such rule"
	switch goos {
	case "linux":
		return linuxRule(ctx, run, "INPUT", ip)
	case "darwin":
		if strings.Contains(ip, "/") {
			return pfRange(ctx, run, ip)
		}
		_, err = run(ctx, "pfctl", "-t", pfTable, "-T", "test", ip)
		missing = 2
	case "windows":
		_, err = run(ctx, "netsh", "advfirewall", "firewall", "show", "rule", "name="+windowsBlockRule(ip))
	default:
		return EffectUnchecked
	}
	return ruleEffect(err, missing)
}

// pfRange looks for a network in the table, because "-T test" takes only addresses.
func pfRange(ctx context.Context, run commandRunner, target string) string {
	wanted, err := netip.ParsePrefix(target)
	if err != nil {
		return EffectUnchecked
	}
	out, err := run(ctx, "pfctl", "-t", pfTable, "-T", "show")
	if err != nil {
		return EffectUnchecked
	}
	for word := range strings.FieldsSeq(string(out)) {
		if r, err := netip.ParsePrefix(word); err == nil && r == wanted {
			return EffectRulePresent
		}
	}
	if len(out) >= commandOutputLimit { // the rest was cut off
		return EffectUnchecked
	}
	return EffectRuleMissing
}

func linuxRule(ctx context.Context, run commandRunner, chain, ip string) string {
	_, err := iptables(ctx, run, "-C", chain, ip)
	return ruleEffect(err, 1)
}

func ruleEffect(err error, missing int) string {
	if err == nil {
		return EffectRulePresent
	}
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && exit.ExitCode() == missing {
		return EffectRuleMissing
	}
	return EffectUnchecked
}

func (e *BlockIPExecutor) host() (string, commandRunner) {
	goos, run := e.goos, e.run
	if goos == "" {
		goos = runtime.GOOS
	}
	if run == nil {
		run = runCommand
	}
	return goos, run
}

// book returns the ledger; an executor used on its own keeps one in memory.
func (e *BlockIPExecutor) book(logger zerolog.Logger) *blockLedger {
	e.once.Do(func() {
		if e.ledger == nil {
			goos, run := e.host()
			e.ledger = newBlockLedger("", logger, func(ip string) error { return removeBlock(goos, run, ip, logger) })
		}
	})
	return e.ledger
}

func (e *BlockIPExecutor) effect(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	goos, run := e.host()
	return blockRule(ctx, goos, run, ip)
}

// release removes a block before its expiry.
func (e *BlockIPExecutor) release(ip string, logger zerolog.Logger) error {
	goos, run := e.host()
	ledger := e.book(logger)
	ledger.rules.Lock()
	defer ledger.rules.Unlock()
	if err := removeBlock(goos, run, ip, logger); err != nil {
		return err
	}
	if err := ledger.forget(ip); err != nil {
		logger.Warn().Err(err).Str("ip", ip).Msg("could not save block expiry state")
	}
	if err := ledger.pardon(ip); err != nil {
		logger.Warn().Err(err).Str("ip", ip).Msg("could not save how often an address was blocked")
	}
	return nil
}
