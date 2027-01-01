package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

const needsAdministrator = "this needs administrator rights. On Linux and macOS put sudo before the command; on Windows open the terminal as administrator"

func cmdIsolate(args []string) {
	word := ""
	if len(args) > 0 && (args[0] == "status" || args[0] == "end") {
		word, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("isolate", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	length := fs.Duration("for", isolateDefault, "How long, from 5m to 24h")
	atMachine := fs.Bool("at-machine", false, "You sit at this computer and need no network to end it")
	from := fs.String("from", "", "The address from which you work, if 1-SEC cannot see it")
	yes := fs.Bool("yes", false, "Do it. Without this, only the plan is shown")
	parseFlags(fs, args)

	i, err := newIsolator()
	if err != nil {
		errorf("%v", err)
	}
	if word != "" {
		if !isAdministrator() {
			errorf("%s", needsAdministrator)
		}
		if word == "status" {
			err = i.status(os.Stdout)
		} else if err = i.end(); err == nil {
			fmt.Printf("%s This computer is not isolated. Only the rules of \"1sec isolate\" were removed.\n", green("✓"))
		}
		if err != nil {
			errorf("%v", err)
		}
		return
	}

	*configPath = envConfig(*configPath)
	cfg, err := core.LoadConfig(*configPath)
	if err != nil {
		errorf("loading config: %v", err)
	}
	remoteDesktop := strings.HasPrefix(strings.ToUpper(os.Getenv("SESSIONNAME")), "RDP-")
	p, err := planIsolation(cfg, isolateWish{length: *length, atMachine: *atMachine, from: *from, seat: remoteSeat(), remoteDesktop: remoteDesktop}, time.Now())
	if err != nil {
		errorf("%v", err)
	}
	p.show(os.Stdout, i.system.limits(), cfg)
	admin := isAdministrator()
	if admin {
		if err := i.system.ready(); err != nil {
			errorf("isolating does not work on this computer: %v", err)
		}
	}
	switch {
	case cfg.Enforcement.GetDryRun():
		fmt.Println("\nNothing was changed, because enforcement.dry_run is on.")
		return
	case !*yes:
		fmt.Println("\nNothing was changed. Add --yes to do it.")
		return
	case !admin:
		errorf("%s", needsAdministrator)
	}
	terminal := isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd())
	if err := i.isolate(p, terminal && !*atMachine, os.Stdin, os.Stdout); err != nil {
		errorf("%v", err)
	}
}

// isolateWish is what the person asked for, and where the person is.
type isolateWish struct {
	length        time.Duration
	atMachine     bool
	from          string
	seat          netip.Addr // seen from SSH
	remoteDesktop bool
}

// planIsolation refuses a plan that could lock the person out.
func planIsolation(cfg *core.Config, wish isolateWish, now time.Time) (p isolation, err error) {
	if cfg.Enforcement == nil || cfg.Enforcement.Isolate == nil || !cfg.Enforcement.Isolate.Allowed {
		return p, errors.New("the settings do not allow it. Set enforcement.isolate.allowed to true, and name the addresses that stay open in enforcement.isolate.management. Do this before you need it")
	}
	kept, err := cfg.Enforcement.Isolate.Kept()
	if err != nil {
		return p, err
	}
	if wish.length < isolateShortest || wish.length > isolateLongest {
		return p, fmt.Errorf("--for must be from %s to %s", short(isolateShortest), short(isolateLongest))
	}
	var from netip.Addr
	if wish.from != "" {
		if from, err = netip.ParseAddr(wish.from); err != nil {
			return p, fmt.Errorf("--from: %q is not an address", shortLine(wish.from, 60))
		}
		from = from.Unmap().WithZone("")
	}
	hidden := wish.remoteDesktop || wish.seat.IsLoopback() // a tunnel ends here
	switch {
	case wish.atMachine && (hidden || wish.seat.IsValid() || from.IsValid()):
		return p, errors.New("you work over the network, so --at-machine is not true. Name your address in enforcement.isolate.management")
	case !wish.atMachine && len(kept) == 0:
		return p, errors.New("no address would stay open. Name at least one in enforcement.isolate.management, or add --at-machine if you sit at this computer")
	case hidden && !from.IsValid():
		return p, errors.New("you work over the network, and 1-SEC cannot see from where. Add --from and the address that this computer sees")
	}
	for _, seat := range []netip.Addr{wish.seat, from} {
		if seat.IsValid() && !(seat == wish.seat && hidden) && !slices.ContainsFunc(kept, func(r netip.Prefix) bool { return r.Contains(seat) }) {
			return p, fmt.Errorf("you work from %s, which is not in enforcement.isolate.management, so you would lock yourself out", seat)
		}
	}
	p.kept, p.ends = withoutNested(kept), now.Add(wish.length)
	p.engine, _ = engineAddresses(cfg)
	return p, nil
}

func short(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

func (p isolation) show(out io.Writer, limits string, cfg *core.Config) {
	fmt.Fprintf(out, "%s\n\n", bold("Cut this computer off the network until "+p.ends.Local().Format(time.DateTime)))
	if len(p.kept) == 0 {
		fmt.Fprintln(out, "  Stays open:   no other computer")
	} else {
		fmt.Fprintf(out, "  Stays open:   %s\n", joined(p.kept))
	}
	fmt.Fprintln(out, "                this computer with itself, DHCP, and what IPv6 needs to find its neighbors")
	for _, a := range p.engine {
		fmt.Fprintf(out, "                %s (%s), where 1-SEC sends alerts\n", a.AddrPort, a.protocol())
	}
	fmt.Fprintln(out, "  Is closed:    everything else in both directions, also DNS, file shares, websites on this computer, containers, and open connections")
	if _, closed := engineAddresses(cfg); len(closed) > 0 {
		fmt.Fprintf(out, "  Alerts wait:  %s, because finding the address of a name needs DNS\n", strings.Join(closed, ", "))
	}
	fmt.Fprintf(out, "  How it ends:  %s\n", limits)
	fmt.Fprintln(out, "  End it early: 1sec isolate end")
	if len(p.kept) > 0 {
		fmt.Fprintln(out, "\nWhoever is not on one of these addresses loses the connection. Check that yours is there and does not change.")
	}
}

// isolate starts with a trial of two minutes if somebody can answer. Whoever
// is locked out cannot answer, and the trial ends by itself.
func (i *isolator) isolate(p isolation, trial bool, in io.Reader, out io.Writer) error {
	if !trial {
		if err := i.start(p, false, false); err != nil {
			return err
		}
		return i.report(p, out)
	}
	short := p
	short.ends = i.now().Add(isolateTrial)
	if err := i.start(short, true, false); err != nil {
		return err
	}
	fmt.Fprintf(out, "\n%s This computer is isolated for a trial of two minutes. If you can read this, type yes to go on: ", yellow("⚠"))
	answer := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(in).ReadString('\n')
		answer <- strings.TrimSpace(line)
	}()
	said := ""
	patience := time.NewTimer(isolateTrial - 15*time.Second)
	defer patience.Stop()
	select {
	case said = <-answer:
	case <-patience.C:
	}
	if !strings.EqualFold(said, "yes") {
		if err := i.end(); err != nil {
			return err
		}
		return errors.New("no yes came, so the isolation is over")
	}
	if err := i.start(p, false, true); err != nil {
		return err
	}
	return i.report(p, out)
}

func (i *isolator) report(p isolation, out io.Writer) error {
	_, err := fmt.Fprintf(out, "\n%s This computer is isolated until %s. To end it early: 1sec isolate end\n", green("✓"), p.ends.Local().Format(time.DateTime))
	return err
}

func (i *isolator) status(out io.Writer) error {
	there, err := i.system.present()
	if err != nil {
		return err
	}
	r, found, err := i.record()
	switch {
	case err != nil:
		return fmt.Errorf("the record of the isolation cannot be read: %w", err)
	case !there || found && !r.Ends.After(i.now()):
		_, err = fmt.Fprintln(out, "This computer is not isolated by 1-SEC.")
	case !found:
		_, err = fmt.Fprintln(out, "Rules of \"1sec isolate\" are in the firewall, but nothing says until when. Remove them with \"1sec isolate end\".")
	default:
		kept := strings.Join(r.Kept, ", ")
		if kept == "" {
			kept = "no other computer"
		}
		what := "isolated"
		if r.Trial {
			what = "isolated for a trial"
		}
		_, err = fmt.Fprintf(out, "This computer is %s until %s.\nStays open: %s\n%s\n", what, r.Ends.Local().Format(time.DateTime), oneLine(kept), i.system.limits())
	}
	return err
}

// watchIsolation lets the running engine end an isolation that is over, if the
// system did not. It only acts on a record that "1sec isolate" wrote.
func watchIsolation(ctx context.Context, logger zerolog.Logger) {
	if !isAdministrator() {
		return
	}
	i, err := newIsolator()
	if err != nil {
		return
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if over, err := i.endIfOver(); err != nil {
			logger.Warn().Err(err).Msg("an isolation of this computer is over, but it was not cleaned up. Run: 1sec isolate end")
		} else if over {
			logger.Info().Msg("the isolation of this computer is over")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
