package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/1sec-project/1sec/internal/installownership"
)

func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	apply := fs.Bool("apply", false, "remove only the executable from an eligible managed Linux install")
	confirm := fs.Bool("confirm", false, "confirm the requested removal (required with --apply)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: 1sec uninstall [--apply --confirm]")
		fmt.Fprintln(fs.Output(), "Without flags, preview only. Supports receipt-backed Linux binaries only. Manually managed installs and services must be managed separately.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if fs.NArg() != 0 || *apply != *confirm {
		errorf("uninstall requires both --apply and --confirm, or neither; nothing was removed")
	}
	plan, err := installownership.Uninstall(*apply)
	if err != nil {
		errorf("uninstall: %v", err)
	}
	if plan.Removed {
		fmt.Printf("Removed managed 1-SEC executable %s (version %s).\n", plan.Path, plan.Version)
	} else {
		fmt.Printf("Preview: would remove managed 1-SEC executable %s (version %s). Nothing changed.\n", plan.Path, plan.Version)
	}
	fmt.Println("Configuration, state, reports, credentials, services, and firewall rules are not removed.")
	fmt.Println("The empty protected lifecycle lock is kept for safe reinstalls.")
}

func cmdManagedInstall(args []string) {
	if len(args) != 1 {
		errorf("invalid managed installer invocation")
	}
	if err := installownership.FreshInstall(args[0], version); err != nil {
		errorf("managed installation: %v", err)
	}
}
