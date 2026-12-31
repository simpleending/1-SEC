package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/1sec-project/1sec/internal/installownership"
)

const uninstallUsage = "1sec uninstall [--archive-dir PATH] [--binary-only] [--keep-data] [--apply --confirm]"
const uninstallGuide = "Preview by default. Managed Linux installs use their receipt. For a manual archive, use a separate verified copy of the same build. Stop the program yourself first. User data and services stay in place."

// A timed block is ended by the running engine.
const uninstallBlocks = "Address blocks that 1-SEC made end only while it runs. Before you remove it, wait until they end or undo them with 1sec enforce undo."

func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	archiveDir := fs.String("archive-dir", "", "absolute directory of a manual archive installation, verified against this separate copy")
	binaryOnly := fs.Bool("binary-only", false, "preserve the optional engine binary during an archive upgrade")
	keepData := fs.Bool("keep-data", true, "preserve user data (required, enabled by default)")
	apply := fs.Bool("apply", false, "remove the program files shown by the preview")
	confirm := fs.Bool("confirm", false, "confirm the requested removal (required with --apply)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage:", uninstallUsage)
		fmt.Fprintln(fs.Output(), uninstallGuide)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if !*keepData {
		errorf("uninstall always preserves user data. Nothing was removed")
		return
	}
	if fs.NArg() != 0 || *apply != *confirm {
		errorf("uninstall requires both --apply and --confirm, or neither; nothing was removed")
	}
	if *archiveDir != "" {
		plan, err := installownership.ArchiveUninstall(*archiveDir, *binaryOnly, *apply)
		for _, file := range plan.Removed {
			fmt.Printf("Removed %q.\n", file)
		}
		if err != nil {
			errorf("uninstall: %v", err)
			return
		}
		if !*apply {
			for _, file := range plan.Files {
				fmt.Printf("Preview: would remove %q. Nothing changed.\n", file)
			}
		}
		fmt.Println("Configuration, user data, alert history, profiles and services are preserved.")
		fmt.Println(uninstallBlocks)
		return
	}
	plan, err := installownership.Uninstall(*apply)
	if errors.Is(err, installownership.ErrUnsupported) && !*apply {
		exe, e := os.Executable()
		if e != nil {
			errorf("uninstall: %v", e)
			return
		}
		fmt.Printf("Preview: %q has no verified managed Linux installation. Nothing changed.\n", exe)
		fmt.Printf("For a manual archive, stop 1-SEC and run a separate verified copy of this same build with uninstall --archive-dir %q to preview. Add --apply --confirm only after review.\n", filepath.Dir(exe))
		fmt.Println("For a package or service use the original manager. User data and settings are preserved.")
		return
	}
	if err != nil {
		errorf("uninstall: %v", err)
	}
	if plan.Removed {
		fmt.Printf("Removed managed 1-SEC executable %s (version %s).\n", plan.Path, plan.Version)
	} else {
		fmt.Printf("Preview: would remove managed 1-SEC executable %s (version %s). Nothing changed.\n", plan.Path, plan.Version)
	}
	fmt.Println("Configuration, state, reports, credentials, services, and firewall rules are not removed.")
	fmt.Println(uninstallBlocks)
	fmt.Println("The empty protected lifecycle lock is kept for safe reinstalls.")
}

func cmdManagedInstall(args []string) {
	if len(args) == 3 && args[1] == "--upgrade" {
		if err := upgradeFromInstaller(args[0], args[2]); err != nil {
			errorf("managed upgrade: %v", err)
		}
		return
	}
	if len(args) != 1 {
		errorf("invalid managed installer invocation")
	}
	if err := installownership.FreshInstall(args[0], version); err != nil {
		errorf("managed installation: %v", err)
	}
}
