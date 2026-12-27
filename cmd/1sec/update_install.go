package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/installownership"
	"github.com/1sec-project/1sec/internal/releaseupdate"
)

func installUpdate(tag string, target updateTarget) error {
	if lookupsOff() || !releaseTag.MatchString(tag) || !isNewer(tag, version) || target == manualSteps || target != currentUpdateTarget() {
		return errors.New("update is no longer eligible; run 1sec update to check again")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	if target == managedLinux {
		if err := installownership.CheckUpgrade(version); err != nil {
			return err
		}
	}
	fetch := func(v string, use func(io.Reader) error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Checking the signed manifest and downloading 1-SEC %s for %s/%s...\n", v, runtime.GOOS, runtime.GOARCH)
		return releaseupdate.WithProgram(ctx, v, runtime.GOARCH, use)
	}
	confirm := func(path string) error { return confirmInstalled(ctx, path, tag) }
	var err error
	if target == standaloneUser {
		u, e := installownership.BeginPortable()
		if e != nil {
			return e
		}
		defer u.Close()
		err = updateStandalone(u, "v"+strings.TrimPrefix(version, "v"), tag, fetch, confirm)
		if err == nil && u.Backup != "" {
			fmt.Fprintf(os.Stdout, "Previous program retained at %q. You can remove it after this CLI exits.\n", u.Backup)
		}
	} else {
		err = fetch(tag, func(program io.Reader) error {
			return installownership.Upgrade(version, strings.TrimPrefix(tag, "v"), program, confirm)
		})
	}
	if err == nil {
		fmt.Fprintf(os.Stdout, "Installed 1-SEC %s. The CLI reported %s and exited. Services were left alone.\n", tag, tag)
	}
	return err
}

func upgradeFromInstaller(scope, tag string) error {
	if tag != "v"+version {
		return errors.New("installer release does not match the replacement version")
	}
	return installownership.UpgradeFromInstaller(scope, version, func(path string) error {
		return confirmInstalled(context.Background(), path, tag)
	})
}

func confirmInstalled(ctx context.Context, path, tag string) error {
	check, done := context.WithTimeout(ctx, 15*time.Second)
	defer done()
	out, err := exec.CommandContext(check, path, "--version").Output()
	if err != nil {
		return fmt.Errorf("restarting the CLI: %w", err)
	}
	if !updatedVersion(out, tag) {
		return errors.New("restarted CLI did not report the requested release")
	}
	return nil
}
