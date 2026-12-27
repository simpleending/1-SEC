//go:build linux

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

func installUpdate(tag string) error {
	if lookupsOff() || !isNewer(tag, version) {
		return errors.New("no eligible update")
	}
	if err := installownership.CheckUpgrade(version); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	fmt.Fprintf(os.Stdout, "Verifying 1-SEC %s with Cosign and checking the download...\n", tag)
	return releaseupdate.WithProgram(ctx, tag, runtime.GOARCH, func(program io.Reader) error {
		err := installownership.Upgrade(version, strings.TrimPrefix(tag, "v"), program, func(path string) error {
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
		})
		if err == nil {
			fmt.Fprintf(os.Stdout, "1-SEC %s installed. The CLI restarted and reported %s. Services were left alone.\n", tag, tag)
		}
		return err
	})
}
