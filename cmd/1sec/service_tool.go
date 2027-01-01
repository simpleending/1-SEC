package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// runSystemTool runs one program of the system. Settings that the person has in
// the environment are for their own commands, not for the service.
func runSystemTool(name string, args ...string) (string, error) {
	return feedSystemTool("", name, args...)
}

// feedSystemTool also gives the program something to read.
func feedSystemTool(input, name string, args ...string) (string, error) {
	if !filepath.IsAbs(name) {
		path, err := systemTool(name)
		if err != nil {
			return "", err
		}
		name = path
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed programs of the system, no shell
	cmd.Dir = filepath.VolumeName(name) + string(filepath.Separator)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "ONESEC_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "LC_ALL=C", "NO_COLOR=1", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=")
	if systemToolPath != "" {
		cmd.Env = append(cmd.Env, systemToolPath)
	}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
