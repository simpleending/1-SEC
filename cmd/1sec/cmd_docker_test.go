package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

func TestDockerCommand(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "deploy", "docker")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	own, env := filepath.Join(root, "own.yml"), filepath.Join(folder, ".env")
	compose := filepath.Join(folder, "docker-compose.yml")
	for _, path := range []string{own, env, compose} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		dir  string
		args []string
		want []string
	}{
		{root, []string{"up"}, []string{"compose", "--file", compose, "up", "--detach", "--remove-orphans"}},
		{folder, []string{"logs"}, []string{"compose", "--file", compose, "--env-file", env, "logs", "--tail=100", "--follow"}},
		{root, []string{"down", "--compose-file", own}, []string{"compose", "--file", own, "down"}},
		{root, []string{"--compose-file", own, "status", "--env-file", env}, []string{"compose", "--file", own, "--env-file", env, "ps"}},
	} {
		if got, err := dockerCommand(tc.args, tc.dir); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, %v", tc.args, got, err)
		}
	}
	for _, args := range [][]string{{"start"}, {"up", "now"}, {"up", "--detach=false"}, {"up", "--env-file", "missing"}, {"--compose-file", own}} {
		if got, err := dockerCommand(args, root); err == nil {
			t.Errorf("%v was accepted: %v", args, got)
		}
	}
	if _, err := dockerCommand([]string{"up"}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "--compose-file") {
		t.Errorf("no compose file: %v", err)
	}
}

// The container must be reachable through the ports that Docker opens, and only
// from this computer until the owner decides otherwise.
func TestSuppliedContainerCanBeReached(t *testing.T) {
	t.Setenv("ONESEC_API_KEY", strings.Repeat("k", 64))
	cfg, err := core.LoadConfig("../../deploy/docker/1sec.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, problems := cfg.Validate(); len(problems) != 0 {
		t.Error(problems)
	}
	if cfg.ServerHostIsLoopback() || !cfg.AuthEnabled() || !cfg.Syslog.Enabled || cfg.Bus.DataDir != "/data/nats" || !cfg.Enforcement.DryRun {
		t.Errorf("server %+v, syslog %+v, bus %+v", cfg.Server, cfg.Syslog, cfg.Bus)
	}
	data, err := os.ReadFile("../../deploy/docker/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Ports       []string
			Environment map[string]string
		}
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatal(err)
	}
	service := compose.Services["1sec"]
	if len(service.Ports) != 3 {
		t.Errorf("ports %v", service.Ports)
	}
	for _, port := range service.Ports {
		if !strings.Contains(port, "_BIND:-127.0.0.1}:") {
			t.Errorf("%s is open to other computers", port)
		}
	}
	if !strings.HasPrefix(service.Environment["ONESEC_API_KEY"], "${ONESEC_API_KEY:?") {
		t.Error("the container starts without a key, and then nobody can use it")
	}
}
