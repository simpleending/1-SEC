package main

// ---------------------------------------------------------------------------
// cmd_docker.go — manage the Docker Compose deployment
// ---------------------------------------------------------------------------

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func cmdDocker(args []string) {
	if len(args) == 0 {
		cmdHelp("docker")
		os.Exit(0)
	}
	dir, err := os.Getwd()
	if err != nil {
		errorf("docker: %v", err)
	}
	dockerArgs, err := dockerCommand(args, dir)
	if err != nil {
		errorf("docker: %v", err)
	}
	if err := execDocker(dockerArgs); err != nil {
		errorf("docker: %v", err)
	}
}

var dockerSubcommands = map[string][]string{
	"up":     {"up", "--detach", "--remove-orphans"},
	"down":   {"down"},
	"logs":   {"logs", "--tail=100", "--follow"},
	"status": {"ps"},
	"build":  {"build", "--no-cache"},
	"pull":   {"build", "--pull"},
}

// dockerCommand returns the arguments for docker. Options count before and
// after the subcommand.
func dockerCommand(args []string, dir string) ([]string, error) {
	fs := flag.NewFlagSet("docker", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	composeFile := fs.String("compose-file", "", "Path to docker-compose.yml")
	envFile := fs.String("env-file", "", "Path to .env file")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	sub := fs.Arg(0)
	command, ok := dockerSubcommands[sub]
	if !ok {
		return nil, fmt.Errorf("unknown subcommand %q; use up, down, logs, status, build or pull", sub)
	}
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("%q is not an option of 1sec docker %s", fs.Arg(0), sub)
	}
	if *composeFile == "" {
		found, err := findComposeFile(dir)
		if err != nil {
			return nil, err
		}
		*composeFile = found
	}
	result := []string{"compose", "--file", *composeFile}
	// Without this, docker reads the .env file next to the compose file.
	if *envFile == "" {
		if local := filepath.Join(dir, ".env"); isFile(local) {
			*envFile = local
		}
	} else if !isFile(*envFile) {
		return nil, fmt.Errorf("no file at %s", *envFile)
	}
	if *envFile != "" {
		result = append(result, "--env-file", *envFile)
	}
	return append(result, command...), nil
}

// findComposeFile looks in this folder and the ones above it.
func findComposeFile(dir string) (string, error) {
	for at := dir; ; at = filepath.Dir(at) {
		if path := filepath.Join(at, "deploy", "docker", "docker-compose.yml"); isFile(path) {
			return path, nil
		}
		if at == filepath.Dir(at) {
			return "", errors.New("deploy/docker/docker-compose.yml is not in this folder or above it; run this inside a copy of the 1-SEC repository, or name the file with --compose-file")
		}
	}
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func execDocker(args []string) error {
	dockerBin, err := findExecutable("docker")
	if err != nil {
		return fmt.Errorf("docker not found in PATH — install Docker from https://docs.docker.com/get-docker/")
	}
	return runSubprocess(dockerBin, args)
}

func findExecutable(name string) (string, error) {
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		return "", fmt.Errorf("%s not found", name)
	}
	sep := ":"
	if os.PathSeparator == '\\' {
		sep = ";"
		name += ".exe"
	}
	for _, dir := range strings.Split(pathEnv, sep) {
		full := dir + string(os.PathSeparator) + name
		// #nosec G703 -- name is a fixed executable basename and dir comes from PATH.
		if fi, err := os.Stat(full); err == nil && !fi.IsDir() {
			return full, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func runSubprocess(bin string, args []string) error {
	// #nosec G204 G702 -- the user's own words, passed to docker without a shell.
	cmd := exec.Command(bin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		return err
	}
	return nil
}
