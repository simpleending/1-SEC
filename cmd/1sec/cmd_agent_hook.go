package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/agentcall"
)

// cmdAgentHook is started by an AI assistant before each tool call. It runs in
// the folder of a project that may be hostile, so it reads no config file there
// and takes no address from the environment.
func cmdAgentHook(args []string) {
	fs := flag.NewFlagSet("agent-hook", flag.ExitOnError)
	agent := fs.String("agent", "", "Assistant that starts the hook: claude-code, codex or cursor")
	id := fs.String("id", "", "Name of this agent in the role policy and in 1sec agents (default: the assistant)")
	enforce := fs.Bool("enforce", false, "Refuse calls that the role policy does not allow (default: only watch)")
	unreachable := fs.String("when-unreachable", "allow", "With --enforce: allow or refuse calls while 1-SEC does not answer")
	timeout := fs.Duration("timeout", 2*time.Second, "How long to wait for 1-SEC")
	host := fs.String("host", "127.0.0.1", "Address of the running engine")
	port := fs.Int("port", 1780, "Port of the running engine")
	tls := fs.Bool("tls", false, "Use https")
	show := fs.Bool("print", false, "Print the lines to add to the settings of the assistant, and stop")
	parseFlags(fs, args)

	switch *agent {
	case agentcall.ClaudeCode, agentcall.Codex, agentcall.Cursor:
	default:
		errorf("--agent must be claude-code, codex or cursor")
	}
	refuse := checkUnreachable(*unreachable, *enforce)
	checkWait(*timeout)
	if *show {
		options := []string{}
		fs.Visit(func(f *flag.Flag) {
			if f.Name != "print" {
				options = append(options, "--"+f.Name+"="+f.Value.String())
			}
		})
		printHookLines(*agent, options, *enforce, refuse)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hook := agentcall.Hook{Assistant: *agent, ID: *id, Enforce: *enforce, RefuseUnreachable: refuse, Client: agentClient(*host, *port, *tls, *timeout)}
	if err := hook.Run(ctx, os.Stdin, os.Stdout, os.Stderr); err != nil {
		errorf("%v", err)
	}
}

func checkUnreachable(value string, enforce bool) (refuse bool) {
	if value != "allow" && value != "refuse" {
		errorf("--when-unreachable must be allow or refuse")
	}
	if value == "refuse" && !enforce {
		errorf("--when-unreachable refuse needs --enforce")
	}
	return value == "refuse"
}

func checkWait(timeout time.Duration) {
	if timeout < 100*time.Millisecond || timeout > 10*time.Second {
		errorf("--timeout must be 100ms to 10s")
	}
}

func agentClient(host string, port int, tls bool, timeout time.Duration) *agentcall.Client {
	if port < 1 || port > 65535 {
		errorf("--port must be 1 to 65535")
	}
	scheme := "http://"
	if tls {
		scheme = "https://"
	} else if !isLoopbackName(host) {
		errorf("another computer needs --tls, because calls can hold private text")
	}
	base := scheme + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	return &agentcall.Client{Base: base, Key: os.Getenv("ONESEC_API_KEY"), Timeout: timeout, Missed: agentcall.MissedFile(), Pauses: agentcall.PausedFile(base)}
}

func printHookLines(agent string, options []string, enforce, refuse bool) {
	program, err := os.Executable()
	if err != nil {
		errorf("cannot find this program: %v", err)
	}
	lines, files, err := agentcall.Settings(agent, program, options, refuse)
	if err != nil {
		errorf("%v", err)
	}
	fmt.Println("Add these lines yourself. 1-SEC does not change the settings of an assistant.")
	fmt.Println("If the file has hooks already, add the entry to its list.")
	for _, file := range files {
		fmt.Println("  " + file)
	}
	fmt.Println()
	fmt.Print(lines)
	fmt.Println()
	if !enforce {
		fmt.Println("This only watches: calls are reported to the engine and never refused, except for an agent you pause.")
		fmt.Println("Add --enforce to refuse what the role policy does not allow.")
	} else if refuse {
		fmt.Println("While 1-SEC does not answer, every call is refused.")
		if agent == agentcall.Codex {
			fmt.Println("Codex has no such setting for a hook that cannot start at all. It goes on then.")
		}
	} else {
		fmt.Println("While 1-SEC does not answer, every call is allowed. Use --when-unreachable refuse to change that.")
	}
	fmt.Println("Whoever can edit the settings file can remove the hook, and that includes the agent itself.")
}
