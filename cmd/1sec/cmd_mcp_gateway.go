package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/mcpgate"
)

var serverName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type wordList []string

func (w *wordList) String() string { return strings.Join(*w, ",") }
func (w *wordList) Set(v string) error {
	if v == "" {
		return fmt.Errorf("it is empty")
	}
	*w = append(*w, v)
	return nil
}

// cmdMCPGateway starts a local MCP server behind a gateway. An MCP client starts
// it in place of the server, so its own output is the protocol.
func cmdMCPGateway(args []string) {
	fs := flag.NewFlagSet("mcp-gateway", flag.ExitOnError)
	name := fs.String("name", "", "Name of the server (letters, digits, - and _)")
	agent := fs.String("agent", "mcp-gateway", "Name of this agent in the role policy and in 1sec agents")
	var allow, approve wordList
	fs.Var(&allow, "allow-tool", "Allow only this tool; repeat for more")
	allowNew := fs.Bool("allow-new-tools", false, "Take new tools of the server without approval")
	watch := fs.Bool("watch", false, "Only record and report; refuse nothing except for a paused agent")
	orders := fs.String("planted-orders", mcpgate.ContentWatch, "Answers that give orders to the assistant: watch, refuse or off")
	private := fs.String("private-data", mcpgate.ContentWatch, "Keys and personal data in calls and answers: watch, hide, refuse or off")
	folder := fs.String("folder", "", "Folder for approved tools and the call record (default: mcp in the 1-SEC folder of this user)")
	noRecord := fs.Bool("no-record", false, "Keep no record of calls")
	noEngine := fs.Bool("no-engine", false, "Do not ask the running engine")
	unreachable := fs.String("when-unreachable", "allow", "allow or refuse calls while the engine does not answer")
	timeout := fs.Duration("timeout", 2*time.Second, "How long to wait for the engine")
	host := fs.String("host", "127.0.0.1", "Address of the running engine")
	port := fs.Int("port", 1780, "Port of the running engine")
	tls := fs.Bool("tls", false, "Use https")
	changes := fs.Bool("changes", false, "Show the tools that wait for approval, and stop")
	fs.Var(&approve, "approve", "Approve this waiting tool, and stop; repeat for more")
	approveAll := fs.Bool("approve-all", false, "Approve every waiting tool, and stop")
	fs.Parse(args)

	if !serverName.MatchString(*name) {
		errorf("--name needs a name for the server: letters, digits, - and _")
	}
	if *folder == "" {
		if *folder = core.LocalKeyFolder(); *folder == "" {
			errorf("your home folder is not known; give --folder")
		}
		*folder = filepath.Join(*folder, "mcp")
	}
	if *changes || *approveAll || len(approve) > 0 {
		if fs.NArg() > 0 {
			errorf("--changes and --approve start no server; leave the command out")
		}
		if err := reviewTools(os.Stdout, mcpgate.PinFile(*folder, *name), *name, approve, *approveAll); err != nil {
			errorf("%v", err)
		}
		return
	}
	if fs.NArg() == 0 {
		errorf("give the command of the MCP server after --, for example: 1sec mcp-gateway --name files -- npx -y @modelcontextprotocol/server-filesystem@2.6.0 /srv")
	}
	o := mcpgate.Options{Name: *name, Agent: *agent, Command: fs.Args(), Allow: allow, AllowNew: *allowNew, Watch: *watch, Orders: *orders, Private: *private, Folder: *folder, Record: !*noRecord,
		RefuseUnreachable: checkUnreachable(*unreachable, !*watch), In: os.Stdin, Out: os.Stdout, Problems: os.Stderr}
	checkWait(*timeout)
	if !*noEngine {
		o.Client = agentClient(*host, *port, *tls, *timeout)
	} else if o.RefuseUnreachable {
		errorf("--when-unreachable refuse does not go with --no-engine")
	}
	code, err := mcpgate.Run(context.Background(), o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "1sec mcp-gateway %s: %v\n", *name, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// reviewTools shows or approves what the gateway holds back.
func reviewTools(w io.Writer, path, server string, names []string, all bool) error {
	if all || len(names) > 0 {
		approved, err := mcpgate.Approve(path, names)
		if err != nil {
			return err
		}
		for _, name := range names {
			if !slices.Contains(approved, name) {
				return fmt.Errorf("tool %q does not wait for approval", name)
			}
		}
		fmt.Fprintf(w, "%s Approved: %s. The client sees it when it asks for the list again, at the latest after a restart.\n", green("✓"), oneLine(cmp.Or(strings.Join(approved, ", "), "nothing, no tool was waiting")))
		return nil
	}
	pins, err := mcpgate.ReadPins(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Server %s: %d approved tools, %d waiting.\n", server, len(pins.Tools), len(pins.Waiting))
	for _, name := range slices.Sorted(maps.Keys(pins.Waiting)) {
		wait := pins.Waiting[name]
		fmt.Fprintf(w, "\n%s: it %s\n", bold(oneLine(name)), oneLine(wait.Why))
		if before, known := pins.Tools[name]; known {
			fmt.Fprintf(w, "  before: %s\n", oneLine(before.Description))
		}
		fmt.Fprintf(w, "  now:    %s\n", oneLine(wait.Description))
	}
	if len(pins.Waiting) > 0 {
		fmt.Fprintf(w, "\nRead the texts as data. They can hold orders for an assistant.\nTo approve one: 1sec mcp-gateway --name %s --approve <tool>\n", server)
	}
	return nil
}
