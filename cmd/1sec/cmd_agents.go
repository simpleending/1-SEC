package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

// cmdAgents shows and pauses the agents that go through 1sec agent-hook or
// 1sec mcp-gateway.
func cmdAgents(args []string) {
	fs := flag.NewFlagSet("agents", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profileFlag := fs.String("profile", "", "Named profile to use")
	session := fs.String("session", "", "Only this session of the agent")
	minutes := fs.Int("minutes", 0, "With pause: how long, up to 43200 (default: until you resume it)")
	reason := fs.String("reason", "", "With pause: why; the agent reads it too")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	host := fs.String("host", envHost(""), "API host override")
	port := fs.Int("port", envPort(0), "API port override")
	apiKey := fs.String("api-key", "", "API key")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)
	base, key := apiBase(*configPath, *host, *port)+"/api/v1/agents", resolveAPIKey(*apiKey, *configPath)

	action, agent := fs.Arg(0), fs.Arg(1)
	if action == "" {
		action = "list"
	}
	if fs.NArg() > 2 || (action == "list") != (agent == "") || !slices.Contains([]string{"list", "show", "pause", "resume"}, action) {
		errorf("use 1sec agents, or 1sec agents show|pause|resume <agent>")
	}
	if action != "pause" && (*minutes != 0 || *reason != "") {
		errorf("--minutes and --reason belong to pause")
	}

	if action == "pause" || action == "resume" {
		request := map[string]any{"agent": agent, "session": *session}
		if action == "pause" {
			request["minutes"], request["reason"] = *minutes, *reason
		}
		payload, _ := json.Marshal(request)
		body, err := apiPost(base+"/"+action, payload, key, *timeout)
		if err != nil {
			errorf("%v", err)
		}
		if outFmt == FormatJSON {
			fmt.Println(strings.TrimSpace(string(body)))
			return
		}
		writeAgentChange(os.Stdout, action, agent, *session, body)
		return
	}

	query := url.Values{}
	if agent != "" {
		query.Set("agent", agent)
	}
	if *session != "" {
		query.Set("session", *session)
	}
	body, err := apiGet(base+"?"+query.Encode(), key, *timeout)
	if err != nil {
		errorf("%v", err)
	}
	if outFmt == FormatJSON {
		fmt.Println(strings.TrimSpace(string(body)))
		return
	}
	if err := writeAgents(os.Stdout, agent, body); err != nil {
		errorf("%v", err)
	}
}

func writeAgentChange(w io.Writer, action, agent, session string, body []byte) {
	what := "agent " + agent
	if session != "" {
		what = "session " + session + " of " + what
	}
	if action == "resume" {
		fmt.Fprintf(w, "%s %s may use its tools again.\n", green("✓"), what)
		return
	}
	var answer struct {
		Pause aicontainment.AgentPause `json:"pause"`
		Known *bool                    `json:"known"`
	}
	_ = json.Unmarshal(body, &answer)
	until := "until you run 1sec agents resume"
	if answer.Pause.Until != nil {
		until = "until " + answer.Pause.Until.Local().Format("2006-01-02 15:04")
	}
	fmt.Fprintf(w, "%s %s is paused %s.\n", green("✓"), what, until)
	if answer.Known != nil && !*answer.Known {
		of := "No session of this agent is known"
		if session != "" {
			of = "This session is not known"
		}
		fmt.Fprintf(w, "%s %s since the engine started. Compare the name with the list of 1sec agents.\n", yellow("Check the name:"), of)
	}
	fmt.Fprintln(w, "Its tool calls are refused when they go through 1sec agent-hook or 1sec mcp-gateway.")
	fmt.Fprintln(w, "A call that already runs, and calls that go another way, are not stopped.")
}

func writeAgents(w io.Writer, agent string, body []byte) error {
	var view aicontainment.AgentView
	if err := json.Unmarshal(body, &view); err != nil {
		return errors.New("the engine sent an answer this version does not know")
	}
	if view.Problem != "" {
		fmt.Fprintf(w, "%s %s\n\n", red("Problem:"), view.Problem)
	}
	if len(view.Sessions) == 0 {
		fmt.Fprintln(w, "No session is known. Only agents that use 1sec agent-hook or 1sec mcp-gateway are seen, since the engine started.")
	} else {
		table := NewTable(w, "AGENT", "SESSION", "VIA", "LAST CALL", "CALLS", "REFUSED", "NOT REPORTED", "STATE")
		for _, s := range view.Sessions {
			state := green("active")
			if s.Paused {
				state = yellow("paused")
			}
			table.AddRow(s.Agent, s.Session, s.Via, s.Last.Local().Format("2006-01-02 15:04:05"), strconv.Itoa(s.Calls), strconv.Itoa(s.Refused), strconv.Itoa(s.Missed), state)
		}
		table.Render()
	}
	if agent != "" {
		for _, s := range view.Sessions {
			fmt.Fprintf(w, "\n%s\n", bold(oneLine("Session "+s.Session+", newest call last")))
			table := NewTable(w, "TIME", "TOOL", "DECISION", "WHAT", "REASON")
			for _, c := range s.Recent {
				table.AddRow(c.Time.Local().Format("15:04:05"), c.Tool, c.Decision, c.Subject, c.Reason)
			}
			table.Render()
			var tools []string
			for _, name := range slices.Sorted(maps.Keys(s.Tools)) {
				tools = append(tools, fmt.Sprintf("%s %d", name, s.Tools[name]))
			}
			fmt.Fprintln(w, oneLine("Tools: "+strings.Join(tools, ", ")))
		}
	}
	if len(view.Pauses) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Paused"))
		for _, p := range view.Pauses {
			line := p.Agent
			if p.Session != "" {
				line += ", session " + p.Session
			}
			if p.Until != nil {
				line += ", until " + p.Until.Local().Format("2006-01-02 15:04")
			}
			if p.Reason != "" {
				line += ": " + p.Reason
			}
			fmt.Fprintln(w, "  "+oneLine(line))
		}
	}
	if view.Forgotten > 0 {
		fmt.Fprintf(w, "\n%d older sessions are no longer kept.\n", view.Forgotten)
	}
	return nil
}
