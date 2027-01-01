package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// cmdAlertsPeople shows who to look at first.
func cmdAlertsPeople(args []string) {
	fs := flag.NewFlagSet("alerts-people", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	limit := fs.Int("limit", 20, "Maximum persons to show")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	body, err := apiGet(fmt.Sprintf("%s/api/v1/people?limit=%d", base, *limit), resolveAPIKey(*apiKeyFlag, *configPath), *timeout)
	if err != nil {
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if err := renderPeople(os.Stdout, body); err != nil {
		errorf("%v", err)
	}
}

func renderPeople(w io.Writer, body []byte) error {
	var reply struct {
		People []core.PersonScore `json:"people"`
		Total  int                `json:"total"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || reply.People == nil {
		return errors.New("the engine did not return a list of persons")
	}
	if len(reply.People) == 0 {
		fmt.Fprintln(w, "No open alert of the last 7 days names a person.")
		return nil
	}
	tbl := NewTable(w, "SCORE", "PERSON", "ADMIN", "WHY")
	for _, p := range reply.People {
		var why []string
		for i, r := range p.Reasons {
			if i == 3 {
				why = append(why, fmt.Sprintf("and %d more", len(p.Reasons)-i))
				break
			}
			why = append(why, fmt.Sprintf("%s (%s, %s, +%d)", r.Title, strings.ToLower(r.Severity), r.Last.Format(time.DateOnly), r.Points))
		}
		name := p.Name
		switch {
		case p.Kind == "host_user":
			name = p.ID
		case name == "":
			name = p.Kind + " " + p.ID
		}
		admin := ""
		if p.Admin {
			admin = "yes"
		}
		tbl.AddRow(fmt.Sprintf("%d %s", p.Score, p.Level), name, admin, strings.Join(why, "; "))
	}
	tbl.Render()
	fmt.Fprintf(w, "\n%d of %d persons, from the open alerts of the last 7 days. The score says who to look at first. It is not proof.\n", len(reply.People), reply.Total)
	return nil
}
