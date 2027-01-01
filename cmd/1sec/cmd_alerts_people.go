package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// cmdAlertsRisk shows which people or computers to look at first.
func cmdAlertsRisk(what string, args []string) {
	fs := flag.NewFlagSet("alerts-"+what, flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	limit := fs.Int("limit", 20, "Maximum entries to show")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	body, err := apiGet(fmt.Sprintf("%s/api/v1/%s?limit=%d", base, what, *limit), resolveAPIKey(*apiKeyFlag, *configPath), *timeout)
	if err != nil {
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if err := renderRisk(os.Stdout, what, body); err != nil {
		errorf("%v", err)
	}
}

func renderRisk(w io.Writer, what string, body []byte) error {
	var reply struct {
		People    []core.PersonScore `json:"people"`
		Computers []core.PersonScore `json:"computers"`
		Total     int                `json:"total"`
	}
	list, one, many := &reply.People, "person", "persons"
	if what == "computers" {
		list, one, many = &reply.Computers, "computer", "computers"
	}
	if err := json.Unmarshal(body, &reply); err != nil || *list == nil {
		return fmt.Errorf("the engine did not return a list of %s", many)
	}
	if len(*list) == 0 {
		fmt.Fprintf(w, "No open alert of the last 7 days names a %s.\n", one)
		return nil
	}
	columns := []string{"SCORE", "PERSON", "ADMIN", "WHY"}
	if what == "computers" {
		columns = []string{"SCORE", "COMPUTER", "WHY"}
	}
	tbl := NewTable(w, columns...)
	for _, p := range *list {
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
		row := []string{fmt.Sprintf("%d %s", p.Score, p.Level), name, admin, strings.Join(why, "; ")}
		if what == "computers" {
			row = slices.Delete(row, 2, 3)
		}
		tbl.AddRow(row...)
	}
	tbl.Render()
	fmt.Fprintf(w, "\n%d of %d %s, from the open alerts of the last 7 days. The score says where to look first. It is not proof.\n", len(*list), reply.Total, many)
	return nil
}
