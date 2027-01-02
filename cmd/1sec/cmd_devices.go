package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/modules/iot"
)

// cmdDevices shows the devices that the engine saw, and who talks to the
// controllers among them.
func cmdDevices(args []string) {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profileFlag := fs.String("profile", "", "Named profile to use")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	host := fs.String("host", envHost(""), "API host override")
	port := fs.Int("port", envPort(0), "API port override")
	apiKey := fs.String("api-key", "", "API key")
	timeout := fs.Duration("timeout", 15*time.Second, "Request timeout")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)
	base, key := apiBase(*configPath, *host, *port)+"/api/v1/devices", resolveAPIKey(*apiKey, *configPath)

	action, device, partner := fs.Arg(0), fs.Arg(1), fs.Arg(2)
	usable := false
	switch action {
	case "":
		action, usable = "list", true
	case "list", "export":
		usable = fs.NArg() == 1
	case "show":
		usable = fs.NArg() == 2
	case "accept", "forget":
		usable = fs.NArg() == 2 || fs.NArg() == 3
	}
	if !usable {
		errorf("use 1sec devices, 1sec devices show <device>, 1sec devices accept|forget <device> [<partner>], or 1sec devices export")
	}

	if action == "accept" || action == "forget" {
		payload, _ := json.Marshal(map[string]string{"device": device, "partner": partner})
		body, err := apiPost(base+"/"+action, payload, key, *timeout)
		if err != nil {
			errorf("%v", err)
		}
		if outFmt == FormatJSON {
			fmt.Println(strings.TrimSpace(string(body)))
			return
		}
		writeDeviceChange(os.Stdout, action, device, partner, body)
		return
	}
	query := url.Values{"limit": {"20000"}}
	if device != "" {
		query.Set("device", device)
	}
	body, err := apiGet(base+"?"+query.Encode(), key, *timeout)
	if err != nil {
		errorf("%v", err)
	}
	var view iot.DeviceView
	if err := json.Unmarshal(body, &view); err != nil {
		errorf("the engine sent an answer this version does not know")
	}
	switch {
	case action == "export":
		data, notes, err := exportDevices(view)
		if err != nil {
			errorf("%v", err)
		}
		fmt.Println(string(data))
		for _, note := range notes {
			fmt.Fprintln(os.Stderr, note)
		}
	case outFmt == FormatJSON:
		fmt.Println(strings.TrimSpace(string(body)))
	default:
		writeDevices(os.Stdout, view, device != "")
	}
}

func writeDeviceChange(w io.Writer, action, device, partner string, body []byte) {
	var answer struct {
		Accepted  int `json:"accepted"`
		Forgotten int `json:"forgotten"`
	}
	_ = json.Unmarshal(body, &answer)
	device, partner = oneLine(device), oneLine(partner)
	switch {
	case answer.Accepted+answer.Forgotten == 0:
		fmt.Fprintln(w, "Nothing changed: no such contact is waiting.")
	case action == "accept":
		fmt.Fprintf(w, "%s %d new contact(s) of %s now count as normal.\n", green("✓"), answer.Accepted, device)
	case partner == "":
		fmt.Fprintf(w, "%s %s left the list with all that was learned. It is new when it is seen again.\n", green("✓"), device)
	default:
		fmt.Fprintf(w, "%s %s is no longer a known partner of %s.\n", green("✓"), partner, device)
	}
}

func writeDevices(w io.Writer, view iot.DeviceView, one bool) {
	if view.Problem != "" {
		fmt.Fprintf(w, "%s %s\n\n", red("Problem:"), oneLine(view.Problem))
	}
	if len(view.Devices) == 0 {
		fmt.Fprintln(w, "No device was seen yet. Devices come from Zeek, Suricata, firewall and flow logs, and from events of your own tools.")
		return
	}
	day := func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }
	table := NewTable(w, "ADDRESS", "MAC", "NAME", "MAKER", "MODEL", "ZONE", "SPEAKS", "FIRST SEEN", "LAST SEEN", "NOTE")
	for _, d := range view.Devices {
		var notes []string
		if d.PrivateMAC {
			notes = append(notes, "made-up MAC")
		}
		if !d.UsedTwice.IsZero() {
			notes = append(notes, "address used twice "+d.UsedTwice.Local().Format("2006-01-02"))
		}
		if d.Important {
			notes = append(notes, "important")
		}
		if !d.SilentSince.IsZero() {
			notes = append(notes, "silent since "+day(d.SilentSince))
		}
		if d.Learning {
			notes = append(notes, "learning")
		}
		if d.NewContacts > 0 {
			notes = append(notes, fmt.Sprintf("%d new contact(s)", d.NewContacts))
		}
		if d.Advice != nil && len(d.Advice.Advisories) > 0 {
			ids := d.Advice.Advisories
			text := "affected: " + strings.Join(ids[:min(len(ids), 3)], " ")
			if len(ids) > 3 {
				text += fmt.Sprintf(" and %d more", len(ids)-3)
			}
			notes = append(notes, oneLine(text))
		}
		address := ""
		if len(d.IPs) > 0 {
			address = d.IPs[0]
		}
		maker := d.Vendor
		if maker == "" && d.CardMaker != "" {
			maker = d.CardMaker + " (card)"
		}
		table.AddRow(address, d.MAC, d.Name, maker, d.Model, d.Zone, strings.Join(d.Protocols, " "), day(d.First), day(d.Last), strings.Join(notes, ", "))
	}
	table.Render()
	if !one {
		fmt.Fprintf(w, "\n%d of %d devices, seen since %s.\n", len(view.Devices), view.Total, day(view.Since))
		if view.NotKept > 0 {
			fmt.Fprintln(w, "The list is full, so more devices were seen than it holds.")
		}
		if len(view.NotHeard) > 0 {
			fmt.Fprintf(w, "In important_devices, but in no log: %s\n", oneLine(strings.Join(view.NotHeard, ", ")))
		}
		if view.Advised {
			writeAdviceCounts(w, view)
		}
		return
	}
	d := view.Devices[0]
	if len(d.IPs) > 1 {
		fmt.Fprintf(w, "\nAll addresses: %s\n", strings.Join(d.IPs, ", "))
	}
	if d.Firmware != "" {
		fmt.Fprintf(w, "Firmware: %s\n", oneLine(d.Firmware))
	}
	writeAdvice(w, d.Advice)
	if len(d.Talks) == 0 {
		if view.LearnDays == 0 {
			fmt.Fprintln(w, "\nContacts of controllers are not learned. Set learn_contacts_days to turn it on.")
		}
		return
	}
	fmt.Fprintf(w, "\n%s\n", bold("Who talks to it"))
	talks := NewTable(w, "PARTNER", "PORT", "PROTOCOL", "ORDERS", "CHANGES IT", "FIRST SEEN", "LAST SEEN", "STATE")
	for _, t := range d.Talks {
		state, port, changes := "known", "", "no"
		if t.New {
			state = yellow("new")
		} else if t.FirstChange {
			state = yellow("first change")
		}
		if t.Port > 0 {
			port = strconv.Itoa(t.Port)
			if t.Port == iot.DynamicPorts {
				port += "+" // all high ports are one contact
			}
		}
		if t.Changes {
			changes = "yes"
		}
		talks.AddRow(t.Partner, port, t.Protocol, strings.Join(t.Codes, ", "), changes, day(t.First), day(t.Last), state)
	}
	talks.Render()
}

// writeAdviceCounts says how many devices the advisories can judge at all.
func writeAdviceCounts(w io.Writer, view iot.DeviceView) {
	states, silent := map[string]int{}, 0
	for _, d := range view.Devices {
		if d.Advice == nil {
			silent++
		} else {
			states[d.Advice.State]++
		}
	}
	unknown, affected := states["unknown"], states["affected"]
	other := len(view.Devices) - silent - unknown - affected
	fmt.Fprintf(w, "Advisories: %d affected, %d not affected or not listed, %d unknown. %d devices do not say maker, model and version, are in your inventory, or wait for the next reading.\n", affected, other, unknown, silent)
	if view.AdviceProblem != "" {
		fmt.Fprintf(w, "Advisories: %s\n", oneLine(view.AdviceProblem))
	}
}

func writeAdvice(w io.Writer, advice *iot.DeviceAdvice) {
	if advice == nil {
		return
	}
	fmt.Fprintf(w, "Advisories: %s\n", strings.ReplaceAll(advice.State, "_", " "))
	for _, l := range advice.Links {
		fmt.Fprintf(w, "  %s  %s  %s\n", oneLine(l.Advisory), oneLine(l.Vulnerability), strings.ReplaceAll(l.Status, "_", " "))
	}
	if len(advice.Similar) > 0 {
		fmt.Fprintf(w, "  Similar names in the advisories: %s. Check them yourself.\n", oneLine(strings.Join(advice.Similar, "; ")))
	}
}

const mostExported = 10_000 // what device_inventory accepts

// exportDevices writes the list in the form of the setting device_inventory, so
// that a person can check it and make it the own list.
func exportDevices(view iot.DeviceView) ([]byte, []string, error) {
	type entry struct {
		ID       string `json:"id"`
		IP       string `json:"ip,omitempty"`
		MAC      string `json:"mac,omitempty"`
		Vendor   string `json:"vendor,omitempty"`
		Model    string `json:"model,omitempty"`
		Firmware string `json:"firmware_version,omitempty"`
		Observed string `json:"observed_at,omitempty"`
		Source   string `json:"source,omitempty"`
	}
	var notes []string
	entries, used, left, phones := []entry{}, map[string]bool{}, 0, 0
	for _, d := range slices.Backward(view.Devices) { // the oldest first
		e := entry{ID: d.Name, MAC: d.MAC, Vendor: d.Vendor, Model: d.Model, Firmware: d.Firmware, Observed: d.Last.UTC().Format(time.RFC3339), Source: "seen by 1-SEC"}
		if len(d.IPs) > 0 {
			e.IP = d.IPs[0]
		}
		if e.IP == "" && e.MAC == "" || len(entries) == mostExported {
			left++
			continue
		}
		if e.ID == "" || used[e.ID] {
			e.ID = e.MAC
		}
		if e.ID == "" || used[e.ID] {
			e.ID = e.IP
		}
		if used[e.ID] {
			left++
			continue
		}
		used[e.ID] = true
		if d.PrivateMAC {
			phones++
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, nil, errors.New("there is no device to export yet")
	}
	if left > 0 {
		notes = append(notes, fmt.Sprintf("%d device(s) were left out: no address, a name that is taken, or more than %d devices.", left, mostExported))
	}
	if phones > 0 {
		notes = append(notes, fmt.Sprintf("%d device(s) have a hardware address that they made up, as phones do. It can change, so you may want to remove them.", phones))
	}
	notes = append(notes, "Check each entry before you use this file as device_inventory: it holds what was seen, also a device that should not be there.")
	data, err := json.MarshalIndent(map[string]any{"devices": entries}, "", "  ")
	return data, notes, err
}
