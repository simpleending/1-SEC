package main

import (
	"fmt"
	"io"
	"strings"
)

// writeWebDoor says in one line what the web door does, and in others what it
// could not do.
func writeWebDoor(w io.Writer, status map[string]any) {
	door, _ := status["web_door"].(map[string]any)
	if door == nil {
		return
	}
	count := func(name string) int64 { n, _ := door[name].(float64); return int64(n) }
	mode, _ := door["mode"].(string)
	mode = plainWord(mode)
	if strings.Contains(mode, "dry_run") {
		mode = yellow(mode)
	}
	fmt.Fprintf(w, "  %-18s %s; asked %d, refused %d, reported %d, unsure %d\n", "Web door:", mode, count("asked"), count("refused"), count("reported"), count("unsure"))
	var own []string
	for _, c := range []struct{ name, text string }{{"refused_address", "from blocked addresses"}, {"refused_limit", "over a limit"}, {"refused_rule", "by your own rules"}} {
		if n := count(c.name); n > 0 {
			own = append(own, fmt.Sprintf("%d %s", n, c.text))
		}
	}
	if len(own) > 0 {
		fmt.Fprintf(w, "  %-18s refused %s\n", "", strings.Join(own, ", "))
	}
	if n := count("sent_to_check"); n > 0 {
		fmt.Fprintf(w, "  %-18s showed the human check %d times\n", "", n)
	}
	if n := count("country_file_days"); n > 180 {
		fmt.Fprintf(w, "  %-18s %s\n", "", yellow(fmt.Sprintf("the file with the countries of addresses is %d days old; addresses move, so get a new one", n)))
	}
	for _, c := range []struct{ name, text string }{
		{"held_back", "would have been refused without enforcement.dry_run"}, {"uncounted", "requests were not counted for a limit, because too many visitors came at once"}, {"late", "findings came after the answer"},
		{"unchecked", "requests were not searched completely, because too much came at once"}, {"reports_lost", "reports could not be stored"},
	} {
		if n := count(c.name); n > 0 {
			fmt.Fprintf(w, "  %-18s %s\n", "", yellow(fmt.Sprintf("%d %s", n, c.text)))
		}
	}
}
