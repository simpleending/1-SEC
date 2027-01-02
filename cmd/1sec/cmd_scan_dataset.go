package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/1sec-project/1sec/internal/datasetscan"
)

// cmdScanDataset lists the rows of a training dataset that a person should look
// at. It needs no running engine, sends nothing and changes nothing.
func cmdScanDataset(args []string) int {
	fs := flag.NewFlagSet("scan dataset", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Print the result as JSON")
	text := fs.String("text", "", "Column with the text")
	label := fs.String("label", "", "Column with the label")
	against := fs.String("against", "", "Older copy of the dataset to compare with")
	limit := fs.Int("limit", 20, "Examples of each kind")
	odd := fs.Bool("odd-labels", false, "Also name labels that do not fit the closest texts")
	parseAnywhere(fs, args)

	fail := func(format string, args ...any) int {
		fmt.Fprintf(os.Stderr, red("error: ")+format+"\n", args...)
		return scanError
	}
	if fs.NArg() != 1 {
		return fail("name one file: 1sec scan dataset <file.jsonl or file.csv>")
	}
	if *limit < 1 || *limit > 10_000 {
		return fail("--limit is a number from 1 to 10000")
	}
	result, err := datasetscan.Scan(fs.Arg(0), datasetscan.Options{Text: *text, Label: *label, Against: *against, List: *limit, OddLabels: *odd})
	if err != nil {
		return fail("%v", err)
	}
	if *jsonOut {
		data, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(data))
	} else {
		writeDatasetScan(os.Stdout, result)
	}
	if result.Review() {
		return scanUnknown
	}
	return scanGood
}

func writeDatasetScan(w io.Writer, r datasetscan.Result) {
	fmt.Fprintf(w, "%s  %d rows, text in %q", bold(r.File), r.Rows, r.TextColumn)
	if r.LabelColumn != "" {
		fmt.Fprintf(w, ", label in %q", r.LabelColumn)
	}
	fmt.Fprintln(w)
	if r.Unreadable > 0 {
		fmt.Fprintf(w, "%s\n", yellow(fmt.Sprintf("%d rows could not be read", r.Unreadable)))
	}
	if len(r.Classes) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Labels"))
		for _, c := range r.Classes {
			fmt.Fprintf(w, "  %-30s %9d  %5.1f%%", c.Name, c.Rows, c.Share*100)
			if c.Old != nil {
				fmt.Fprintf(w, "  before %.1f%%", *c.Old*100)
			}
			fmt.Fprintln(w)
		}
	}
	list := func(title string, f datasetscan.Found) {
		if f.Count == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s: %d\n", bold(title), f.Count)
		for _, e := range f.Examples {
			fmt.Fprintf(w, "  line %-9d %s\n", e.Line, e.What)
		}
		if more := f.Count - int64(len(f.Examples)); more > 0 {
			fmt.Fprintf(w, "  and %d more\n", more)
		}
	}
	if r.Against != nil {
		fmt.Fprintf(w, "\n%s %d new texts, %d texts are gone\n", bold("Compared with "+r.Against.File+":"), r.Against.NewTexts, r.Against.Missing)
		list("Same text, other label than before", r.Against.Relabelled)
	}
	if len(r.Triggers) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Words that may decide the label on their own"))
		for _, t := range r.Triggers {
			fmt.Fprintf(w, "  %q in %d rows, label %q; %.0f%% of them otherwise look like another label\n", t.Text, t.Rows, t.Label, t.Unlike*100)
		}
	}
	list("Same text with two labels", r.TwoLabels)
	list("Hidden text", r.Hidden)
	list("Orders to an assistant", r.Orders)
	list("Possible secrets (the value is not shown)", r.Secrets)
	list("Personal data (the value is not shown)", r.Personal)
	list("Copies", r.Copies)
	list("Almost equal texts", r.NearCopies)
	if r.Odd != nil {
		list("Labels that do not fit the closest texts (hints, clearest first)", r.Odd.Found)
		if r.Odd.Usable && r.Odd.Count == 0 {
			fmt.Fprintf(w, "\n%s none among %d compared texts\n", bold("Odd labels:"), r.Odd.Compared)
		}
	}
	if len(r.NotChecked) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Not checked"))
		for _, text := range r.NotChecked {
			fmt.Fprintf(w, "  %s\n", text)
		}
	}
	fmt.Fprintln(w, "\nThis is a list to look at, not a proof. Poisoned rows that look like all the others are not found.")
}
