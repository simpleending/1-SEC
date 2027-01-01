package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/dsse"
	"github.com/1sec-project/1sec/internal/modelfile"
	"github.com/1sec-project/1sec/internal/reportfile"
)

// The exit codes of scan model and scan dataset, for use in a build.
const (
	scanGood    = 0
	scanBad     = 1
	scanError   = 2
	scanUnknown = 3
)

type modelScan struct {
	modelfile.Folder
	NotAllowed []string               `json:"format_not_allowed,omitempty"`
	Compared   []modelfile.Comparison `json:"compared,omitempty"`
}

// cmdScanModel reads model files on this computer. It needs no running engine,
// sends nothing and never opens a model with its own library.
func cmdScanModel(args []string) int {
	fs := flag.NewFlagSet("scan model", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Print the result as JSON")
	writeList := fs.String("write-list", "", "Save the SHA-256 of every file to a new list")
	list := fs.String("list", "", "Compare the files with a saved list")
	signature := fs.String("signature", "", "OpenSSF model signature to check")
	key := fs.String("key", "", "Public key file of the signer (PEM)")
	formats := fs.String("formats", "", "Formats that are allowed, separated by commas")
	parseAnywhere(fs, args)

	fail := func(format string, args ...any) int {
		fmt.Fprintf(os.Stderr, red("error: ")+format+"\n", args...)
		return scanError
	}
	if fs.NArg() != 1 {
		return fail("name one model file or folder: 1sec scan model <file or folder>")
	}
	if (*signature == "") != (*key == "") {
		return fail("--signature and --key belong together")
	}
	root := fs.Arg(0)
	var allowed []string
	if *formats != "" {
		var err error
		if allowed, err = modelfile.KnownFormats(strings.Split(*formats, ",")); err != nil {
			return fail("--formats: %v", err)
		}
	}

	folder, err := modelfile.ReadFolder(root)
	if err != nil {
		return fail("%v", err)
	}
	result := modelScan{Folder: folder}
	for _, f := range folder.Files {
		if allowed != nil && !modelfile.Allowed(f.Format, allowed) {
			result.NotAllowed = append(result.NotAllowed, f.File+" ("+f.Format+")")
		}
	}
	if *list != "" || *signature != "" || *writeList != "" {
		found, err := modelfile.Hashes(root, *list, *signature, *key)
		if err != nil {
			return fail("%v", err)
		}
		if *list != "" {
			approved, err := modelfile.ReadList(*list)
			if err != nil {
				return fail("%v", err)
			}
			c := modelfile.Compare(approved, found)
			c.By = "list"
			result.Compared = append(result.Compared, c)
		}
		if *signature != "" {
			keys, err := dsse.LoadKeys([]string{*key})
			if err != nil {
				return fail("%v", err)
			}
			signed, ignore, err := modelfile.SignedFiles(*signature, keys)
			if err != nil {
				return fail("signature: %v", err)
			}
			rest := map[string]string{}
			for name, hash := range found {
				rest[name] = hash
			}
			modelfile.Without(rest, ignore)
			c := modelfile.Compare(signed, rest)
			c.By = "signature"
			result.Compared = append(result.Compared, c)
		}
		if *writeList != "" {
			if *writeList == "-" {
				return fail("--write-list needs a file name")
			}
			if err := reportfile.WriteNew(*writeList, os.Stdout, func(w io.Writer) error { return modelfile.WriteList(w, found) }); err != nil {
				return fail("%v", err)
			}
		}
	}

	if *jsonOut {
		data, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(data))
	} else {
		writeModelScan(os.Stdout, result)
		if *writeList != "" {
			fmt.Printf("The list is in %s.\n", *writeList)
		}
	}
	return result.exitCode()
}

func (r modelScan) exitCode() int {
	changed := slices.ContainsFunc(r.Compared, func(c modelfile.Comparison) bool { return !c.Same() })
	switch {
	case r.Verdict == modelfile.Harmful, changed, len(r.NotAllowed) > 0:
		return scanBad
	case r.Verdict == modelfile.Clean:
		return scanGood
	}
	return scanUnknown
}

func writeModelScan(w io.Writer, r modelScan) {
	label := map[string]string{
		modelfile.Clean: green("CLEAN"), modelfile.Partly: yellow("NOT FULLY READ"),
		modelfile.Look: yellow("REVIEW"), modelfile.Harmful: red("DANGEROUS"),
	}
	for _, f := range r.Files {
		fmt.Fprintf(w, "%s  %s (%s)\n", label[f.Verdict], filepath.ToSlash(f.File), f.Format)
		for _, finding := range f.Findings {
			where := ""
			if finding.Where != "" {
				where = finding.Where + ": "
			}
			fmt.Fprintf(w, "    %s%s\n", where, finding.What)
		}
		if f.LeftOut > 0 {
			fmt.Fprintf(w, "    and %d more findings\n", f.LeftOut)
		}
	}
	for _, name := range r.NotAllowed {
		fmt.Fprintf(w, "%s  %s is no allowed format\n", red("NOT ALLOWED"), name)
	}
	for _, c := range r.Compared {
		if c.Same() {
			fmt.Fprintf(w, "%s  all %d files are as in the %s\n", green("SAME"), c.Checked, c.By)
			continue
		}
		for _, group := range []struct {
			what  string
			names []string
		}{{"changed", c.Changed}, {"missing", c.Missing}, {"not in the " + c.By, c.Extra}} {
			for i, name := range group.names {
				if i == 50 {
					fmt.Fprintf(w, "    and %d more\n", len(group.names)-i)
					break
				}
				fmt.Fprintf(w, "%s  %s: %s\n", red("DIFFERENT"), name, group.what)
			}
		}
	}
	for _, text := range r.NotOpened {
		fmt.Fprintf(w, "%s  %s\n", yellow("NOT OPENED"), text)
	}
	fmt.Fprintf(w, "\n%d model file(s) read, %d other file(s) not judged", len(r.Files), r.OtherFiles)
	if r.PythonFiles > 0 {
		fmt.Fprintf(w, ", %d Python file(s) not read: look at them before you run them", r.PythonFiles)
	}
	fmt.Fprintln(w, ". Nothing was run. Clean means that no code was found in a file, not that the model gives good answers.")
}
