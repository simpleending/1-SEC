package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/modules/ransomware"
	"github.com/1sec-project/1sec/internal/restore"
)

const restoreUsage = "use 1sec restore list, preview or copy, and the folder that you want back. See 1sec help restore"

func cmdRestore(args []string) {
	if len(args) == 0 || !slices.Contains([]string{"list", "preview", "copy"}, args[0]) {
		errorf("%s", restoreUsage)
	}
	word := args[0]
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	o := addAPIOptions(fs)
	id := fs.String("copy", "", "The ID of a copy from the list")
	before := fs.String("before", "", "Take the last copy before this time")
	alert := fs.String("alert", "", "Take the last copy before this alert")
	to := fs.String("to", "", "copy: a new or empty folder")
	with := fs.String("with", "", "restic or borg, or its full path")
	repo := fs.String("repo", "", "The repository for --with")
	parseAnywhere(fs, args[1:])
	if fs.NArg() != 1 {
		errorf("%s", restoreUsage)
	}
	folder, err := restore.Clean(fs.Arg(0))
	if err != nil {
		errorf("%v", err)
	}
	if info, err := os.Stat(folder); err == nil && !info.IsDir() {
		errorf("%s is a file. Name the folder that holds it", folder)
	}
	source := restore.OnDisk(folder)
	if *with != "" {
		if source, err = restore.Program(*with, *repo, folder); err != nil {
			errorf("%v", err)
		}
	} else if *repo != "" {
		errorf("--repo needs --with restic or --with borg")
	}
	if *before != "" && *alert != "" {
		errorf("use --before or --alert, not both")
	}
	if word == "copy" && *to == "" {
		errorf("name a new folder with --to")
	}
	var limit time.Time
	switch {
	case *before != "":
		limit, err = readMoment(*before)
	case *alert != "":
		base, key := o.connect()
		limit, err = alertTime(base, key, *alert, *o.timeout)
	}
	if err != nil {
		errorf("%v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	job := restoreJob{source: source, folder: folder, before: limit, id: *id, to: *to, options: restore.Defaults(ransomware.LooksEncrypted), out: os.Stdout}
	if err := job.run(ctx, word); err != nil {
		errorf("%v", err)
	}
}

// readMoment takes the forms in which a person writes a time, as local time.
func readMoment(text string) (time.Time, error) {
	if at, err := time.Parse(time.RFC3339, text); err == nil {
		return at, nil
	}
	for _, form := range []string{time.DateTime, "2006-01-02 15:04", "2006-01-02T15:04", time.DateOnly} {
		if at, err := time.ParseInLocation(form, text, time.Local); err == nil {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a time such as \"2027-01-02 14:30\"", shortLine(text, 60))
}

func alertTime(base, key, id string, patience time.Duration) (time.Time, error) {
	body, err := apiGet(base+"/api/v1/alerts/"+url.PathEscape(id), key, patience)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the alert: %w. If the engine does not run, use --before with a time", err)
	}
	var alert struct {
		Timestamp time.Time `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &alert); err != nil || alert.Timestamp.IsZero() {
		return time.Time{}, errors.New("the engine did not give the time of this alert")
	}
	return alert.Timestamp, nil
}

type restoreJob struct {
	source  restore.Source
	folder  string
	before  time.Time
	id, to  string
	options restore.Options
	out     io.Writer
}

func (j restoreJob) run(ctx context.Context, word string) error {
	if word == "copy" { // before a long search
		if _, err := restore.CheckTarget(j.folder, j.to); err != nil {
			return err
		}
	}
	copies, notes, err := j.source.Copies(ctx)
	if err != nil {
		return err
	}
	if word == "list" {
		j.list(copies, notes)
		return nil
	}
	c, err := j.choose(copies, notes)
	if err != nil {
		return err
	}
	fmt.Fprintf(j.out, "Copy %s of %s\n", bold(oneLine(c.ID)), when(c.Time))
	if word == "preview" {
		return j.preview(ctx, c)
	}
	return j.copyOut(ctx, c)
}

func when(t time.Time) string {
	if t.IsZero() {
		return "an unknown time"
	}
	return t.Local().Format("2006-01-02 15:04:05 -07:00")
}

func (j restoreJob) list(copies []restore.Copy, notes []string) {
	if len(copies) == 0 {
		fmt.Fprintf(j.out, "No copy of %s was found.\n", oneLine(j.folder))
	} else {
		last, found := restore.Before(copies, j.before)
		table := NewTable(j.out, "ID", "TIME", "MADE BY", "")
		for _, c := range copies {
			mark := ""
			if found && c.ID == last.ID {
				mark = "the last one before " + when(j.before)
			}
			table.AddRow(c.ID, when(c.Time), c.About, mark)
		}
		table.Render()
		if !j.before.IsZero() && !found {
			fmt.Fprintf(j.out, "No copy is older than %s.\n", when(j.before))
		}
	}
	for _, note := range notes {
		fmt.Fprintln(j.out, oneLine(note))
	}
	if len(copies) > 0 {
		fmt.Fprintln(j.out, "An attack can begin long before the first alert, so an older copy can be the better one.\nNext: 1sec restore preview FOLDER --copy ID")
	}
}

func (j restoreJob) choose(copies []restore.Copy, notes []string) (restore.Copy, error) {
	if j.id != "" {
		at := slices.IndexFunc(copies, func(c restore.Copy) bool { return c.ID == j.id })
		if at < 0 {
			return restore.Copy{}, fmt.Errorf("no copy %s holds this folder. See 1sec restore list", shortLine(j.id, 80))
		}
		return copies[at], nil
	}
	if j.before.IsZero() {
		return restore.Copy{}, errors.New("choose a copy with --copy ID, --before TIME or --alert ID")
	}
	c, found := restore.Before(copies, j.before)
	if !found {
		return c, fmt.Errorf("no copy is older than %s. %s", when(j.before), shortLine(strings.Join(notes, " "), 400))
	}
	return c, nil
}

func (j restoreJob) names(title string, n restore.Names) {
	if n.Count == 0 {
		return
	}
	fmt.Fprintf(j.out, "  %d %s\n", n.Count, title)
	for _, name := range n.First {
		fmt.Fprintf(j.out, "      %s\n", shortLine(name, 200))
	}
	if more := n.Count - len(n.First); more > 0 {
		fmt.Fprintf(j.out, "      and %d more\n", more)
	}
}

func (j restoreJob) skipped(s restore.Skipped) {
	for _, reason := range slices.Sorted(maps.Keys(s)) {
		j.names("not copied: "+reason, *s[reason])
	}
}

// cannotTell is the last line of every look into a copy.
const cannotTell = "1-SEC cannot tell for sure whether a copy was made after the encryption began. Open some files yourself before you trust it."

func (j restoreJob) suspicious(n restore.Names) {
	if n.Count > 0 {
		fmt.Fprintln(j.out, yellow("Some files of this copy may be encrypted already. Look at an older copy too."))
		j.names("files hold random bytes or have an ending that ransomware uses", n)
	}
}

func (j restoreJob) preview(ctx context.Context, c restore.Copy) error {
	d, err := restore.Preview(ctx, j.source, c, j.folder, j.options)
	if err != nil {
		return err
	}
	fmt.Fprintf(j.out, "It holds %d files, %s. Compared with the folder now:\n", d.Files, humanBytes(d.Bytes))
	fmt.Fprintf(j.out, "  %d files have the same size and time; their content was not compared\n", d.Same)
	j.names("files have another size or time", d.Changed)
	j.names("files are only in the copy", d.Missing)
	j.names("files are only in the folder now", d.OnlyHere)
	if !d.AllChecked {
		fmt.Fprintln(j.out, "  The files that are only in the folder now are not complete: there are too many files, or some folders could not be read.")
	}
	j.skipped(d.Skipped)
	j.suspicious(d.Suspicious)
	if !d.Looked {
		fmt.Fprintln(j.out, "The content was not looked at. That happens during the copy.")
	}
	fmt.Fprintln(j.out, cannotTell)
	fmt.Fprintln(j.out, "Nothing was changed. Next: 1sec restore copy FOLDER --copy ID --to NEW-FOLDER")
	return nil
}

func (j restoreJob) copyOut(ctx context.Context, c restore.Copy) error {
	r, err := restore.CopyOut(ctx, j.source, c, j.folder, j.to, j.options)
	if r == nil {
		return err
	}
	mark := green("✓")
	if err != nil {
		mark = red("✗ Not complete:")
	}
	fmt.Fprintf(j.out, "%s %d files, %s, are in %s\n", mark, r.Copied, humanBytes(r.Bytes), oneLine(filepath.Clean(r.To)))
	j.skipped(r.Skipped)
	j.suspicious(r.Suspicious)
	fmt.Fprintln(j.out, cannotTell)
	rights := "The files belong to your account, and only it can read them."
	if !r.Private {
		rights = "The folder was there before, so its rights say who can read the files. Name a new folder to keep them private."
	}
	fmt.Fprintln(j.out, rights+" The folder itself was not changed. Move the files back after the computer is clean.")
	return err
}
