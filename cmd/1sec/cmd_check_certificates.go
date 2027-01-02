package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
)

// certificateAnswer is what the command shows with --json.
type certificateAnswer struct {
	*maildomain.CertificateList
	FirstLook bool                        `json:"first_look,omitempty"`
	New       []maildomain.NewCertificate `json:"new,omitempty"`
	Strange   bool                        `json:"other_service,omitempty"` // the earlier looks asked another one
}

// checkCertificates lists the certificates of a domain. With a file it also
// says which names have an issuer that they did not have at the last look.
func checkCertificates(name, remember string, asJSON bool) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	var known *maildomain.KnownCertificates
	first := false
	if remember != "" {
		data, err := os.ReadFile(remember) // #nosec G304 -- the person names the file
		if first = errors.Is(err, fs.ErrNotExist); err != nil && !first {
			errorf("--remember: %v", err)
		}
		if known, err = maildomain.ReadKnownCertificates(data, name); err != nil {
			errorf("--remember %s: %v", remember, err)
		}
	}
	list, err := maildomain.NewCertificates().Find(ctx, name)
	if err != nil {
		errorf("the certificates of %s are not known: %v", name, err)
	}
	answer := certificateAnswer{CertificateList: list, FirstLook: first}
	if known != nil {
		answer.Strange = known.Strange(list)
		if answer.New, err = known.Learn(list); err != nil {
			errorf("--remember: %v", err)
		}
		if first {
			answer.New = nil // everything is new to an empty file
		}
	}
	// Show first: if the file cannot be written, the same is new again next time.
	writeCertificates(os.Stdout, answer, asJSON)
	if known != nil {
		data, _ := json.MarshalIndent(known, "", "  ")
		if err := core.WritePrivateFile(remember, append(data, '\n')); err != nil {
			errorf("--remember: %v", err)
		}
	}
	if code := answer.code(known != nil); code != 0 {
		cancel()
		stop()
		os.Exit(code)
	}
}

// code is the exit code. Somebody who asks only for what is new must also hear
// when a part of the list was not read: the new one can stand there.
func (a certificateAnswer) code(remembered bool) int {
	if len(a.New) > 0 || remembered && !a.Complete {
		return 1
	}
	return 0
}

func writeCertificates(w io.Writer, a certificateAnswer, asJSON bool) {
	if asJSON {
		printJSON(w, a)
		return
	}
	const most = 50
	fmt.Fprintf(w, "%s\n  %d certificates that have not ended, as %s knows them\n", bold(a.Domain), len(a.Certificates), a.Source)
	if !a.Complete {
		fmt.Fprintf(w, "  %s  the list goes on, and the rest was not read. A new certificate can be missing here\n", yellow("INCOMPLETE"))
	}
	if len(a.New) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("New since the last look:"))
		for i, n := range a.New {
			if i == most {
				fmt.Fprintf(w, "  %d more. Use --json to see them.\n", len(a.New)-most)
				break
			}
			was := "no certificate before"
			if !n.FirstOne {
				was = "before: " + strings.Join(n.KnownAs, ", ")
			}
			fmt.Fprintf(w, "  %s  %s by %s (%s)\n", n.From.Format(time.DateOnly), n.Name, n.Issuer, was)
		}
		if a.Strange {
			fmt.Fprintf(w, "The earlier looks did not ask %s. It knows other certificates too, so some of these can be older: see the dates.\n", a.Source)
		}
		fmt.Fprintln(w, "If nobody of yours asked for one of these, somebody else controls that name. Look at its DNS entry and the web server behind it, and ask the issuer to revoke the certificate.")
		return
	}
	for i, c := range a.Certificates {
		if i == most {
			fmt.Fprintf(w, "  %d more. Use --json to see them.\n", len(a.Certificates)-most)
			break
		}
		names := c.Names
		more := ""
		if len(names) > 4 {
			more = fmt.Sprintf(" and %d more", len(names)-4)
			names = names[:4]
		}
		fmt.Fprintf(w, "  %s to %s  %s%s by %s\n", c.From.Format(time.DateOnly), c.To.Format(time.DateOnly), strings.Join(names, ", "), more, c.Issuer)
	}
	if a.FirstLook {
		fmt.Fprintln(w, "This was the first look, so read the list yourself. The next one names only what is new.")
	}
}
