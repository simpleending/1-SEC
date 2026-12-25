package main

import (
	"flag"
	"slices"
	"testing"
)

func TestOptionsCountBeforeAndAfterAName(t *testing.T) {
	for _, c := range []struct {
		args, words []string
		note        string
		port        int
	}{
		{[]string{"id-1", "--note", "nightly backup", "--port", "9"}, []string{"id-1"}, "nightly backup", 9},
		{[]string{"--port", "9", "id-1", "--note=x"}, []string{"id-1"}, "x", 9},
		{[]string{"a", "--port=9", "b"}, []string{"a", "b"}, "", 9},
		{[]string{"--", "--note", "x"}, []string{"--note", "x"}, "", 0},
		{[]string{"id-1", "--note", "--"}, []string{"id-1"}, "--", 0},
		{nil, nil, "", 0},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		note, port := fs.String("note", "", ""), fs.Int("port", 0, "")
		parseAnywhere(fs, c.args)
		if !slices.Equal(fs.Args(), c.words) || *note != c.note || *port != c.port {
			t.Errorf("%q: words %q, note %q, port %d", c.args, fs.Args(), *note, *port)
		}
	}
}
