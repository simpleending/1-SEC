package main

import (
	_ "embed"
	"errors"
	"flag"
	"io"
)

//go:embed agent_guide.md
var agentGuide string

// cmdAgent prints how an AI assistant looks after this installation. It reads
// and changes nothing, so an assistant can start with it.
func cmdAgent(args []string, out io.Writer) error {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("this command takes no options")
	}
	_, err := io.WriteString(out, thisProgram().in(agentGuide))
	return err
}
