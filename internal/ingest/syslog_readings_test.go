package ingest

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestSyslogReadingsAreBounded(t *testing.T) {
	s := NewSyslogServer(&core.SyslogConfig{ExpectEvery: "2h"}, nil, zerolog.Nop())
	for i := range maxCountedSenders + 50 { // UDP senders can be invented
		s.count(fmt.Sprint("sender", i))
	}
	s.count("sender0")
	r := s.Readings()
	if len(r) != maxCountedSenders+1 || r[0].Key != core.SyslogSource || r[0].Lines != maxCountedSenders+51 || r[0].ExpectEvery != "2h" {
		t.Fatalf("%d %+v", len(r), r[0])
	}
	for _, one := range r {
		if one.Key == core.SyslogSource+"\x00sender0" && one.Lines != 2 {
			t.Fatal(one)
		}
	}
}
