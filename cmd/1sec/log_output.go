package main

// A service has no window. Its log goes to a file that cannot grow without
// end, and problems also go to the event log on Windows.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const maxLogFile = 10 << 20 // one older file of the same size is kept

// startedAsService is true when systemd, launchd or Windows started this program.
func startedAsService() bool { return os.Getenv("ONESEC_SERVICE") == "1" }

// systemLog takes the lines of a Windows service, or is nil.
var systemLog func(line string)

// beforeExit writes out what was said last.
var beforeExit = func() {}

type cappedFile struct {
	path string
	file *os.File
	size int64
	max  int64
}

func openCapped(path string, limit int64) (*cappedFile, error) {
	c := &cappedFile{path: path, max: limit}
	return c, c.open()
}

func (c *cappedFile) open() error {
	file, err := os.OpenFile(c.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	// The folder of a service is closed already, and administrators may read there.
	if !startedAsService() {
		if err := core.RestrictPrivatePath(c.path, false); err != nil {
			_ = file.Close()
			return err
		}
	}
	c.file, c.size = file, info.Size()
	return nil
}

func (c *cappedFile) line(text string) {
	if c.size > 0 && c.size+int64(len(text)) >= c.max {
		_ = c.file.Close()
		// If the older file cannot be replaced, start this one again: a full
		// disk is worse than a lost line.
		if os.Rename(c.path, c.path+".1") != nil {
			_ = os.Truncate(c.path, 0)
		}
		if c.open() != nil {
			c.file = nil
		}
	}
	if c.file == nil && c.open() != nil {
		return
	}
	n, _ := c.file.WriteString(text + "\n")
	c.size += int64(n)
}

// captureOutput sends everything that this program prints to these readers,
// line by line. The returned function waits for the last lines.
func captureOutput(readers ...func(line string)) (func(), error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	os.Stdout, os.Stderr = w, w
	done := make(chan struct{})
	go func() {
		defer close(done)
		input, rest := bufio.NewReaderSize(r, 64<<10), false
		for {
			part, more, err := input.ReadLine()
			if err != nil {
				return
			}
			if !rest { // the end of a line longer than the buffer is dropped
				for _, read := range readers {
					read(string(part))
				}
			}
			rest = more
		}
	}()
	return sync.OnceFunc(func() {
		_ = w.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second): // another program may still hold it
		}
	}), nil
}

// sendOutput moves the output of the engine to a file and to the system's log.
func sendOutput(path string) error {
	var readers []func(string)
	if path != "" {
		file, err := openCapped(path, maxLogFile)
		if err != nil {
			return err
		}
		keepCrash(path + ".crash")
		readers = append(readers, file.line)
	}
	if systemLog != nil {
		readers = append(readers, systemLog)
	}
	if len(readers) == 0 {
		return nil
	}
	finish, err := captureOutput(readers...)
	if err == nil {
		beforeExit = finish
	}
	return err
}

// keepCrash writes the reason of a crash of this program to a file of its own.
func keepCrash(path string) {
	flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
	if info, err := os.Stat(path); err == nil && info.Size() > 1<<20 {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(filepath.Clean(path), flags, 0o600)
	if err != nil {
		return
	}
	_ = debug.SetCrashOutput(file, debug.CrashOptions{})
	_ = file.Close() // the runtime has its own copy
}

// problemLines picks the lines that belong into a log of the whole computer.
// Everybody there can read it, so alerts, which name people and programs, stay out.
type problemLines struct {
	minute time.Time
	sent   int
	left   int
}

const problemsPerMinute = 20

func (p *problemLines) pick(line string, now time.Time) (text string, serious, ok bool) {
	line = shortLine(line, 1000)
	warning := strings.Contains(line, " WRN ") || strings.Contains(line, `"level":"warn"`)
	serious = strings.Contains(line, " ERR ") || strings.Contains(line, " FTL ") || strings.Contains(line, " PNC ") ||
		strings.Contains(line, `"level":"error"`) || strings.Contains(line, `"level":"fatal"`) ||
		strings.HasPrefix(line, "error: ") || strings.HasPrefix(line, "✗")
	if line == "" || !warning && !serious || strings.Contains(line, "SECURITY ALERT") {
		return "", false, false
	}
	left := 0
	if now.Sub(p.minute) >= time.Minute {
		left, p.left = p.left, 0
		p.minute, p.sent = now, 0
	}
	if p.sent >= problemsPerMinute {
		p.left++
		return "", false, false
	}
	p.sent++
	if left > 0 {
		line += fmt.Sprintf(" (%d more in the minutes before; see the log file)", left)
	}
	return line, serious, true
}
