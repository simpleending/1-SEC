package main

// A service has no window. Its log goes to a file that cannot grow without
// end, and problems also go to the event log on Windows.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	// retry is the size at which to look again after the file could not be moved.
	retry int64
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
	if c.file != nil && c.size > 0 && c.size+int64(len(text)) >= max(c.max, c.retry) {
		_ = c.file.Close()
		// On Windows a program that reads the log can prevent the new name. Write
		// on and try later, but not without end: a full disk is worse.
		c.retry = 0
		if os.Rename(c.path, c.path+".1") != nil {
			if c.retry = c.size + c.max/20; c.size >= 2*c.max {
				_ = os.Truncate(c.path, 0)
				c.retry = 0
			}
		}
		c.file = nil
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
// Everybody there can read it, so alerts, which name people and programs, stay
// out, and so do the values behind a message.
type problemLines struct {
	minute time.Time
	sent   int
	left   int
}

const problemsPerMinute = 20

// logField is where the message of a log line ends and its values begin.
var logField = regexp.MustCompile(` [a-zA-Z_][\w.-]*=`)

func (p *problemLines) pick(line string, now time.Time) (text string, serious, ok bool) {
	line = shortLine(line, 1000)
	var parts struct{ Level, Message string }
	if json.Unmarshal([]byte(line), &parts) == nil {
		line = map[string]string{"warn": " WRN ", "error": " ERR ", "fatal": " FTL ", "panic": " PNC "}[parts.Level] + parts.Message
	}
	warning := strings.Contains(line, " WRN ")
	serious = strings.Contains(line, " ERR ") || strings.Contains(line, " FTL ") || strings.Contains(line, " PNC ") ||
		strings.HasPrefix(line, "error: ") || strings.HasPrefix(line, "✗")
	if line == "" || !warning && !serious || strings.Contains(line, "SECURITY ALERT") {
		return "", false, false
	}
	if at := logField.FindStringIndex(line); at != nil && (warning || !strings.HasPrefix(line, "error: ") && !strings.HasPrefix(line, "✗")) {
		line = line[:at[0]]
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
