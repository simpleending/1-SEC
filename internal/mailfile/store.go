package mailfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxFiles bounds one run over a folder.
const maxFiles = 20000

// Result is one message of a file, or the reason why it could not be read.
type Result struct {
	File    string
	Number  int // place in an MBOX file, from 1; 0 for a file with one message
	Message *Message
	Err     error
}

// ReadFile reads a whole message file, up to one byte over the limit, so that
// Parse can tell that something is missing.
func ReadFile(path string, open func(string) (*os.File, error)) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path) // a pipe would block
	}
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxMessage+1))
}

// Walk reads the messages of one file or folder and hands each to seen, which
// returns false to stop. It takes every file in the folders "cur" and "new" of
// a Maildir, and elsewhere the files whose names end in .eml or .mbox.
func Walk(path string, seen func(Result) bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		readMail(path, seen)
		return nil
	}
	files := 0
	errStop := errors.New("stop")
	err = filepath.WalkDir(path, func(file string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			if !seen(Result{File: file, Err: err}) {
				return errStop
			}
			return nil
		case !d.Type().IsRegular() || !isMail(file):
			return nil
		}
		if files++; files > maxFiles {
			return fmt.Errorf("the folder has more than %d messages; check its parts one by one", maxFiles)
		}
		if !readMail(file, seen) {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

func isMail(file string) bool {
	switch filepath.Base(filepath.Dir(file)) {
	case "cur", "new":
		return !strings.HasPrefix(filepath.Base(file), ".")
	}
	switch strings.ToLower(filepath.Ext(file)) {
	case ".eml", ".mbox":
		return true
	}
	return false
}

func readMail(path string, seen func(Result) bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return seen(Result{File: path, Err: err})
	}
	defer f.Close()
	in := bufio.NewReaderSize(f, 64<<10)
	if start, _ := in.Peek(5); string(start) == "From " {
		goOn := true
		err := splitMbox(in, func(n int, raw []byte) bool {
			m, err := Parse(raw)
			goOn = seen(Result{File: path, Number: n, Message: m, Err: err})
			return goOn
		})
		if err != nil {
			return seen(Result{File: path, Err: err})
		}
		return goOn
	}
	raw, err := ReadFile(path, os.Open)
	if err != nil {
		return seen(Result{File: path, Err: err})
	}
	m, err := Parse(raw)
	return seen(Result{File: path, Message: m, Err: err})
}

// splitMbox cuts an MBOX file at the lines that start with "From " after an
// empty line (RFC 4155). It keeps one message in memory at a time.
func splitMbox(in *bufio.Reader, seen func(n int, raw []byte) bool) error {
	var raw []byte
	n, empty, lineStart := 0, true, true
	for {
		line, err := in.ReadSlice('\n')
		if lineStart && empty && bytes.HasPrefix(line, []byte("From ")) {
			if n > 0 && !seen(n, raw) {
				return nil
			}
			n++
			raw = raw[:0]
		} else if len(raw) <= MaxMessage {
			if lineStart && bytes.HasPrefix(bytes.TrimLeft(line, ">"), []byte("From ")) && line[0] == '>' {
				line = line[1:]
			}
			raw = append(raw, line...)
		}
		empty = lineStart && len(bytes.TrimSpace(line)) == 0
		lineStart = err == nil
		switch {
		case err == nil || errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if n > 0 {
				seen(n, raw)
			}
			return nil
		default:
			return err
		}
	}
}
