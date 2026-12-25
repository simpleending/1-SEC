package main

// Alerts and logs hold text that attackers wrote. Printed as it is, it could
// clear the screen, add false lines or start a formula in a spreadsheet.

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// forMachines reports whether a program reads the output. JSON keeps control
// characters escaped, and csvCell cleans each CSV cell.
func forMachines(args []string) bool {
	for i, arg := range args {
		name, value, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		switch name {
		case "json":
			return !inline || value != "false"
		case "format", "f":
			if !inline && i+1 < len(args) {
				value = args[i+1]
			}
			if slices.Contains([]string{"json", "sarif", "csv"}, strings.ToLower(value)) {
				return true
			}
		}
	}
	return false
}

func readBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(r)
	if err == nil && !forMachines(os.Args[1:]) {
		body = printableJSON(body)
	}
	return body, err
}

type printableBody struct{ io.ReadCloser }

func (b printableBody) reader() io.ReadCloser {
	if forMachines(os.Args[1:]) {
		return b.ReadCloser
	}
	pr, pw := io.Pipe()
	go func() {
		body, err := io.ReadAll(b.ReadCloser)
		if err == nil {
			_, err = pw.Write(printableJSON(body))
		}
		_ = pw.CloseWithError(err)
	}()
	return struct {
		io.Reader
		io.Closer
	}{pr, closers{pr, b.ReadCloser}}
}

type closers []io.Closer

func (c closers) Close() error {
	for _, one := range c {
		_ = one.Close()
	}
	return nil
}

func dangerous(r rune) bool {
	return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' ||
		r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 // text direction tricks
}

// printableJSON replaces control characters inside JSON strings and indents
// what follows a line break, so event text cannot look like a line of ours.
func printableJSON(body []byte) []byte {
	out := make([]byte, 0, len(body)+64)
	for i := 0; i < len(body); {
		if body[i] == '\\' && i+1 < len(body) {
			switch {
			case body[i+1] == 'n':
				out = append(out, `\n      `...)
				i += 2
			case body[i+1] == 'r':
				out = append(out, ' ')
				i += 2
			case body[i+1] == 'b' || body[i+1] == 'f':
				out = append(out, `\ufffd`...)
				i += 2
			case body[i+1] == 'u' && i+6 <= len(body):
				code, err := strconv.ParseUint(string(body[i+2:i+6]), 16, 32)
				// #nosec G115 -- four hex digits are at most 0xffff.
				if err == nil && dangerous(rune(code)) {
					out = append(out, `\ufffd`...)
				} else {
					out = append(out, body[i:i+6]...)
				}
				i += 6
			default:
				out = append(out, body[i:i+2]...)
				i += 2
			}
			continue
		}
		r, size := utf8.DecodeRune(body[i:])
		if dangerous(r) {
			out = append(out, "\uFFFD"...)
		} else {
			out = append(out, body[i:i+size]...)
		}
		i += size
	}
	return bytes.TrimSpace(out)
}

var colorCode = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// oneLine keeps a table cell in its row. Our own color codes stay.
func oneLine(cell string) string {
	var out strings.Builder
	last := 0
	clean := func(s string) {
		for _, r := range s {
			switch {
			case unicode.IsSpace(r):
				out.WriteByte(' ')
			case dangerous(r):
				out.WriteRune('\uFFFD')
			default:
				out.WriteRune(r)
			}
		}
	}
	for _, span := range colorCode.FindAllStringIndex(cell, -1) {
		clean(cell[last:span[0]])
		out.WriteString(cell[span[0]:span[1]])
		last = span[1]
	}
	clean(cell[last:])
	return out.String()
}

// csvCell stops a spreadsheet from running event text as a formula.
func csvCell(cell string) string {
	cell = strings.Map(func(r rune) rune {
		if dangerous(r) {
			return '\uFFFD'
		}
		return r
	}, cell)
	if cell == "" || !strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return cell
	}
	if _, err := strconv.ParseFloat(cell, 64); err == nil {
		return cell
	}
	return "'" + cell
}
