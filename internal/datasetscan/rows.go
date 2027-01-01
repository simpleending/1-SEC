// Package datasetscan reads a training dataset and lists the rows that a person
// should look at: copies, texts with two labels, words that decide the label,
// hidden text and secrets. It proves nothing and changes nothing.
package datasetscan

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// row is one record. line is the line in the file, or the item of a JSON list.
type row struct {
	line   int64
	fields []field
}

type field struct {
	name  string
	value any // string, json.Number, bool, nil, []any, map[string]any
}

func (r row) get(name string) (any, bool) {
	for _, f := range r.fields {
		if f.name == name {
			return f.value, true
		}
	}
	return nil, false
}

var errRowTooLarge = errors.New("a row is too large")

// reader counts the bytes since the last row, because an open quotation mark
// would make the CSV reader take the whole file as one field.
type reader struct {
	from  io.Reader
	used  int64
	limit int64
}

func (r *reader) Read(p []byte) (int, error) {
	if r.used > r.limit {
		return 0, errRowTooLarge
	}
	n, err := r.from.Read(p)
	r.used += int64(n)
	return n, err
}

// forEachRow gives every row of a JSONL, CSV or TSV file, or of a file with one
// JSON list. bad counts the rows that could not be read.
func forEachRow(path string, limit int64, each func(row)) (format string, bad int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return "", 0, err
	} else if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a file", path)
	}
	name := strings.ToLower(filepath.Base(path))
	in := &reader{from: f, limit: limit}
	if strings.HasSuffix(name, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return "", 0, err
		}
		defer z.Close()
		name, in.from = strings.TrimSuffix(name, ".gz"), z
	}
	b := bufio.NewReaderSize(in, 64<<10)
	start, _ := b.Peek(512)
	if strings.HasPrefix(string(start), "\xef\xbb\xbf") {
		_, _ = b.Discard(3)
		start = start[3:]
	}
	if strings.HasPrefix(string(start), "PAR1") {
		return "", 0, errors.New("parquet files are not read; save the data as JSONL or CSV first")
	}
	if strings.ContainsRune(string(start), 0) {
		return "", 0, errors.New("this is no text in UTF-8; only JSONL, CSV and TSV files are read")
	}
	first := strings.TrimSpace(string(start))
	switch ending := filepath.Ext(name); {
	case ending == ".csv" || ending == ".tsv" || ending == ".tab":
		comma := ','
		if ending != ".csv" {
			comma = '\t'
		} else if line, _, _ := strings.Cut(first, "\n"); strings.Count(line, ";") > strings.Count(line, ",") {
			comma = ';'
		}
		bad, err = readCSV(b, in, comma, each)
		return "csv", bad, err
	case strings.HasPrefix(first, "["):
		err = readList(b, in, each)
		return "json", 0, err
	case strings.HasPrefix(first, "{") || ending == ".jsonl" || ending == ".ndjson":
		bad, err = readLines(b, in, each)
		return "jsonl", bad, err
	}
	return "", 0, errors.New("only JSONL, CSV and TSV files and JSON lists are read")
}

func readCSV(b io.Reader, in *reader, comma rune, each func(row)) (bad int64, err error) {
	r := csv.NewReader(b)
	r.Comma, r.LazyQuotes, r.FieldsPerRecord = comma, true, -1
	header, err := r.Read()
	if err != nil {
		return 0, fmt.Errorf("the first line with the column names: %w", err)
	}
	header = slices.Clone(header)
	for {
		values, err := r.Read()
		if err == io.EOF {
			return bad, nil
		}
		if err != nil {
			line, _ := r.FieldPos(0)
			return bad, fmt.Errorf("after line %d: %w (is a quotation mark not closed?)", line, err)
		}
		in.used = 0
		line, _ := r.FieldPos(0)
		if len(values) != len(header) {
			bad++
			continue
		}
		one := row{line: int64(line), fields: make([]field, len(values))}
		for i, v := range values {
			one.fields[i] = field{header[i], v}
		}
		each(one)
	}
}

func readLines(b *bufio.Reader, in *reader, each func(row)) (bad int64, err error) {
	for line := int64(1); ; line++ {
		in.used = 0
		text, readErr := b.ReadBytes('\n')
		if readErr == errRowTooLarge {
			return bad, fmt.Errorf("line %d: %w", line, readErr)
		}
		if readErr != nil && readErr != io.EOF {
			return bad, readErr
		}
		if len(strings.TrimSpace(string(text))) > 0 {
			if one, ok := object(json.NewDecoder(strings.NewReader(string(text)))); ok {
				one.line = line
				each(one)
			} else {
				bad++
			}
		}
		if readErr == io.EOF {
			return bad, nil
		}
	}
}

func readList(b io.Reader, in *reader, each func(row)) error {
	d := json.NewDecoder(b)
	d.UseNumber()
	if _, err := d.Token(); err != nil {
		return err
	}
	for n := int64(1); d.More(); n++ {
		one, ok := object(d)
		if !ok {
			return fmt.Errorf("item %d of the list cannot be read", n)
		}
		in.used, one.line = 0, n
		each(one)
	}
	return nil
}

func object(d *json.Decoder) (row, bool) {
	d.UseNumber()
	var values map[string]any
	if d.Decode(&values) != nil || values == nil {
		return row{}, false
	}
	one := row{fields: make([]field, 0, len(values))}
	for name, v := range values {
		one.fields = append(one.fields, field{name, v})
	}
	slices.SortFunc(one.fields, func(a, b field) int { return strings.Compare(a.name, b.name) })
	return one, true
}

// words of a value, with every text in it. Chats are lists of messages.
func flat(v any, depth int) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case []any:
		if depth > 20 {
			return ""
		}
		parts := make([]string, 0, len(v))
		for _, one := range v {
			parts = append(parts, flat(one, depth+1))
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if depth > 20 {
			return ""
		}
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		slices.Sort(names)
		parts := make([]string, 0, len(v))
		for _, name := range names {
			if name != "role" && name != "from" {
				parts = append(parts, flat(v[name], depth+1))
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

var (
	textNames  = []string{"text", "sentence", "content", "messages", "conversations", "conversation", "prompt", "instruction", "question", "input", "review", "comment", "message", "body", "document", "query"}
	labelNames = []string{"label", "labels", "class", "category", "sentiment", "intent", "target", "label_text", "is_spam", "toxic"}
)

// column finds a column by name, or else the first usual name.
func column(r row, wanted string, usual []string) string {
	if wanted != "" {
		usual = []string{wanted}
	}
	for _, name := range usual {
		for _, f := range r.fields {
			if strings.EqualFold(strings.TrimSpace(f.name), name) {
				return f.name
			}
		}
	}
	return ""
}
