package iot

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// The first digits of a hardware address say who made the network card. The
// names come from files that the operator downloads: those of the IEEE, or the
// one of Wireshark.

const (
	maxMakerFiles = 4
	maxMakerBytes = 32 << 20
	maxMakers     = 200_000
	// The IEEE itself holds the blocks that it gives out in smaller parts.
	ieeeItself = "ieee registration authority"
)

// makerBlock is the beginning of a hardware address: 24, 28 or 36 bits.
type makerBlock struct {
	bits  int
	start uint64
}

type makerNames map[makerBlock]string

func loadMakers(settings map[string]any) (makerNames, error) {
	raw, set := settings["maker_files"]
	if !set || raw == nil {
		return nil, nil
	}
	if on, _ := settings["device_list"].(bool); !on {
		return nil, errors.New("maker_files needs device_list: true")
	}
	files, ok := raw.([]any)
	if !ok || len(files) == 0 || len(files) > maxMakerFiles {
		return nil, fmt.Errorf("maker_files must be a list of 1 to %d files", maxMakerFiles)
	}
	names := makerNames{}
	for _, file := range files {
		path, _ := file.(string)
		if path == "" {
			return nil, errors.New("maker_files must hold file paths")
		}
		if err := names.load(path); err != nil {
			return nil, fmt.Errorf("maker_files: %s: %w", path, err)
		}
	}
	return names, nil
}

func (m makerNames) load(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return errors.New("the file cannot be read")
	}
	if !info.Mode().IsRegular() || info.Size() > maxMakerBytes {
		return fmt.Errorf("it must be a regular file of at most %d MiB", maxMakerBytes>>20)
	}
	file, err := os.Open(path) // #nosec G304 -- the operator names it
	if err != nil {
		return errors.New("the file cannot be read")
	}
	defer file.Close()
	before, in := len(m), bufio.NewReader(io.LimitReader(file, maxMakerBytes))
	if start, _ := in.Peek(3); string(start) == "\xef\xbb\xbf" {
		_, _ = in.Discard(3)
	}
	if start, _ := in.Peek(9); strings.EqualFold(string(start), "Registry,") {
		err = m.readIEEE(in)
	} else {
		err = m.readWireshark(in)
	}
	if err == nil && len(m) == before {
		err = errors.New("no maker was found in it; use oui.csv, mam.csv and oui36.csv of the IEEE, or the manuf file of Wireshark, unpacked")
	}
	return err
}

// readIEEE reads Registry,Assignment,Organization Name,Organization Address.
func (m makerNames) readIEEE(in io.Reader) error {
	rows := csv.NewReader(in)
	rows.FieldsPerRecord, rows.LazyQuotes, rows.ReuseRecord = -1, true, true
	for {
		row, err := rows.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("it is not a CSV file")
		}
		if len(row) < 3 {
			continue
		}
		if err := m.add(row[1], 4*len(row[1]), row[2]); err != nil {
			return err
		}
	}
}

// readWireshark reads "00:00:0C<tab>Cisco<tab>Cisco Systems, Inc" and
// "00:1B:C5:00:10:00/36<tab>...".
func (m makerNames) readWireshark(in io.Reader) error {
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		digits, size, sized := strings.Cut(strings.TrimSpace(fields[0]), "/")
		digits = strings.NewReplacer(":", "", "-", "", ".", "").Replace(digits)
		bits := 4 * len(digits)
		if sized {
			bits, _ = strconv.Atoi(size)
		}
		name := strings.TrimSpace(fields[len(fields)-1]) // the long name comes last
		if name == "" {
			name = fields[1]
		}
		if err := m.add(digits, bits, name); err != nil {
			return err
		}
	}
	if lines.Err() != nil {
		return errors.New("it is not a text file with one maker on each line")
	}
	return nil
}

// add leaves out what is not the beginning of an address, such as a title.
func (m makerNames) add(digits string, bits int, name string) error {
	if bits != 24 && bits != 28 && bits != 36 || 4*len(digits) < bits || len(digits) > 12 {
		return nil
	}
	start, err := strconv.ParseUint(digits[:bits/4], 16, 64)
	name = strings.TrimSpace(core.PlainText(name, 100)) // one name of the IEEE ends with an invisible sign
	if err != nil || name == "" || strings.EqualFold(name, "private") {
		return nil
	}
	if len(m) >= maxMakers {
		return fmt.Errorf("more than %d makers", maxMakers)
	}
	m[makerBlock{bits, start}] = name
	return nil
}

// of is the maker of the network card, or nothing when nobody is known. An
// address that the device made up itself belongs to no maker.
func (m makerNames) of(mac string) string {
	digits := strings.ReplaceAll(mac, ":", "")
	if len(m) == 0 || len(digits) != 12 || strings.ContainsRune("2367abef", rune(digits[1])) {
		return ""
	}
	for _, bits := range []int{36, 28, 24} {
		start, err := strconv.ParseUint(digits[:bits/4], 16, 64)
		if err != nil {
			return ""
		}
		if name := m[makerBlock{bits, start}]; name != "" && !strings.EqualFold(name, ieeeItself) {
			return name
		}
	}
	return ""
}
