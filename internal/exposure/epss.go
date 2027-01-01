package exposure

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// EPSS gives the estimated chance that a weakness is attacked in the next 30
// days. It comes from FIRST (https://www.first.org/epss/) and Empirical
// Security. Its page names no licence for the data. So the program neither
// holds nor passes on any of it, fetches it only when it is named, and shows
// the source beside the numbers. To leave EPSS out, remove this file and its
// few callers.
const (
	epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	// EPSSSource is shown wherever a number is.
	EPSSSource = "EPSS by FIRST and Empirical Security, https://www.first.org/epss/"

	maxEPSS     = 64 << 20
	maxEPSSText = 512 << 20
)

// EPSSScore is the chance of an attack and its place among all others, 0 to 1.
type EPSSScore struct {
	Chance     float64 `json:"chance"`
	Percentile float64 `json:"percentile"`
}

func takeEPSS(head *DataFile, from *os.File, to io.Writer, now time.Time) error {
	if _, err := from.Seek(0, io.SeekStart); err != nil {
		return err
	}
	unpacked, err := gzip.NewReader(from)
	if err != nil {
		return errors.New("the EPSS file is not in gzip form")
	}
	text := bufio.NewReader(io.LimitReader(unpacked, maxEPSSText))
	first, err := text.ReadString('\n')
	_, date, found := strings.Cut(strings.TrimSpace(first), "score_date:")
	if err != nil || !strings.HasPrefix(first, "#") || !found {
		return errors.New("the EPSS file has no date")
	}
	if len(date) < len(time.DateOnly) {
		return errors.New("the EPSS file has no date")
	}
	made, err := time.Parse(time.DateOnly, date[:len(time.DateOnly)])
	if err != nil || !plausible(made, now) {
		return errors.New("the EPSS file has no usable date")
	}
	rows := csv.NewReader(text)
	rows.FieldsPerRecord, rows.ReuseRecord = 3, true
	if names, err := rows.Read(); err != nil || strings.Join(names, ",") != "cve,epss,percentile" {
		return errors.New("the EPSS file has other columns than expected")
	}
	w := bufio.NewWriter(to)
	for {
		row, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("the EPSS file is damaged")
		}
		line := strings.Join(row, ",")
		if _, _, ok := epssRow(line); !ok {
			head.Rejected++
			continue
		}
		head.Records++
		if _, err := w.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	if head.Records == 0 || head.Rejected > head.Records/20 {
		return errors.New("the EPSS file holds too few readable rows")
	}
	head.Made = made
	return w.Flush()
}

func epssRow(line string) (id string, score EPSSScore, ok bool) {
	p := strings.Split(line, ",")
	if len(p) != 3 || !cveID.MatchString(p[0]) {
		return "", score, false
	}
	chance, err1 := strconv.ParseFloat(p[1], 64)
	place, err2 := strconv.ParseFloat(p[2], 64)
	if err1 != nil || err2 != nil || !(chance >= 0 && chance <= 1 && place >= 0 && place <= 1) {
		return "", score, false
	}
	return p[0], EPSSScore{chance, place}, true
}

// epssFor reads the scores of the named CVEs. One that is missing has no score,
// which is not the same as a low one.
func (d *PublicData) epssFor(want map[string]bool) (map[string]EPSSScore, DataFile, error) {
	out := map[string]EPSSScore{}
	head, err := d.eachLine("EPSS", func(line []byte) error {
		id, _, _ := strings.Cut(string(line), ",")
		if want[id] {
			if _, score, ok := epssRow(string(line)); ok {
				out[id] = score
			}
		}
		return nil
	})
	return out, head, err
}
