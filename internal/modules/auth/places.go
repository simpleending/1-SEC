package auth

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// addressPlaces tells the country of an address from a file the operator gives.
// Each line is "first address,last address,country code", which is how the free
// country lists are written.
type addressPlaces struct {
	v4, v6 []addressRange
}

type addressRange struct {
	from, to netip.Addr
	country  [2]byte
}

const (
	maxPlacesBytes = 128 << 20
	maxPlacesRows  = 2_000_000
)

func readPlaces(file string) (*addressPlaces, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("ip_country_file: %w", err)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Size() > maxPlacesBytes {
		return nil, fmt.Errorf("ip_country_file is larger than %d MB or cannot be read", maxPlacesBytes>>20)
	}
	places := &addressPlaces{}
	rows := csv.NewReader(bufio.NewReader(io.LimitReader(f, maxPlacesBytes)))
	rows.ReuseRecord, rows.FieldsPerRecord = true, -1
	for n := 1; ; n++ {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ip_country_file is not a CSV file: %w", err)
		}
		if n > maxPlacesRows {
			return nil, fmt.Errorf("ip_country_file has more than %d lines", maxPlacesRows)
		}
		if len(row) < 3 {
			return nil, fmt.Errorf("ip_country_file line %d needs: first address, last address, country code", n)
		}
		from, err1 := netip.ParseAddr(strings.TrimSpace(row[0]))
		to, err2 := netip.ParseAddr(strings.TrimSpace(row[1]))
		if err1 != nil || err2 != nil {
			if n == 1 {
				continue // a line with titles
			}
			return nil, fmt.Errorf("ip_country_file line %d holds no address", n)
		}
		code := core.CountryCode(row[2])
		if code == "" || from.Is4() != to.Is4() || to.Less(from) {
			continue // not assigned to a country
		}
		r := addressRange{from, to, [2]byte{code[0], code[1]}}
		if from.Is4() {
			places.v4 = append(places.v4, r)
		} else {
			places.v6 = append(places.v6, r)
		}
	}
	if len(places.v4)+len(places.v6) == 0 {
		return nil, errors.New("ip_country_file holds no address with a country")
	}
	for _, list := range [][]addressRange{places.v4, places.v6} {
		slices.SortFunc(list, func(a, b addressRange) int { return a.from.Compare(b.from) })
	}
	return places, nil
}

func (p *addressPlaces) country(address string) string {
	if p == nil {
		return ""
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	list := p.v6
	if a.Is4() {
		list = p.v4
	}
	i := sort.Search(len(list), func(i int) bool { return a.Less(list[i].from) }) - 1
	if i < 0 || list[i].to.Less(a) {
		return ""
	}
	return string(list[i].country[:])
}
