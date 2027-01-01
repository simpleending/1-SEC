package exposure

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sampleDatabase is a file that SQLite itself wrote, with the tables that rpm
// makes: 306 packages, one of them with 6000 files, and a deleted one.
func sampleDatabase(t testing.TB) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "rpmdb.sqlite.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// rpmBlob makes the header of one package from its texts. An epoch is a number.
func rpmBlob(fields map[uint32]string) []byte {
	var entries, data []byte
	n := uint32(0)
	for _, tag := range []uint32{rpmName, rpmVersionTag, rpmRelease, rpmEpoch, rpmArch, rpmSourceFile, rpmModule} {
		text, ok := fields[tag]
		if !ok {
			continue
		}
		kind, value := uint32(6), append([]byte(text), 0)
		if tag == rpmEpoch {
			kind, value = 4, []byte{0, 0, 0, text[0] - '0'}
			for len(data)%4 != 0 {
				data = append(data, 0)
			}
		}
		for _, v := range []uint32{tag, kind, uint32(len(data)), 1} {
			entries = binary.BigEndian.AppendUint32(entries, v)
		}
		data = append(data, value...)
		n++
	}
	out := binary.BigEndian.AppendUint32(nil, n)
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(append(out, entries...), data...)
}

func simpleBlob(name, version, release string) []byte {
	return rpmBlob(map[uint32]string{rpmName: name, rpmVersionTag: version, rpmRelease: release, rpmArch: "x86_64", rpmSourceFile: name + "-" + version + "-" + release + ".src.rpm"})
}

func ndbFile(blobs ...[]byte) []byte {
	le := binary.LittleEndian
	out := make([]byte, 4096)
	copy(out, "RpmP")
	le.PutUint32(out[12:], 1)
	for at := 32; at < 4096; at += 16 {
		copy(out[at:], "Slot")
	}
	for i, b := range blobs {
		blocks := (len(b) + 28 + 15) / 16
		slot := out[32+16*i:]
		le.PutUint32(slot[4:], uint32(i+1))
		le.PutUint32(slot[8:], uint32(len(out)/16))
		le.PutUint32(slot[12:], uint32(blocks))
		piece := make([]byte, blocks*16)
		copy(piece, "BlbS")
		le.PutUint32(piece[4:], uint32(i+1))
		le.PutUint32(piece[12:], uint32(len(b)))
		copy(piece[16:], b)
		le.PutUint32(piece[len(piece)-8:], uint32(len(b)))
		copy(piece[len(piece)-4:], "BlbE")
		out = append(out, piece...)
	}
	return out
}

// berkeleyFile keeps the first package in the page of the table and the others
// in chains of their own, as Berkeley DB does with long values.
func berkeleyFile(order binary.ByteOrder, blobs ...[]byte) []byte {
	const size = 512
	table := make([]byte, size)
	table[25] = 13
	order.PutUint32(table[8:], 1)
	pages := [][]byte{table}
	end, n := size, 0
	put := func(item []byte) {
		end -= len(item)
		copy(table[end:], item)
		order.PutUint16(table[26+2*n:], uint16(end))
		n++
		order.PutUint16(table[20:], uint16(n))
	}
	put([]byte{1, 0, 0, 0, 0}) // the count of packages
	put([]byte{1, 9, 0, 0, 0})
	for i, b := range blobs {
		put([]byte{1, byte(i + 1), 0, 0, 0})
		if i == 0 {
			put(append([]byte{1}, b...))
			continue
		}
		item := make([]byte, 12)
		item[0] = 3
		order.PutUint32(item[4:], uint32(len(pages)+1))
		order.PutUint32(item[8:], uint32(len(b)))
		put(item)
		for len(b) > 0 {
			page := make([]byte, size)
			page[25] = 7
			part := copy(page[26:], b)
			b = b[part:]
			order.PutUint16(page[22:], uint16(part))
			order.PutUint32(page[8:], uint32(len(pages)+1))
			pages = append(pages, page)
			if len(b) > 0 {
				order.PutUint32(page[16:], uint32(len(pages)+1))
			}
		}
	}
	meta := make([]byte, size)
	order.PutUint32(meta[12:], berkeleyHash)
	order.PutUint32(meta[16:], 9)
	order.PutUint32(meta[20:], size)
	meta[25] = 8
	order.PutUint32(meta[32:], uint32(len(pages)))
	for _, p := range pages {
		meta = append(meta, p...)
	}
	return meta
}

func rpmInventory(t testing.TB, scope string, data []byte) (*inventory, *rpmPackages) {
	t.Helper()
	found, err := readRPM(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	v := &inventory{}
	if err := v.rpm(scope, found.text.String()); err != nil {
		t.Fatal(err)
	}
	if err := v.finish(); err != nil {
		t.Fatal(err)
	}
	return v, found
}

func TestSQLitePackages(t *testing.T) {
	v, found := rpmInventory(t, "rhel:9", sampleDatabase(t))
	if len(v.components) != 306 || found.broken != 0 || v.incomplete {
		t.Fatal(len(v.components), found.broken, v.incomplete)
	}
	got := map[string]Component{}
	for _, c := range v.components {
		got[c.Name] = c
	}
	for _, want := range []Component{
		{Name: "openssl-libs", Version: "1:3.0.7-27.el9", Arch: "x86_64", Source: "openssl", SourceVersion: "1:3.0.7-27.el9"},
		// Its own number says nothing about its source. Another package does.
		{Name: "perl-Errno", Version: "1.30-481.el9", Arch: "x86_64", Source: "perl", SourceVersion: "4:5.32.1-481.el9"},
		{Name: "nodejs", Version: "1:18.20.4-1.module+el9.4.0+22195+c221878e", Arch: "x86_64", Source: "nodejs", SourceVersion: "1:18.20.4-1.module+el9.4.0+22195+c221878e", Train: "nodejs:18"},
		{Name: "big", Version: "1-1", Arch: "noarch", Source: "big", SourceVersion: "1-1"},
	} {
		want.Scope = "rhel:9"
		if got[want.Name] != want {
			t.Errorf("got  %+v\nwant %+v", got[want.Name], want)
		}
	}
	if _, there := got["removed"]; there {
		t.Error("a deleted package is listed")
	}
	if len(found.files) != 1 || len(found.files["usr/lib/python3.9/site-packages/requests-2.25.1.dist-info/METADATA"]) != 64 {
		t.Error(found.files)
	}
}

func TestOtherRPMForms(t *testing.T) {
	big := rpmBlob(map[uint32]string{rpmName: "big", rpmEpoch: "2", rpmVersionTag: "1.0~rc1", rpmRelease: "3.1", rpmArch: "noarch", rpmSourceFile: "src-" + strings.Repeat("x", 900) + "-1.0~rc1-3.1.nosrc.rpm"})
	blobs := [][]byte{simpleBlob("a", "1.0", "1"), big, simpleBlob("c", "2", "4.el8")}
	for what, data := range map[string][]byte{"ndb": ndbFile(blobs...), "Berkeley": berkeleyFile(binary.LittleEndian, blobs...), "big-endian Berkeley": berkeleyFile(binary.BigEndian, blobs...)} {
		found, err := readRPM(bytes.NewReader(data), int64(len(data)))
		if err != nil || found.broken != 0 {
			t.Errorf("%s: %v %+v", what, err, found)
			continue
		}
		lines := strings.Split(strings.TrimSpace(found.text.String()), "\n")
		if len(lines) != 3 || strings.TrimRight(lines[0], "\t") != "a\t0\t1.0\t1\tx86_64\ta-1.0-1.src.rpm" || !strings.HasPrefix(lines[1], "big\t2\t1.0~rc1\t3.1\tnoarch\tsrc-xxx") {
			t.Errorf("%s: %q", what, lines)
		}
	}
}

// A broken or hostile file gives an error or a count, and never a clean list
// without a word.
func TestDamagedRPM(t *testing.T) {
	sound := sampleDatabase(t)
	change := func(data []byte, at int, with ...byte) []byte {
		data = bytes.Clone(data)
		copy(data[at:], with)
		return data
	}
	small := ndbFile(simpleBlob("a", "1", "1"), simpleBlob("b", "1", "1"))
	old := berkeleyFile(binary.LittleEndian, simpleBlob("a", "1", "1"), simpleBlob("b", "1", "1"))
	for what, data := range map[string][]byte{
		"empty": nil, "text": []byte(strings.Repeat("no database ", 50)), "only a head": sound[:100], "cut": sound[:len(sound)/2],
		"page size 3": change(sound, 16, 0, 3), "UTF-16": change(sound, 56, 0, 0, 0, 2), "not a table": change(sound, 4096, 0x0a),
		// The right-most page of the table is the table itself.
		"circle":            change(sound, 4096+8, 0, 0, 0, 2),
		"ndb version":       change(small, 4, 7),
		"ndb slots":         change(small, 12, 0xff, 0xff),
		"ndb no slot":       change(small, 64, 'X'),
		"Berkeley version":  change(old, 16, 99),
		"Berkeley page":     change(old, 20, 7),
		"Berkeley cut":      old[:600],
		"Berkeley, secret":  change(old, 24, 1),
		"Berkeley, a count": change(old, 512+20, 0xff, 0xff),
	} {
		if found, err := readRPM(bytes.NewReader(data), int64(len(data))); err == nil {
			t.Errorf("%s gives %d lines, %d broken", what, strings.Count(found.text.String(), "\n"), found.broken)
		}
	}
	for what, data := range map[string][]byte{
		"ndb place":      change(small, 32+8, 0xff, 0xff),
		"ndb end":        change(small, len(small)-1, 'X'),
		"a header":       ndbFile(simpleBlob("a", "1", "1"), []byte{0, 0, 0, 9, 0, 0, 0, 1}),
		"no version":     ndbFile(simpleBlob("a", "1", "1"), simpleBlob("b", "", "1")),
		"a line break":   ndbFile(simpleBlob("a", "1", "1"), simpleBlob("b\nc", "1", "1")),
		"Berkeley chain": change(old, 1024+25, 0),
	} {
		found, err := readRPM(bytes.NewReader(data), int64(len(data)))
		if err != nil || found.broken != 1 || strings.Count(found.text.String(), "\n") != 1 {
			t.Errorf("%s: %v %+v", what, err, found)
		}
	}
}

func FuzzReadRPM(f *testing.F) {
	f.Add(ndbFile(simpleBlob("a", "1", "1")))
	f.Add(berkeleyFile(binary.LittleEndian, simpleBlob("a", "1", "1"), simpleBlob("b", "1", "1")))
	f.Add(sampleDatabase(f)[:16<<10])
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = readRPM(bytes.NewReader(data), int64(len(data)))
		sqliteLogPending(bytes.NewReader(data), int64(len(data)))
	})
}

func logFile(salt byte, commit uint32) []byte {
	be := binary.BigEndian
	out := be.AppendUint32(nil, 0x377f0682)
	out = be.AppendUint32(out, 3007000)
	out = be.AppendUint32(out, 512)
	out = append(out, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0)
	out = be.AppendUint32(out, 1)
	out = be.AppendUint32(out, commit)
	out = append(out, salt, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0)
	return append(out, make([]byte, 512)...)
}

func TestSQLiteLog(t *testing.T) {
	for what, c := range map[string]struct {
		data []byte
		want bool
	}{
		"a finished change": {logFile(1, 9), true}, "an unfinished change": {logFile(1, 0), false}, "left over": {logFile(7, 9), false},
		"empty": {nil, false}, "only a head": {logFile(1, 9)[:32], false}, "cut": {logFile(1, 9)[:300], false}, "text": {[]byte(strings.Repeat("x", 900)), false},
	} {
		if got := sqliteLogPending(bytes.NewReader(c.data), int64(len(c.data))); got != c.want {
			t.Errorf("%s: %t", what, got)
		}
	}
}

func TestRPMImage(t *testing.T) {
	const release = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n"
	dist := "usr/lib/python3.9/site-packages/requests-2.25.1.dist-info/METADATA"
	meta := "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\n"
	scan := func(files ...tarFile) *Project {
		t.Helper()
		p, err := ScanImage(savedImage(t, tarOf(t, files...)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := scan(tarFile{name: "etc/os-release", text: release}, tarFile{name: "var/lib/rpm/rpmdb.sqlite", text: string(sampleDatabase(t))}, tarFile{name: "var/lib/rpm/rpmdb.sqlite-wal"}, tarFile{name: dist, text: meta})
	if len(p.Packages) != 306 || p.Platform != "rocky:9" || p.FromSystem != 1 || len(p.Unchecked) != 0 {
		t.Error(len(p.Packages), p.Platform, p.FromSystem, p.Unchecked)
	}
	one := string(ndbFile(simpleBlob("a", "1", "1")))
	for _, c := range []struct {
		what, packages, unchecked string
		files                     []tarFile
	}{
		{"SUSE", "suse:15.6 a 1-1", "", []tarFile{{name: "etc/os-release", text: "ID=\"sles\"\nVERSION_ID=\"15.6\"\n"}, {name: "usr/lib/sysimage/rpm/Packages.db", text: one}}},
		{"Tumbleweed", "opensuse:tumbleweed a 1-1", "", []tarFile{{name: "etc/os-release", text: "ID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20270101\"\n"}, {name: "usr/lib/sysimage/rpm/Packages.db", text: one}}},
		{"Fedora", "", "fedora 41", []tarFile{{name: "etc/os-release", text: "ID=fedora\nVERSION_ID=41\n"}, {name: "usr/lib/sysimage/rpm/Packages.db", text: one}}},
		{"no release", "", "not known here", []tarFile{{name: "usr/lib/sysimage/rpm/Packages.db", text: one}}},
		{"a newer log", "rocky:9 a 1-1", "newer changes", []tarFile{{name: "etc/os-release", text: release}, {name: "var/lib/rpm/Packages.db", text: one}, {name: "var/lib/rpm/rpmdb.sqlite-wal", text: string(logFile(1, 9))}}},
		{"two databases", "rocky:9 a 1-1", "another RPM database", []tarFile{{name: "etc/os-release", text: release}, {name: "var/lib/rpm/Packages.db", text: one}, {name: "var/lib/rpm/Packages", text: string(berkeleyFile(binary.LittleEndian, simpleBlob("old", "1", "1")))}}},
		{"the same twice", "rocky:9 a 1-1", "", []tarFile{{name: "etc/os-release", text: release}, {name: "var/lib/rpm/Packages.db", text: one}, {name: "usr/share/rpm/Packages.db", text: one}}},
		{"one broken record", "rocky:9 a 1-1", "1 package records are damaged", []tarFile{{name: "etc/os-release", text: release}, {name: "var/lib/rpm/Packages.db", text: string(ndbFile(simpleBlob("a", "1", "1"), []byte("12345678901234567890")))}}},
	} {
		p := scan(c.files...)
		if got := packageText(p); got != c.packages || (len(p.Unchecked) > 0) != (c.unchecked != "") || !strings.Contains(fmt.Sprint(p.Unchecked), c.unchecked) {
			t.Errorf("%s: %q %v", c.what, got, p.Unchecked)
		}
	}
	// A copy that a later step changed is no longer the one of the system.
	p = scan(tarFile{name: "etc/os-release", text: release}, tarFile{name: "var/lib/rpm/rpmdb.sqlite", text: string(sampleDatabase(t))}, tarFile{name: dist, text: strings.Replace(meta, "2.25.1", "2.25.0", 1)})
	if p.FromSystem != 0 || !strings.Contains(packageText(p), "pypi requests 2.25.0") {
		t.Error(p.FromSystem)
	}
}

func TestRPMHost(t *testing.T) {
	now := func() time.Time { return instant }
	host := func(release string, files map[string][]byte) linuxHost {
		root := t.TempDir()
		files["etc/os-release"] = []byte(release)
		for name, data := range files {
			full := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return linuxHost{root, now}
	}
	const alma = "ID=\"almalinux\"\nVERSION_ID=\"9.4\"\n"
	in, err := host(alma, map[string][]byte{"var/lib/rpm/rpmdb.sqlite": sampleDatabase(t), "var/lib/rpm/rpmdb.sqlite-wal": nil}).read()
	if err != nil || in.Format != FormatRPM || !in.Complete {
		t.Fatal(in.Format, in.Complete, err)
	}
	v, err := parseInventory(in, AssetConfig{ID: "node", Kind: "host"})
	if err != nil || len(v.components) != 306 || v.platform != "almalinux:9" {
		t.Fatal(err)
	}
	in, err = host(alma, map[string][]byte{"var/lib/rpm/rpmdb.sqlite": sampleDatabase(t), "var/lib/rpm/rpmdb.sqlite-wal": logFile(1, 9)}).read()
	if err != nil || in.Complete {
		t.Error("newer changes in the log are not said", err)
	}
	in, err = host(alma, map[string][]byte{"usr/lib/sysimage/rpm/Packages.db": ndbFile(simpleBlob("a", "1", "1"), []byte("12345678901234567890"))}).read()
	if err != nil || in.Complete || !strings.Contains(string(in.Document), `a\t0\t1\t1`) {
		t.Error("a damaged record is not said", err, string(in.Document))
	}
	for what, h := range map[string]linuxHost{
		"no database": host(alma, map[string][]byte{}), "damaged": host(alma, map[string][]byte{"var/lib/rpm/rpmdb.sqlite": []byte("SQLite format 3\x00")}),
		"Fedora": host("ID=fedora\nVERSION_ID=41\n", map[string][]byte{"var/lib/rpm/rpmdb.sqlite": sampleDatabase(t)}),
	} {
		if _, err := h.read(); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestRPMSystemNames(t *testing.T) {
	for name, want := range map[string]string{
		"Rocky Linux:9": "rocky:9", "AlmaLinux:10": "almalinux:10", "Red Hat:enterprise_linux:10.0": "rhel:10",
		"SUSE:Linux Enterprise Server 15 SP5": "suse:15.5", "SUSE:Linux Enterprise Server 15 SP4-LTSS": "suse:15.4", "SUSE:Linux Enterprise Module for Python 3 15 SP6": "suse:15.6",
		"SUSE:Linux Enterprise Server 16.0": "suse:16.0", "SUSE:Linux Enterprise Server 12": "suse:12.0", "SUSE:Linux Enterprise Micro 5.5": "suse:micro-5.5", "SUSE:Linux Micro 6.1": "suse:micro-6.1",
		"SUSE:Package Hub 15 SP6": "suse:15.6", "SUSE:Manager Proxy 4.3": "", "SUSE:Enterprise Storage 7.1": "", "SUSE:": "",
		"openSUSE:Leap 15.6": "opensuse:15.6", "openSUSE:Leap Micro 5.5": "opensuse:micro-5.5", "openSUSE:Tumbleweed": "opensuse:tumbleweed", "openSUSE:Backports SLE-15-SP6": "",
		"suse:15.5": "suse:15.5", "suse:micro-5.5": "suse:micro-5.5", "opensuse:tumbleweed": "opensuse:tumbleweed",
	} {
		if got := advisoryScope(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	for _, c := range [][3]string{
		{"sles", "15.6", "suse:15.6"}, {"sles", "15", "suse:15.0"}, {"sle-micro", "5.5", "suse:micro-5.5"}, {"sl-micro", "6.1", "suse:micro-6.1"}, {"opensuse-leap", "15.6", "opensuse:15.6"},
		{"opensuse-tumbleweed", "20270101", "opensuse:tumbleweed"}, {"sles", "", "suse:"}, {"rhel", "9.4", "rhel:9"}, {"centos", "9", ""}, {"fedora", "41", ""}, {"amzn", "2023", ""},
	} {
		if got := osScope(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s is %q, want %q", c[0], c[1], got, c[2])
		}
	}
	for purl, want := range map[string]Component{
		"pkg:rpm/sles/libopenssl1_1@1.1.1l-150500.17.1?arch=x86_64&distro=sles-15.5&upstream=openssl-1_1-1.1.1l-150500.17.1.src.rpm": {Scope: "suse:15.5", Name: "libopenssl1_1", Version: "1.1.1l-150500.17.1", Arch: "x86_64", Source: "openssl-1_1", SourceVersion: "1.1.1l-150500.17.1"},
		"pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rhel-9.4&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm":         {Scope: "rhel:9", Name: "openssl-libs", Version: "1:3.0.7-27.el9", Arch: "x86_64", Source: "openssl", SourceVersion: "1:3.0.7-27.el9"},
		"pkg:rpm/rocky/perl-Errno@1.30-481.el9?arch=x86_64&distro=rocky-9.4&upstream=perl-5.32.1-481.el9.src.rpm":                    {Scope: "rocky:9", Name: "perl-Errno", Version: "1.30-481.el9", Arch: "x86_64", Source: "perl"},
		"pkg:rpm/opensuse-tumbleweed/a@1-1?distro=opensuse-tumbleweed-20270101":                                                      {Scope: "opensuse:tumbleweed", Name: "a", Version: "1-1"},
	} {
		c, ok := parsePURL(purl)
		v := &inventory{}
		v.add(c)
		if !ok || len(v.components) != 1 || v.components[0] != want {
			t.Errorf("%s\ngot  %+v\nwant %+v", purl, v.components, want)
		}
	}
}

// Public records use the epoch, and most name only the source package.
func TestRPMAgainstData(t *testing.T) {
	until := func(fixed string) string { return `{"introduced":"0"},{"fixed":"` + fixed + `"}` }
	d := dataServer(t, map[string][]byte{
		"/Red Hat/all.zip":     zipOf(t, osvText("RHSA-2026:1", "Red Hat:enterprise_linux:9::baseos", "openssl-libs", until("1:3.0.7-28.el9"), `,"upstream":["CVE-2026-0001"]`)),
		"/Rocky Linux/all.zip": zipOf(t, osvText("RLSA-2026:1", "Rocky Linux:9", "openssl", until("1:3.0.7-28.el9"), `,"upstream":["CVE-2026-0001"]`), osvText("RLSA-2026:2", "Rocky Linux:9", "perl", until("4:5.32.1-480.el9"), ""), osvText("RLSA-2026:3", "Rocky Linux:9", "nodejs", until("1:20.1.0-1.module+el9.4.0+1+a"), "")),
		"/SUSE/all.zip":        zipOf(t, osvText("SUSE-SU-2026:1", "SUSE:Linux Enterprise Module for Basesystem 15 SP5", "openssl-1_1", until("1.1.1l-150500.17.9.1"), "")),
		"/openSUSE/all.zip":    zipOf(t, osvText("SUSE-SU-2026:1", "openSUSE:Leap 15.5", "openssl-1_1", until("1.1.1l-150500.17.9.1"), "")),
		"/kev":                 []byte(kevText)})
	if err := d.Update(context.Background(), []string{"Red Hat", "Rocky Linux", "SUSE", "openSUSE", "KEV"}); err != nil {
		t.Fatal(err)
	}
	match := func(scope, text string) string {
		t.Helper()
		v, p := &inventory{}, &Project{}
		if err := errors.Join(v.rpm(scope, text), v.finish()); err != nil {
			t.Fatal(err)
		}
		p.add("image", "rpm", v)
		r, err := p.Match(d, 1000*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range r.Findings {
			got += fmt.Sprintln(f.Kind, f.ID, f.Name, f.FixedVersion)
		}
		return got
	}
	row := func(name, epoch, version, release, source string) string {
		return strings.Join([]string{name, epoch, version, release, "x86_64", source}, "\t") + "\n"
	}
	const perl = "perl-5.32.1-481.el9.src.rpm"
	for _, c := range []struct{ what, scope, text, want string }{
		{"Red Hat names the binary", "rhel:9", row("openssl-libs", "1", "3.0.7", "27.el9", "openssl-3.0.7-27.el9.src.rpm"), "vulnerable CVE-2026-0001 openssl-libs 1:3.0.7-28.el9\n"},
		{"repaired", "rhel:9", row("openssl-libs", "1", "3.0.7", "28.el9", "openssl-3.0.7-28.el9.src.rpm"), ""},
		{"another release of Red Hat", "rhel:8", row("openssl-libs", "1", "1.1.1k", "1.el8", "openssl-1.1.1k-1.el8.src.rpm"), ""},
		{"Rocky names the source", "rocky:9", row("openssl-libs", "1", "3.0.7", "27.el9", "openssl-3.0.7-27.el9.src.rpm"), "vulnerable CVE-2026-0001 openssl-libs 1:3.0.7-28.el9\n"},
		{"the epoch of a sister", "rocky:9", row("perl-Errno", "0", "1.30", "481.el9", perl) + row("perl-libs", "4", "5.32.1", "481.el9", perl), ""},
		{"no sister tells the epoch", "rocky:9", row("perl-Errno", "0", "1.30", "481.el9", perl), "undecided RLSA-2026:2 perl-Errno \n"},
		{"a module", "rocky:9", row("nodejs", "1", "18.20.4", "1.module+el9.4.0+2+b", "nodejs-18.20.4-1.module+el9.4.0+2+b.src.rpm"), "undecided RLSA-2026:3 nodejs \n"},
		{"SUSE", "suse:15.5", row("libopenssl1_1", "0", "1.1.1l", "150500.17.6.1", "openssl-1_1-1.1.1l-150500.17.6.1.src.rpm"), "vulnerable SUSE-SU-2026:1 libopenssl1_1 1.1.1l-150500.17.9.1\n"},
		{"SUSE, repaired", "suse:15.5", row("libopenssl1_1", "0", "1.1.1l", "150500.17.9.1", "openssl-1_1-1.1.1l-150500.17.9.1.src.rpm"), ""},
		{"Leap", "opensuse:15.5", row("libopenssl1_1", "0", "1.1.1l", "150500.17.6.1", "openssl-1_1-1.1.1l-150500.17.6.1.src.rpm"), "vulnerable SUSE-SU-2026:1 libopenssl1_1 1.1.1l-150500.17.9.1\n"},
		{"Micro is another system", "suse:micro-5.5", row("libopenssl1_1", "0", "1.1.1l", "150500.17.6.1", "openssl-1_1-1.1.1l-150500.17.6.1.src.rpm"), ""},
	} {
		if got := match(c.scope, c.text); got != c.want {
			t.Errorf("%s: got %q, want %q", c.what, got, c.want)
		}
	}
}

func TestComparePackagesOfRPM(t *testing.T) {
	// From the tests of rpm itself: tests/rpmvercmp.at.
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0.1a", "2.0.1", 1}, {"5.5p10", "5.5p1", 1}, {"10xyz", "10.1xyz", -1}, {"xyz10", "xyz10.1", -1}, {"1.0", "1.fc4", 1}, {"3.0.0_fc", "3.0.0.fc", 0},
		{"1.0~rc1", "1.0", -1}, {"1.0~rc1~git123", "1.0~rc1", -1}, {"1.0^", "1.0", 1}, {"1.0^git1", "1.01", -1}, {"1.0^20160101", "1.0.1", -1}, {"1.0~rc1^git1", "1.0~rc1", 1}, {"1.0^git1~pre", "1.0^git1", -1},
		{"1:1.0-1", "2.0-1", 1}, {"0:1.0-1", "1.0-1", 0},
	} {
		n, err := compareRPM(c.a, c.b)
		back, _ := compareRPM(c.b, c.a)
		if err != nil || sign(n) != c.want || sign(back) != -c.want {
			t.Errorf("%s and %s: %d %d %v", c.a, c.b, n, back, err)
		}
	}
}

func TestLargeNotices(t *testing.T) {
	refs := strings.TrimSuffix(strings.Repeat(`{"type":"REPORT","url":"https://example.invalid/1"},`, 3000), ",")
	up := make([]string, 600)
	for i := range up {
		up[i] = fmt.Sprintf("CVE-2026-%04d", i+1000)
	}
	list, _ := json.Marshal(up)
	raw := `{"id":"RHSA-2026:9","modified":"2026-12-01T00:00:00Z","references":[` + refs + `],"upstream":` + string(list) + `,"affected":[{"package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"kernel"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:5.14.0-503.el9"}]}]}]}`
	if a, ok := parseOSV([]byte(raw), "osv", instant); !ok || len(a.Upstream) != 600 {
		t.Error("a large notice is refused", ok, len(a.Upstream))
	}
}
