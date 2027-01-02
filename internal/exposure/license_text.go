package exposure

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// The texts of licences. A Go module has no field for its licence, only a file
// with the text. A text counts when it stands there word for word and nearly
// nothing stands beside it. Anything else stays unknown.

// wholeText is a licence known by its words: where they begin, how many there are
// and their SHA-256. Words of one letter and the start of an address are left out,
// because copies number their lists in different ways.
type wholeText struct {
	name, start string
	count       int
	sum         string
}

var wholeTexts = []wholeText{
	{"MIT", "permission is hereby granted free of charge to any person obtaining copy", 161, "3346c203353b286e2021c9b077352db1"},
	{"Apache-2.0", "apache license version january 2004", 1385, "d348f48dff0d048f551582d0c1e4ad24"},
	{"MPL-2.0", "mozilla public license version definitions", 2235, "626159502d2b9fa7232341b4b6e5f2ca"},
	{"GPL-2.0-only", "gnu general public license version june 1991", 2425, "ab0ce8751c3efccf22eb25fae6b888f1"},
	{"GPL-2.0-only", "gnu general public license version june 1991", 2429, "5b12cd7efdda459fd2088905b268f8df"},
	{"GPL-3.0-only", "gnu general public license version 29 june 2007", 5014, "4801a8e238adbc8ab9873aaf5dad38eb"},
	{"LGPL-2.1-only", "gnu lesser general public license version february 1999", 3906, "b8d55af503964d1b61fac73ac423e736"},
	{"LGPL-3.0-only", "gnu lesser general public license version 29 june 2007", 1165, "d52cbe9436bc906940492481879be2cb"},
	{"AGPL-3.0-only", "gnu affero general public license version 19 november 2007", 4968, "3e95d26573c6291731c3c697829be9dc"},
	{"EPL-1.0", "the accompanying program is provided under the terms of this eclipse public license", 1639, "4b87eaf918b5c336db8df3963f8ade68"},
	{"EPL-2.0", "the accompanying program is provided under the terms of this eclipse public license", 2041, "2887883312e08b690eb1cc0a7f6d5894"},
	{"CC0-1.0", "creative commons corporation is not law firm", 1037, "23ba793198237b221e9bcacb01561f29"},
	{"CC0-1.0", "creative commons corporation is not law firm", 1045, "59df39262370558d92b9c6770210beef"},
	{"Unlicense", "this is free and unencumbered software released into the public domain", 189, "a72c37b3c78515a7e3e6f54c0fa65002"},
	{"BSL-1.0", "permission is hereby granted free of charge to any person or organization obtaining copy", 202, "7a9aad8ff906179655bbddf3313f7ca4"},
	{"Zlib", "this software is provided as is without any express or implied warranty in no event will", 129, "bc82daff361737e4fbc6e91becc05c95"},
	{"0BSD", "permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted the software", 98, "25a274d52b3014d9bd64e0f3362fd279"},
}

// These texts hold the names of the makers.
var (
	bsdText = regexp.MustCompile(`redistribution and use in source and binary forms with or without modification are permitted provided that the following conditions are met ` +
		`redistributions? (?:of|in) source code must retain the(?: above)? copyright notices? this list of conditions and the following disclaimer ` +
		`redistributions in binary form must reproduce the above copyright notice this list of conditions and the following disclaimer in the documentation and or other materials provided with the distribution ` +
		`((?:neither )?(?:the |my )?(?:names?|copyright holders?) (?:\w+ ){1,22}?(?:may|must) (?:not )?be used to endorse or promote products derived from this software without specific prior written permission )?` +
		`this software is provided by (?:\w+ ){1,12}?as is and any express or implied warranties including but not limited to the implied warranties of merchantability and fitness for particular purpose are disclaimed ` +
		`in no event shall (?:\w+ ){1,12}?be liable for any direct indirect incidental special exemplary or consequential damages including but not limited to procurement of substitute goods or services ` +
		`loss of use data or profits or business interruption however caused and on any theory of liability whether in contract strict liability or tort including negligence or otherwise ` +
		`arising in any way out of the use of this software even if advised of the possibility of such damage`)
	iscText = regexp.MustCompile(`permission to use copy modify and(?: or)? distribute this software for any purpose with or without fee is hereby granted provided that the above copyright notice and this permission notice appear in all copies ` +
		`the software is provided as is and (?:\w+ ){1,8}?disclaims? all warranties with regard to this software including all implied warranties of merchantability and fitness ` +
		`in no event shall (?:\w+ ){1,8}?be liable for any special direct indirect or consequential damages or any damages whatsoever resulting from loss of use data or profits ` +
		`whether in an action of contract negligence or other tortious action arising out of or in connection with the use or performance of this software`)
	// Some projects only keep the notice that Apache asks for in each file.
	apacheNotice = regexp.MustCompile(`licensed under the apache license version the license you may not use this (?:file|software) except in compliance with the license you may obtain copy of the license at www apache org licenses license ` +
		`unless required by applicable law or agreed to in writing software distributed under the license is distributed on an as is basis without warranties or conditions of any kind either express or implied ` +
		`see the license for the specific language governing permissions and limitations under the license`)
	// Help for authors that follows the terms of some licences.
	authorHelp = regexp.MustCompile(`end of terms and conditions appendix how to apply the apache license to your work (?:\w+ ){40,120}?third party archives` +
		`|end of terms and conditions how to apply these terms to your new (?:programs|libraries) (?:\w+ ){200,480}?(?:general public license instead of this license|why not lgpl html|gnu agpl see www gnu org licenses|that all there is to it)`)
	// A word that can change what the known text gives.
	licenseLimits = regexp.MustCompile(`\b(?:commercial|noncommercial|except|exceptions?|restrict\w*|only|additional\w*|either|options?|choose|choice|dual|prohibited|forbidden|evaluation|different|terms|proprietary|supersed\w*|deprecated|longer)\b`)
	oneWord       = regexp.MustCompile(`[a-z0-9]+`)
	licenseFile   = regexp.MustCompile(`(?i)^(?:(?:un)?licen[cs]es?|copying|copyright)(?:[._-][a-z0-9._-]*)?$`)
)

const (
	maxLicenseText  = 256 << 10
	maxLicenseFiles = 12
	maxLicenseRest  = 80 // words beside the known text: names, years and a title
)

// textLicense names the licence whose text this is, or gives "".
func textLicense(text string) string {
	if len(text) > maxLicenseText {
		return ""
	}
	var words []string
	for _, w := range oneWord.FindAllString(strings.ToLower(text), -1) {
		if len(w) > 1 && w != "http" && w != "https" {
			words = append(words, w)
		}
	}
	rest := strings.Join(words, " ")
	var found []string
	note := func(name string) {
		if !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	for _, w := range wholeTexts {
		for from := 0; ; {
			at := strings.Index(rest[from:], w.start)
			if at < 0 {
				break
			}
			at += from
			end := at
			for n := 0; n < w.count && end < len(rest); n++ {
				if next := strings.IndexByte(rest[min(end+1, len(rest)):], ' '); next < 0 {
					end = len(rest)
				} else {
					end += next + 1
				}
			}
			sum := sha256.Sum256([]byte(rest[at:end]))
			if hex.EncodeToString(sum[:16]) != w.sum {
				from = at + len(w.start)
				continue
			}
			note(w.name)
			rest, from = rest[:at]+rest[end:], at
		}
	}
	rest = authorHelp.ReplaceAllString(rest, "")
	rest = bsdText.ReplaceAllStringFunc(rest, func(s string) string {
		if m := bsdText.FindStringSubmatch(s); licenseLimits.MatchString(m[1]) {
			return s
		} else if m[1] != "" {
			note("BSD-3-Clause")
		} else {
			note("BSD-2-Clause")
		}
		return ""
	})
	for name, known := range map[string]*regexp.Regexp{"ISC": iscText, "Apache-2.0": apacheNotice} {
		if known.MatchString(rest) {
			note(name)
			rest = known.ReplaceAllString(rest, "")
		}
	}
	if len(found) == 0 || len(strings.Fields(rest)) > maxLicenseRest || licenseLimits.MatchString(rest) {
		return ""
	}
	return bothLicenses(found)
}

// bothLicenses joins licences that hold together. The smaller GPL is an addition
// to the GPL and stands beside its text.
func bothLicenses(names []string) string {
	names = slices.Clone(names)
	if slices.Contains(names, "LGPL-3.0-only") {
		names = slices.DeleteFunc(names, func(s string) bool { return s == "GPL-3.0-only" })
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), " AND ")
}

// folderLicense reads the licence files of one package. One file with another
// text makes the whole answer unknown.
func folderLicense(files fs.FS, dir string) string {
	entries, err := fs.ReadDir(files, dir)
	if err != nil {
		return ""
	}
	var found []string
	count := 0
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseFile.MatchString(e.Name()) || slices.Contains([]string{".go", ".py", ".js", ".ts", ".rs", ".java", ".cs", ".html"}, strings.ToLower(path.Ext(e.Name()))) {
			continue
		}
		data, err := readLimited(files, path.Join(dir, e.Name()), maxLicenseText)
		if count++; err != nil || count > maxLicenseFiles {
			return ""
		}
		name := textLicense(string(data))
		if name == "" {
			return ""
		}
		found = append(found, strings.Split(name, " AND ")...)
	}
	if len(found) == 0 {
		return ""
	}
	return bothLicenses(found)
}
