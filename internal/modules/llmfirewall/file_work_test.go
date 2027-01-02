package llmfirewall

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Files whose parts point at each other, or that hold very many small parts. A
// chat or an upload brings such a file, so each must end soon.
func TestWorkForOneFileIsBounded(t *testing.T) {
	object := func(number int, body string) string { return fmt.Sprintf("%d 0 obj\n%s\nendobj\n", number, body) }
	stream := func(number int, dict, body string) string {
		return fmt.Sprintf("%d 0 obj\n<<%s>>\nstream\n%s\nendstream\nendobj\n", number, dict, body)
	}
	many := func(n int, part func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(part(i))
		}
		return b.String()
	}
	const pdf = "%PDF-1.7\n"
	page := "BT /F1 12 Tf 72 700 Td (A short page.) Tj ET"
	filler := strings.Repeat("x ", 5<<20)

	// Each packed object covers nearly all of the stream.
	var heads strings.Builder
	for i := range 50_000 {
		fmt.Fprintf(&heads, "%d %d ", i+10, i%2*1_000_000)
	}
	overlap := heads.String() + strings.Repeat("/Typ /Type ", 100_000)

	letters := "1 begincodespacerange <00> <FF> endcodespacerange 1 beginbfchar <41> <" + strings.Repeat("0042", 30) + "> endbfchar "
	for name, tc := range map[string]struct {
		data  string
		whole bool
	}{
		"a large parent of itself": {pdf + object(1, "<</Type/Pages/Parent 1 0 R "+filler+">>") +
			many(30_000, func(i int) string { return stream(i+2, "/Parent 1 0 R", page) }), true},
		"a circle of parents": {pdf + object(1, "<</Parent 2 0 R "+filler[:4<<20]+">>") + object(2, "<</Parent 1 0 R "+filler[:4<<20]+">>") +
			many(30_000, func(i int) string { return stream(i+3, fmt.Sprintf("/Parent %d 0 R", i%2+1), page) }), true},
		"one large dictionary of fonts": {pdf + object(1, "<<"+strings.Repeat("/F1 5 0 R ", 500_000)+">>") +
			many(30_000, func(i int) string { return stream(i+10, "/Resources<</Font 1 0 R>>", page) }), true},
		"one list of streams": {pdf + object(1, "["+strings.Repeat("5 0 R ", 1_000_000)+"]") +
			many(30_000, func(i int) string { return object(i+10, "<</Type/Page/Contents 1 0 R>>") }), true},
		"one table for many fonts": {pdf + stream(1, "", letters+strings.Repeat("<41> ", 400_000)) + object(2, "<<"+many(900, func(i int) string { return fmt.Sprintf("/F%d %d 0 R ", i, i+10) })+">>") +
			many(900, func(i int) string { return object(i+10, "<</Type/Font/ToUnicode 1 0 R>>") }) + stream(3, "/Resources<</Font 2 0 R>>", page), true},
		"overlapping objects": {pdf + fmt.Sprintf("1 0 obj\n<</Type/ObjStm/N 50000/First %d>>\nstream\n%s\nendstream\n", heads.Len(), overlap), false},
		"very many streams":   {pdf + strings.Repeat("/FlateDecode stream\nxx\nendstream\n", 200_000), false},
		"open brackets":       {pdf + "stream\nBT " + strings.Repeat("<a ", 3_000_000) + "\nendstream", true},
		"many letters for one": {pdf + stream(1, "", letters) + object(2, "<</F1 4 0 R>>") + object(4, "<</Type/Font/ToUnicode 1 0 R>>") +
			stream(3, "/Resources<</Font 2 0 R>>", "BT /F1 9 Tf 3 Tr ("+strings.Repeat("A", 5<<20)+") Tj ET"), false},
		"many names":      {pdf + strings.Repeat("/#4A/J", 2_000_000), true},
		"many titles":     {pdf + strings.Repeat("/Title <", 1_000_000) + strings.Repeat("41", 2<<20) + ">", true},
		"a long comment":  {"GIF89a" + strings.Repeat("\x21\xFE\xFF"+strings.Repeat("a", 255), 50_000), false},
		"many properties": {"\x89PNG\r\n\x1a\n" + strings.Repeat(pngWith("tEXt", "c\x00"+strings.Repeat("words ", 50_000))[8:], 40), false},
		"long XMP":        {"\xFF\xD8\xFF\xE0<x:xmpmeta" + strings.Repeat("<dc:title>a ", 1_000_000) + "</x:xmpmeta>", false},
		"a large page":    {strings.Repeat("<p hidden>a few words here</p>", 500_000), false},
		"a long document": {officeWith(t, "word/document.xml", strings.Repeat(`<w:r><w:rPr><w:vanish/></w:rPr><w:t>some words </w:t></w:r>`, 200_000)), false},
	} {
		start := time.Now()
		_, whole := scanFile([]byte(tc.data), "", "")
		text, all := fileText([]byte(tc.data))
		took := time.Since(start)
		t.Logf("%s: %d MB, %d bytes of text, whole %v %v, %v", name, len(tc.data)>>20, len(text), whole, all, took.Round(time.Millisecond))
		// A few seconds without the race checker, which makes it about 20 times slower.
		// The faults took minutes to hours without it.
		if took > 150*time.Second {
			t.Errorf("%s took %v", name, took)
		}
		if (whole && all) != tc.whole {
			t.Errorf("%s: whole %v %v", name, whole, all)
		}
	}
}

// The text that a limit cut off is not called read.
func TestFileThatIsNotReadToItsEnd(t *testing.T) {
	f, _ := checker(t, map[string]any{})
	for name, tc := range map[string]struct {
		data  string
		whole bool
	}{
		"a short text": {"The bill is due in May.", true},
		"a long text":  {strings.Repeat("The bill is due in May. ", 300_000), false},
		"a PDF with more letters in its tables than are read": {fontPDF("a", true, false) +
			"\n9 0 obj\n<<>>\nstream\n1 begincodespacerange <0000> <FFFF> endcodespacerange 9 beginbfrange " + strings.Repeat("<0000> <FFFF> <0041> ", 9) +
			"endbfrange\nendstream\nendobj\n5 0 obj\n<</Type/Font/ToUnicode 9 0 R>>\nendobj\n", false},
	} {
		e := core.NewSecurityEvent("test", "document_upload", core.SeverityInfo, "upload")
		if _, whole := f.readFile(e, []byte(tc.data), "", "", "a", true, reading{}); whole != tc.whole {
			t.Errorf("%s: whole %v", name, whole)
		}
	}
}
