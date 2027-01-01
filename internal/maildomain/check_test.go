package maildomain

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// zone answers from a list. A name in broken gives no answer.
type zone struct {
	txt    map[string][]string
	mx     map[string]string
	broken string
	wild   string // an ending under which every name exists
	mu     sync.Mutex
	asked  []string
}

func (z *zone) note(name string) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.asked = append(z.asked, name)
	if z.broken != "" && strings.Contains(name, z.broken) {
		return &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	}
	return nil
}

func (z *zone) LookupTXT(_ context.Context, name string) ([]string, error) {
	if err := z.note(name); err != nil {
		return nil, err
	}
	if list := z.txt[strings.TrimSuffix(name, ".")]; list != nil {
		return list, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (z *zone) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if err := z.note(name); err != nil {
		return nil, err
	}
	name = strings.TrimSuffix(name, ".")
	if host, ok := z.mx[name]; ok {
		return []*net.MX{{Host: host, Pref: 10}}, nil
	}
	if z.wild != "" && strings.HasSuffix(name, z.wild) {
		return []*net.MX{{Host: "parking.example."}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func answer(r *Report, about string) string {
	var out []string
	for _, f := range r.Findings {
		if f.About == about {
			out = append(out, f.Level+": "+f.Text)
		}
	}
	return strings.Join(out, "\n")
}

func TestMailRecords(t *testing.T) {
	const d = "company.example"
	long := "v=spf1"
	deep := map[string][]string{}
	for i := range 11 {
		long += fmt.Sprintf(" include:s%d.example", i)
		deep[fmt.Sprintf("s%d.example", i)] = []string{"v=spf1 ip4:192.0.2.1 -all"}
	}
	deep[d] = []string{long + " -all"}
	for name, tc := range map[string]struct {
		txt    map[string][]string
		about  string
		want   string
		broken string
	}{
		"no SPF":               {nil, "SPF", "weak: missing", ""},
		"good SPF":             {map[string][]string{d: {"google-site-verification=x", "v=spf1 mx ip4:192.0.2.0/24 ~all"}}, "SPF", "good: names", ""},
		"SPF for all":          {map[string][]string{d: {"v=spf1 +all"}}, "SPF", "weak: lets every", ""},
		"SPF, all alone":       {map[string][]string{d: {"v=spf1 all"}}, "SPF", "weak: lets every", ""},
		"SPF, half the net":    {map[string][]string{d: {"v=spf1 ip4:0.0.0.0/1 -all"}}, "SPF", "weak: lets every", ""},
		"SPF, through others":  {map[string][]string{d: {"v=spf1 include:a.example -all"}, "a.example": {"v=spf1 +all"}}, "SPF", "weak: lets every", ""},
		"SPF, others refuse":   {map[string][]string{d: {"v=spf1 -include:a.example -all"}, "a.example": {"v=spf1 +all"}}, "SPF", "good: names", ""},
		"SPF without an end":   {map[string][]string{d: {"v=spf1 mx"}}, "SPF", "weak: says nothing", ""},
		"SPF redirected":       {map[string][]string{d: {"v=spf1 redirect=a.example"}, "a.example": {"v=spf1 mx -all"}}, "SPF", "good: names", ""},
		"two SPF records":      {map[string][]string{d: {"v=spf1 -all", "v=spf1 mx -all"}}, "SPF", "weak: 2 records", ""},
		"SPF in a circle":      {map[string][]string{d: {"v=spf1 include:a.example -all"}, "a.example": {"v=spf1 include:company.example -all"}}, "SPF", "weak: leads back", ""},
		"SPF to nowhere":       {map[string][]string{d: {"v=spf1 include:a.example -all"}}, "SPF", "weak: points to a.example", ""},
		"SPF, 11 lookups":      {deep, "SPF", "weak: needs 11 lookups", ""},
		"SPF with a typo":      {map[string][]string{d: {"v=spf1 ipv4:192.0.2.1 -all"}}, "SPF", "weak: has a part", ""},
		"SPF, no answer":       {map[string][]string{d: {"v=spf1 -all"}}, "SPF", "unknown: DNS", d},
		"SPF, no answer below": {map[string][]string{d: {"v=spf1 include:a.example -all"}}, "SPF", "unknown: was not followed", "a.example"},
		"not SPF":              {map[string][]string{d: {"v=spf10 -all"}}, "SPF", "weak: missing", ""},

		"no DMARC":           {nil, "DMARC", "weak: missing", ""},
		"DMARC refuses":      {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; rua=mailto:d@company.example"}}, "DMARC", "good: asks receivers to refuse", ""},
		"DMARC watches":      {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=none; rua=mailto:d@company.example"}}, "DMARC", "weak: only watches", ""},
		"DMARC, no reports":  {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject"}}, "DMARC", "note: no address", ""},
		"DMARC, part":        {map[string][]string{"_dmarc." + d: {"v=DMARC1;p=reject;pct=20"}}, "DMARC", "weak: pct=20", ""},
		"DMARC, names below": {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; sp=none"}}, "DMARC", "weak: sp=none", ""},
		"DMARC, a test":      {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; t=y"}}, "DMARC", "weak: t=y", ""},
		"DMARC, not agreed":  {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; rua=mailto:a@reports.example"}}, "DMARC", "weak: reports.example did not agree", ""},
		"DMARC, no answer":   {nil, "DMARC", "unknown: DNS", "_dmarc"},
		"DMARC, two":         {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject", "v=DMARC1; p=none"}}, "DMARC", "weak: 2 records", ""},
		"DMARC, bad address": {map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; rua=d@company.example"}}, "DMARC", "weak: the address", ""},
		"no MTA-STS":         {nil, "MTA-STS", "note: missing", ""},
		"MTA-STS":            {map[string][]string{"_mta-sts." + d: {"v=STSv1; id=1"}}, "MTA-STS", "good: set", ""},
		"TLS-RPT":            {map[string][]string{"_smtp._tls." + d: {"v=TLSRPTv1; rua=mailto:a@b.example"}}, "TLS-RPT", "good: set", ""},
	} {
		z := &zone{txt: tc.txt, mx: map[string]string{d: "mx.company.example."}, broken: tc.broken}
		r := Check(t.Context(), z, d, Options{SkipLookAlikes: true})
		if got := answer(r, tc.about); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}

	agreed := &zone{mx: map[string]string{d: "mx."}, txt: map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; rua=mailto:a@reports.example"}, d + "._report._dmarc.reports.example": {"v=DMARC1"}}}
	if got := answer(Check(t.Context(), agreed, d, Options{SkipLookAlikes: true}), "DMARC"); strings.Contains(got, "weak") {
		t.Error(got)
	}
	// A name below takes the rule from the one above.
	above := &zone{txt: map[string][]string{"_dmarc." + d: {"v=DMARC1; p=reject; sp=none"}}}
	r := Check(t.Context(), above, "shop."+d, Options{SkipLookAlikes: true})
	if got := answer(r, "DMARC"); !strings.Contains(got, "only watches (from company.example)") {
		t.Error(got)
	}
	// Without mail there is other advice.
	if got := answer(r, "SPF"); !strings.Contains(got, "v=spf1 -all") || answer(r, "MTA-STS") != "" {
		t.Error(got)
	}
	null := Check(t.Context(), &zone{mx: map[string]string{d: "."}}, d, Options{SkipLookAlikes: true})
	if got := answer(null, "MX"); !strings.Contains(got, "takes no mail") {
		t.Error(got)
	}
}

func TestDKIMKeys(t *testing.T) {
	key := func(bits int) string {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(k.Public())
		return base64.StdEncoding.EncodeToString(der)
	}
	z := &zone{broken: "slow", txt: map[string][]string{}}
	for name, tc := range map[string][2]string{
		"good":    {"v=DKIM1; k=rsa; p=" + key(2048), "good: an RSA key with 2048"},
		"old":     {"v=DKIM1; p=" + key(1024), "note: an RSA key with 1024"},
		"ed":      {"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(make([]byte, 32)), "good: an Ed25519"},
		"gone":    {"v=DKIM1; p=", "note: the key is withdrawn"},
		"junk":    {"v=DKIM1; p=!!", "weak: the key is not readable"},
		"junk2":   {"v=DKIM1; p=AAAA", "weak: the key is not readable"},
		"testing": {"v=DKIM1; t=s:y; p=" + key(2048), "weak: t=y"},
		"other":   {"v=DKIM1; k=x; p=AAAA", "unknown: a key of the kind x"},
		"slow":    {"", "unknown: DNS"},
		"none":    {"", "weak: no key"},
	} {
		if tc[0] != "" {
			z.txt[name+"._domainkey.company.example"] = []string{tc[0]}
		}
		r := Check(t.Context(), z, "company.example", Options{SkipLookAlikes: true, Selectors: []string{name}})
		if got := answer(r, "DKIM "+name); !strings.Contains(got, tc[1]) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestLookAlikeNames(t *testing.T) {
	names := map[string]string{}
	for _, l := range LookAlikes("mail.harborline.co.uk") {
		if names[l.Name] != "" {
			t.Errorf("%s twice", l.Name)
		}
		names[l.Name] = l.How
	}
	for _, want := range []string{"harborline.com", "harb0rline.co.uk", "harbor1ine.co.uk", "habrorline.co.uk", "harborlin.co.uk", "harborrline.co.uk", "harbor-line.co.uk",
		"harborline-login.co.uk", "secure-harborline.co.uk", "harborlines.co.uk", "harbirline.co.uk", "harborlibe.co.uk", "harborlinme.co.uk", "xn--harbrline-32h.co.uk"} {
		if names[want] == "" {
			t.Errorf("%s is missing", want)
		}
	}
	if names["harborline.co.uk"] != "" {
		t.Error("the name itself is in the list")
	}
	first := map[string]bool{}
	list := LookAlikes("harborline.example")
	for _, l := range list[:min(len(list), maxAsked)] {
		first[l.How] = true
		label, _, _ := strings.Cut(l.Name, ".")
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			t.Errorf("%q is no name", l.Name)
		}
	}
	if len(first) != 11 {
		t.Errorf("%d kinds among the first %d of %d", len(first), maxAsked, len(list))
	}
	if LookAlikes("localhost") != nil || len(LookAlikes("xn--bcher-kva.example")) != len(otherEndings) || len(LookAlikes(strings.Repeat("a", 63)+".example")) == 0 {
		t.Error("odd names")
	}
}

// The values come from RFC 3492, section 7.1, and from public examples.
func TestToASCII(t *testing.T) {
	for in, want := range map[string]string{
		"bücher": "xn--bcher-kva", "münchen": "xn--mnchen-3ya", "他们为什么不说中文": "xn--ihqwcrb4cv8a8dqg056pqjye",
		"почемужеонинеговорятпорусски": "xn--b1abfaaepdrnnbgefbadotcwatmq2g4l", "plain": "plain",
	} {
		if got := toASCII(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestLookAlikesThatTakeMail(t *testing.T) {
	z := &zone{mx: map[string]string{"company.example": "mx.", "company-login.example": "mx.trap.example.", "company.com": "mx.own.example.", "company.net": "."}, wild: ".ru", broken: "company.org"}
	r := Check(t.Context(), z, "company.example", Options{Allow: []string{"www.company.com"}})
	if len(r.LookAlikes) != 1 || r.LookAlikes[0].Name != "company-login.example" || r.LookAlikes[0].MailServer != "mx.trap.example" {
		t.Errorf("%+v", r.LookAlikes)
	}
	if r.Asked > maxAsked || r.Asked < 200 || r.Unanswered != 1 {
		t.Errorf("asked %d, left %d, no answer %d", r.Asked, r.NotAsked, r.Unanswered)
	}
	if got := answer(r, "Look-alikes"); !strings.Contains(got, ".ru") {
		t.Error(got)
	}
	// A stopped check ends and says what it does not know.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := Check(ctx, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) { return nil, errors.Join(ctx.Err()) }}, "company.example", Options{}); r.Unanswered != r.Asked || !strings.Contains(answer(r, "SPF"), "unknown") {
		t.Errorf("%+v", r)
	}
}

const report = `<?xml version="1.0" encoding="UTF-8"?><feedback><report_metadata><org_name>receiver.example</org_name><date_range><begin>1798675200</begin><end>1798761599</end></date_range></report_metadata>
<policy_published><domain>company.example</domain><p>none</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>90</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>company.example</header_from></identifiers></record>
<record><row><source_ip>203.0.113.9</source_ip><count>7</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>Company.example</header_from></identifiers><auth_results><dkim><domain>news.example</domain><result>pass</result></dkim></auth_results></record>
<record><row><source_ip>203.0.113.10</source_ip><count>3</count><policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>company.example</header_from></identifiers></record></feedback>`

func TestReadReports(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write([]byte(report))
	_ = w.Close()
	put("a.xml", []byte(report))
	put("b.xml.gz", packed.Bytes())
	put("c.xml", []byte(strings.Replace(report, "company.example</domain>", "other.example</domain>", 1)))
	put("d.zip", []byte("PK broken"))
	put("e.xml", []byte("<html></html>"))
	put("f.txt", []byte("not a report"))
	put("g.xml", []byte(`<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><feedback><policy_published><domain>&a;</domain></policy_published></feedback>`))
	u, err := ReadReports(dir, "company.example")
	if err != nil {
		t.Fatal(err)
	}
	if u.Files != 3 || u.Messages != 200 || u.Passed != 180 || u.Failed != 20 || u.Let != 14 || u.Senders != 1 || len(u.Skipped) != 4 || u.From == "" {
		t.Errorf("%+v", u)
	}
	if s := u.Sources[0]; len(u.Sources) != 2 || s.Address != "203.0.113.9" || s.Messages != 14 || s.DKIM != "news.example" || s.Header != "company.example" {
		t.Errorf("%+v", u.Sources)
	}
	for _, wrong := range []string{filepath.Join(dir, "none"), t.TempDir()} {
		if _, err := ReadReports(wrong, "company.example"); err == nil {
			t.Errorf("%s was read", wrong)
		}
	}
	// A small file that unpacks to very much is given up.
	var bomb bytes.Buffer
	w = gzip.NewWriter(&bomb)
	_, _ = w.Write([]byte("<feedback><a>"))
	for range 52 {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20))
	}
	_ = w.Close()
	if _, err := newAllowance().reports(bomb.Bytes()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Error(err)
	}
}

func newAllowance() *allowance { return &allowance{rows: maxRows, bytes: maxAllXML} }

func packedReport(t *testing.T, write func(io.Writer)) []byte {
	t.Helper()
	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	w, err := z.Create("report.xml")
	if err != nil {
		t.Fatal(err)
	}
	write(w)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

// Reports come by mail from anybody. A tiny file must not use much memory.
func TestHostileReportsStaySmall(t *testing.T) {
	start := "<feedback><policy_published><domain>company.example</domain></policy_published>"
	fill := func(text string, size int) func(io.Writer) {
		return func(w io.Writer) {
			_, _ = io.WriteString(w, start)
			for part := strings.Repeat(text, 1<<16/len(text)); size > 0; size -= len(part) {
				_, _ = io.WriteString(w, part)
			}
			_, _ = io.WriteString(w, "</feedback>")
		}
	}
	for name, write := range map[string]func(io.Writer){
		"records":       fill("<record/>", 48<<20),
		"one record":    fill("<record><auth_results>"+strings.Repeat("<dkim/>", 1000), 48<<20),
		"one long text": fill("x", 48<<20),
		"one comment": func(w io.Writer) {
			_, _ = io.WriteString(w, start+"<!--")
			_, _ = io.WriteString(w, strings.Repeat("<>", 20<<20))
		},
	} {
		data := packedReport(t, write)
		left := newAllowance()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		most := uint64(0)
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
					runtime.ReadMemStats(&after)
					most = max(most, after.HeapAlloc)
				}
			}
		}()
		got, err := left.reports(data)
		close(stop)
		<-done
		if most > before.HeapAlloc+100<<20 {
			t.Errorf("%s: %d KB used %d MB", name, len(data)>>10, (most-before.HeapAlloc)>>20)
		}
		if name == "records" {
			if err != nil || !got[0].cut || left.rows != 0 {
				t.Errorf("records: %v, %d left", err, left.rows)
			}
		} else if !errors.Is(err, errLongPart) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReportLimitIsShown(t *testing.T) {
	dir := t.TempDir()
	rows := strings.Repeat("<record><row><source_ip>203.0.113.9</source_ip><count>1</count></row></record>", maxRows/2+1)
	for _, name := range []string{"a.xml", "b.xml", "c.xml"} {
		text := "<feedback><policy_published><domain>company.example</domain></policy_published>" + rows + "</feedback>"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u, err := ReadReports(dir, "company.example")
	if err != nil || u.Messages != maxRows || len(u.Sources) != 1 || u.Sources[0].Messages != maxRows || len(u.Skipped) != 2 {
		t.Errorf("%+v %v", u, err)
	}
}

func FuzzReports(f *testing.F) {
	f.Add([]byte(report))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = newAllowance().reports(data) })
}
