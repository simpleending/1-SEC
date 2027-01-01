package api

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	proofCookie = "onesec_check"
	proofBits   = 16 // about 65,000 tries, which a browser makes in a second or two
	proofTime   = time.Hour
	maxProofs   = 4 // cookies of this name that are looked at

	// nginx cannot pass the page on with the answer, so it asks for it here.
	nginxCheckPage = "/check/nginx"
)

//go:embed gate_human.html
var checkPage string

var doorNumber = regexp.MustCompile(`^[0-9a-f]{16}$`)

// unproven is nil unless the visitor must first pass the human check. The check
// is a small sum that the page does in the browser. Nothing about it is stored
// here: the sum is made from the address and the time, so a solved one counts for
// this address and for an hour.
func (d *door) unproven(event *core.SecurityEvent, r *http.Request) *ruled {
	if len(d.cfg.HumanCheck) == 0 || d.proved(r, event.SourceIP) {
		return nil
	}
	who, must := core.AddressKey(event.SourceIP), false
	for i := range d.cfg.HumanCheck {
		check := &d.cfg.HumanCheck[i]
		if after := check.Limit(); after != nil {
			// Each entry counts, also when another one is reached.
			must = d.tooMany(event, after, "check "+strconv.Itoa(i)+" "+who) || must
			continue
		}
		for _, page := range core.PagesOf(event) {
			must = must || check.Covers(page)
		}
	}
	if !must || d.enforcement.Allows(event.SourceIP) {
		return nil
	}
	return &ruled{key: "check " + who, text: "the visitor must first pass the human check", count: &d.byCheck, check: true}
}

// sum is what the browser of this visitor must work on.
func (d *door) sum(ip string, until int64) string {
	mac := hmac.New(sha256.New, d.checkKey)
	_, _ = fmt.Fprintf(mac, "%s\n%d", core.AddressKey(ip), until)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func solves(sum, answer string) bool {
	hash := sha256.Sum256([]byte(sum + "." + answer))
	return binary.BigEndian.Uint32(hash[:4])>>(32-proofBits) == 0
}

func (d *door) proved(r *http.Request, ip string) bool {
	cookies := r.CookiesNamed(proofCookie)
	for _, cookie := range cookies[:min(len(cookies), maxProofs)] {
		date, answer, _ := strings.Cut(cookie.Value, ".")
		until, err := strconv.ParseInt(date, 10, 64)
		if err != nil || answer == "" || len(answer) > 12 {
			continue
		}
		if left := until - time.Now().Unix(); left > 0 && left <= int64(proofTime/time.Second) && solves(d.sum(ip, until), answer) {
			return true
		}
	}
	return false
}

// sendCheck answers with the page. nginx needs 401, to tell it from a refusal.
func (d *door) sendCheck(w http.ResponseWriter, ip, number string, code int) {
	until := time.Now().Add(proofTime).Unix()
	head := w.Header()
	head.Set("Cache-Control", "no-store")
	head.Set("Content-Type", "text/html; charset=utf-8")
	head.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+number+"'; base-uri 'none'; form-action 'none'")
	head.Set("X-Robots-Tag", "noindex")
	head.Set("X-Onesec-Request", number)
	w.WriteHeader(code)
	_, _ = strings.NewReplacer("{{number}}", number, "{{sum}}", d.sum(ip, until), "{{until}}", strconv.FormatInt(until, 10),
		"{{bits}}", strconv.Itoa(proofBits), "{{seconds}}", strconv.Itoa(int(proofTime/time.Second)), "{{cookie}}", proofCookie).WriteString(w, checkPage)
}

// nginxCheck gives nginx the page for a visitor whose request it held back.
func (d *door) nginxCheck(w http.ResponseWriter, r *http.Request, number string) {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !d.proxies.Trusts(peer) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	d.sendCheck(w, d.proxies.Visitor(peer, r.Header.Values("X-Forwarded-For")), cmp.Or(doorNumber.FindString(r.Header.Get("X-Onesec-Request")), number), http.StatusForbidden)
}
