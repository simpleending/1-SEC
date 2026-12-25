package network

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// Host names people really use, picked for being long, foreign or clumsy.
const ordinaryNames = `
www.google.com stackoverflow.com en.wikipedia.org raw.githubusercontent.com objects-origin.githubusercontent.com
login.microsoftonline.com outlook.office365.com settings-win.data.microsoft.com ctldl.windowsupdate.com
fonts.googleapis.com clientservices.googleapis.com safebrowsing.googleapis.com connectivitycheck.gstatic.com
registry.npmjs.org files.pythonhosted.org proxy.golang.org index.crates.io repo.maven.apache.org
security.ubuntu.com deb.debian.org download.fedoraproject.org archlinux.org mirror.leaseweb.net
www.bundesregierung.de www.sparkasse-koelnbonn.de www.volkswagen-nutzfahrzeuge.de rechtsschutzversicherung.de
www.krankenversicherung.net www.deutschlandfunkkultur.de www.schwaebisch-hall.de www.arbeitsagentur.de
www.service-public.fr www.impots.gouv.fr www.leboncoin.fr www.laposte.net www.aujourdhui.com
www.gazzetta.it www.corriere.it www.agenziaentrate.gov.it www.elcorteingles.es www.mercadolibre.com.ar
www.przelewy24.pl www.wspolczesna.pl www.gazeta.pl www.allegro.pl www.seznam.cz www.zpravodajstvi.cz
www.hyvinvointialue.fi www.helsinginsanomat.fi www.aftonbladet.se www.systembolaget.se www.dagbladet.no
www.bangkokpost.com www.rakuten.co.jp www.yomiuri.co.jp www.naver.com www.xiaohongshu.com www.zhihu.com
cdn.jsdelivr.net cdnjs.cloudflare.com static.cloudflareinsights.com js.hs-scripts.com browser.sentry-cdn.com
wsj.com nytimes.com washingtonpost.com independent.co.uk www.theguardian.com
www.googletagmanager.com www.google-analytics.com securepubads.g.doubleclick.net connect.facebook.net
api.anthropic.com api.openai.com huggingface.co cdn-lfs.huggingface.co statuspage.io letsencrypt.org
r3.o.lencr.org ocsp.digicert.com ocsp.globalsign.com crl3.digicert.com ocsp.sectigo.com
teams.events.data.microsoft.com self.events.data.microsoft.com v10.events.data.microsoft.com
s3.eu-central-1.amazonaws.com dynamodb.us-east-1.amazonaws.com sts.amazonaws.com
_ldap._tcp.dc._msdcs.corp.example.com selector1._domainkey.example.com wpad.localdomain
printer-floor2.corp.example.com srv-dc01.corp.example.com kubernetes.default.svc.cluster.local
postgresql.org elasticsearch.co prometheus.io grafana.net digitalocean.com linkedin.com pinterest.com
transferwise.com deliveroo.co.uk justwatch.com booking.com expedia.com tripadvisor.com ryanair.com
`

func TestRandomNamesAreRecognised(t *testing.T) {
	for _, host := range strings.Fields(ordinaryNames) {
		for _, part := range strings.Split(host, ".") {
			if looksGenerated(part) {
				t.Errorf("%s: %q was called random", host, part)
			}
		}
	}
	// The usual ways malware builds names.
	r := rand.New(rand.NewPCG(1, 2))
	for _, kind := range []struct {
		name, alphabet string
		length         int
		least          float64
	}{
		{"letters", "abcdefghijklmnopqrstuvwxyz", 12, 0.85},
		{"long letters", "abcdefghijklmnopqrstuvwxyz", 20, 0.95},
		{"letters and digits", "abcdefghijklmnopqrstuvwxyz0123456789", 14, 0.9},
		{"hexadecimal", "0123456789abcdef", 24, 0.95},
	} {
		found := 0
		for range 2000 {
			name := make([]byte, kind.length)
			for i := range name {
				name[i] = kind.alphabet[r.IntN(len(kind.alphabet))]
			}
			if looksGenerated(string(name)) {
				found++
			}
		}
		t.Logf("%s: %.1f%% found", kind.name, float64(found)/20)
		if float64(found)/2000 < kind.least {
			t.Errorf("%s: only %.1f%% found", kind.name, float64(found)/20)
		}
	}
}

func TestRegisteredName(t *testing.T) {
	for host, want := range map[string]string{
		"www.shop.co.uk": "shop", "shop.com": "shop", "a.b.shop.com": "shop", "home1.duckdns.org": "home1", "localhost": "", "shop.de": "shop",
	} {
		got := registeredName(strings.Split(host, "."))
		if got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}
