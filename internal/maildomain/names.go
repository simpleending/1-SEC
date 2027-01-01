// Package maildomain looks at mail domains: which part of a name somebody
// registered, which names are easily taken for it, and what its own records let
// others do. Only Check and Ages ask the network: Check when a person runs it,
// and Ages when an option or a setting turns it on.
package maildomain

import "strings"

// LongestName is the most letters a host name may have.
const LongestName = 253

// Endings with two parts, below which names are registered.
var secondLevel = map[string]bool{}

// Under these names every customer gets a name of their own.
var rented = map[string]bool{}

func init() {
	for _, name := range strings.Fields("ac co com edu gob gouv gov gv ind ltd me mil ne net nhs nom or org plc sch web") {
		secondLevel[name] = true
	}
	for _, name := range strings.Fields(`azurewebsites.net blogspot.com cloudfront.net ddns.net duckdns.org firebaseapp.com
		github.io gitlab.io herokuapp.com hopto.org myshopify.com netlify.app ngrok.io ngrok-free.app onmicrosoft.com
		onrender.com pages.dev sharepoint.com surge.sh translate.goog trycloudflare.com vercel.app web.app weebly.com
		wixsite.com wordpress.com workers.dev zapto.org`) {
		rented[name] = true
	}
}

// Split returns the part of a host name that its owner chose and the ending it
// stands under: "shop" and "co.uk" for mail.shop.co.uk. The list of endings is
// short, so a rare one counts as a name. Both are empty without a dot.
func Split(host string) (name, ending string) {
	parts := strings.Split(strings.ToLower(strings.Trim(host, ".")), ".")
	n := len(parts)
	if n < 2 || parts[n-1] == "" {
		return "", ""
	}
	size := 1
	if n > 2 && (len(parts[n-1]) == 2 && secondLevel[parts[n-2]] || rented[parts[n-2]+"."+parts[n-1]]) {
		size = 2
	}
	return parts[n-size-1], strings.Join(parts[n-size:], ".")
}

// Registered returns the name as somebody registered it, such as shop.co.uk.
func Registered(host string) string {
	name, ending := Split(host)
	if name == "" {
		return ""
	}
	return name + "." + ending
}
