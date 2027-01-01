package apifortress

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	cardInGroups = regexp.MustCompile(`\b[3-6]\d{3}([ -])\d{4}[ -]\d{4}[ -]\d{4}\b`)
	// icon@2x.png is a picture for sharp screens.
	fileEnding = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|webp|svg|ico|js|css|json|map)$`)
)

const manyContacts = 50 // different addresses or phone numbers in one answer

// cardNumbers counts the card numbers in a text. Every tenth number of the right
// length and start has the right check digit by chance, so this is no proof.
func (d *DataExposureDetector) cardNumbers(text string) (n int) {
	found := append(d.creditCardPattern.FindAllString(text, 1000), cardInGroups.FindAllString(text, 1000)...)
	for _, number := range found {
		if luhn(number) {
			n++
		}
	}
	return n
}

// luhn checks the last digit of a card number (ISO/IEC 7812-1).
func luhn(number string) bool {
	sum, double := 0, false
	for i := len(number) - 1; i >= 0; i-- {
		if number[i] < '0' || number[i] > '9' {
			continue
		}
		digit := int(number[i] - '0')
		if double {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		double = !double
	}
	return sum > 0 && sum%10 == 0
}

// different counts the different finds, up to the number that matters.
func different(pattern *regexp.Regexp, text string, skip *regexp.Regexp) int {
	seen := map[string]bool{}
	for len(text) > 0 && len(seen) < manyContacts {
		at := pattern.FindStringIndex(text)
		if at == nil {
			break
		}
		found := strings.ToLower(text[at[0]:at[1]])
		if skip == nil || !skip.MatchString(found) {
			seen[strings.Trim(found, ` "',;:>`)] = true
		}
		text = text[at[1]:]
	}
	return len(seen)
}

// checkManyContacts reports a page that gives out the mail addresses or phone
// numbers of many people. A staff list does that too, so it is told once a day
// for each route, as something to look at.
func (f *Fortress) checkManyContacts(event *core.SecurityEvent, method, path, body string) {
	body, _ = core.ScanText(body, core.LongText)
	what := ""
	if strings.Contains(body, "@") && different(f.dataExposureDet.emailPattern, body, fileEnding) >= manyContacts {
		what = "mail addresses"
	} else if different(f.dataExposureDet.phonePattern, body, nil) >= manyContacts {
		what = "phone numbers"
	}
	route := normalizePath(path)
	if what == "" || f.excepted(event, "data_exposure", core.SeverityMedium) || !f.toldContacts.Add(method+" "+route, "x") {
		return
	}
	f.raiseAlert(event, core.SeverityMedium,
		"Many Addresses Of People In One Answer [API3:2023]",
		fmt.Sprintf("The answer of %s %s holds %d or more different %s. A list of staff may be meant to. If these are customers, give out fewer fields and fewer entries at a time.", method, truncateStr(route, 200), manyContacts, what),
		"data_exposure")
}
