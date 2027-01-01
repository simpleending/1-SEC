package cryptoscan

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The dates of NIST IR 8547 (October 2026), https://doi.org/10.6028/NIST.IR.8547,
// tables 2 and 4. The draft of 2024 had other dates for 112 and for 128 bits of
// strength. The final text has the same for every size of RSA, DH and elliptic
// curves: until the end of 2030 these may be used, after 2035 NIST does not
// allow them. Section 4.1.2 names the earlier date for important federal systems.
var (
	deprecatedAfter = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	disallowedAfter = time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC)
)

// PlanSource says where the dates come from and what they are worth.
const PlanSource = "Dates: NIST IR 8547 (October 2026). Deprecated after 2030 means: may be used, and the owner accepts the risk. Disallowed after 2035 means: no longer allowed. The key size makes no difference. They bind users of NIST standards such as US federal agencies, whose most important systems must change their key exchange by the end of 2030 (OMB M-26-15, as named there). Your laws, customers and contracts can ask for earlier dates."

// Step is one group of work in a migration plan.
type Step struct {
	Number int        `json:"step"`
	Title  string     `json:"title"`
	Why    string     `json:"why"`
	When   string     `json:"when"`
	Work   []PlanWork `json:"work"`
}

// PlanWork is one thing to change, with the places where it was seen.
type PlanWork struct {
	What   string   `json:"what"`
	Do     string   `json:"do,omitempty"`
	Places []string `json:"places"`
	More   int      `json:"more_places,omitempty"`
}

const shownPlaces = 20

// problems names the failed checks that cover many files.
var problems = map[string]string{
	"cert-dates": "certificates that ran out or soon will", "cert-key": "certificates with a key that is too small", "cert-signature": "certificates signed with an old method",
	"key-size": "keys that are too small", "key-rights": "private keys that others can read",
	"config-tls-versions": "settings that allow old TLS versions", "config-ciphers": "settings that allow broken ciphers",
}

// Plan orders what the reports found: first what is broken today, then key
// exchange, because recorded traffic can be opened later, then signatures.
func Plan(reports []Report) []Step {
	steps := []Step{
		{Number: 1, Title: "Repair what is weak today", Why: "This needs no quantum computer.", When: "now"},
		{Number: 2, Title: "Turn on key exchange that resists a quantum computer", Why: "Traffic that is recorded today can be opened later. Start with data that must stay secret for years.",
			When: "first of the quantum work; NIST: deprecated after 2030, disallowed after 2035"},
		{Number: 3, Title: "Replace keys and certificates that live long", Why: "These are still valid when the dates of NIST pass. Issuers, firmware and device keys are the hardest to change later.",
			When: "plan now; NIST: deprecated after 2030, disallowed after 2035"},
		{Number: 4, Title: "Replace the other keys at their next renewal", Why: "A recorded signature cannot be misused later, so these can wait until your programs support ML-DSA or SLH-DSA.",
			When: "NIST: deprecated after 2030, disallowed after 2035"},
		{Number: 5, Title: "Find out what stayed unknown", Why: "An unknown result is no pass.", When: "before you call the list complete"},
	}
	work := make(workList, len(steps))
	add := work.add
	for _, r := range reports {
		work.findings(r, func(fix, place string) { add(1, "servers and settings without it", fix, place) })
		for _, c := range r.Certificates {
			if Read(c.KeyAlgorithm).Class != Classical || weakKey(c.KeyAlgorithm, c.KeyBits) != "" {
				continue
			}
			what := keyText(c)
			switch {
			case c.NotAfter.After(disallowedAfter):
				add(2, "certificates with "+what+", valid after 2035", "Ask the issuer for a path to ML-DSA. For your own issuer, plan a new root.", c.Where+" ("+c.Subject+")")
			case c.NotAfter.After(deprecatedAfter):
				add(2, "certificates with "+what+", valid after 2030", "Ask the issuer for a path to ML-DSA. For your own issuer, plan a new root.", c.Where+" ("+c.Subject+")")
			default:
				add(3, "certificates with "+what, "Renew as usual. Choose ML-DSA when your issuer and your clients support it.", c.Where+" ("+c.Subject+")")
			}
		}
		for _, k := range r.Keys {
			if k.Kind == "private" && Read(k.Algorithm).Class == Classical && weakKey(k.Algorithm, k.Bits) == "" {
				add(3, "private keys: "+k.text(), "Keep the list. Replace the key when the program that uses it supports ML-DSA or SLH-DSA.", k.Where)
			}
		}
	}
	return work.into(steps)
}

// workList holds the work of each step.
type workList [][]PlanWork

func (work workList) add(step int, what, do, place string) {
	place = clean(place) // a file name can hold control characters
	i := slices.IndexFunc(work[step], func(w PlanWork) bool { return w.What == what && w.Do == do })
	if i < 0 {
		work[step] = append(work[step], PlanWork{What: what, Do: do})
		i = len(work[step]) - 1
	}
	w := &work[step][i]
	switch {
	case slices.Contains(w.Places, place):
	case len(w.Places) >= shownPlaces:
		w.More++
	default:
		w.Places = append(w.Places, place)
	}
}

// findings puts failed checks into the first step and unknown ones into the
// last. A missing hybrid key exchange goes to noHybrid.
func (work workList) findings(r Report, noHybrid func(fix, place string)) {
	for _, f := range r.Findings {
		place := r.Target
		if f.Object != "" {
			place = f.Object
		}
		switch {
		case f.Status == NotKnown && f.ID != "tls-untested":
			work.add(len(work)-1, f.Title+": "+f.Detail, f.Fix, place)
		case f.Status != Fail:
		case strings.HasSuffix(f.ID, "-hybrid-exchange"):
			noHybrid(f.Fix, place)
		case problems[f.ID] != "" && f.Object != "":
			work.add(0, problems[f.ID], f.Fix, place)
		default:
			work.add(0, f.Detail, f.Fix, place)
		}
	}
}

// into returns the steps that have work.
func (work workList) into(steps []Step) (out []Step) {
	for i, s := range steps {
		if s.Work = work[i]; len(s.Work) > 0 {
			out = append(out, s)
		}
	}
	return out
}

func (k Key) text() string {
	if k.Algorithm == "RSA" && k.Bits > 0 {
		return fmt.Sprintf("RSA %d", k.Bits)
	}
	return k.Algorithm
}
