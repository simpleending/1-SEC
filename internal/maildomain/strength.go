package maildomain

import "strings"

// Strengths rates the records that keep others from writing mail in this name,
// or from reading it on the way: 0 is missing, 1 is there but weak, 2 is good,
// and 3 is a DMARC rule to refuse forged mail. A record about which DNS gave no
// clear answer is not in the result.
func (r *Report) Strengths() map[string]int {
	out := map[string]int{}
	for _, f := range r.Findings {
		if f.About != "SPF" && f.About != "DMARC" && f.About != "MTA-STS" || f.side {
			continue
		}
		level := 2
		switch {
		case f.Level == Unknown:
			level = -1
		case strings.HasPrefix(f.Text, "missing"):
			level = 0
		case f.Level == Weak:
			level = 1
		case f.About == "DMARC" && strings.Contains(f.Text, "to refuse forged mail"):
			level = 3
		}
		if was, set := out[f.About]; !set || level < was {
			out[f.About] = level
		}
	}
	for about, level := range out {
		if level < 0 {
			delete(out, about)
		}
	}
	return out
}
