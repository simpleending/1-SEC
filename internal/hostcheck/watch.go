package hostcheck

// AlertModule is the module name on the alert of the scheduled host check.
const AlertModule = "host_check"

// Regressions returns the checks that passed before and fail now, and the state
// to keep for the next run. An unknown result keeps the last known one, so a
// pass, then unknown, then fail is still noticed.
func Regressions(before map[string]string, results []Result) ([]Result, map[string]string) {
	var failed []Result
	next := map[string]string{}
	for _, r := range results {
		switch r.Status {
		case Pass, Fail:
			next[r.ID] = r.Status
		default:
			if old := before[r.ID]; old == Pass || old == Fail {
				next[r.ID] = old
			}
		}
		if r.Status == Fail && before[r.ID] == Pass {
			failed = append(failed, r)
		}
	}
	return failed, next
}
