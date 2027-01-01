package quantumcrypto

import (
	"fmt"
	"regexp"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
)

var (
	// A broken hash matters where somebody gains from a second file, text or
	// password with the same value. As a checksum or a cache key it does not.
	trustedUse  = regexp.MustCompile(`(?i)sign|certificate|encrypt|decrypt|cipher|confidential|password|credential|wrap`)
	checksumUse = regexp.MustCompile(`(?i)check[\s_-]?sum|e-?tag|cache|dedup|lookup|index|git\b|object[\s_-]*id`)
)

// checkOldAlgorithm reports an algorithm that is broken or retired today. It
// returns true when the algorithm is one, also if it was reported before.
func (m *Monitor) checkOldAlgorithm(event *core.SecurityEvent, algorithm, purpose, component string) bool {
	a := cryptoscan.Read(algorithm)
	if a.Old == "" || !trustedUse.MatchString(purpose) || a.Class == cryptoscan.Hash && checksumUse.MatchString(purpose) {
		return false
	}
	if !m.toldOld.Add(core.HistoryKey(event, event.SourceIP+" "+component+" "+a.Old, ""), "x") {
		return true
	}
	severity, why := core.SeverityMedium, "is being retired and should not protect anything new"
	if a.Broken {
		severity, why = core.SeverityHigh, "is broken: it can be defeated with ordinary computers"
	}
	m.raiseAlert(event, severity, "Old Cryptography In Use",
		fmt.Sprintf("Component %s uses %s for %s. %s %s.", component, algorithm, purpose, a.Old, why),
		"old_algorithm",
		[]string{
			"For encryption use AES-256-GCM or ChaCha20-Poly1305",
			"For signatures and certificates use SHA-256 or stronger; for stored passwords use Argon2id, scrypt or bcrypt",
			"Find what was protected this way and protect it again, or replace the keys",
		})
	return true
}
