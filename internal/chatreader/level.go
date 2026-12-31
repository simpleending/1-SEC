package chatreader

// The levels come from messages and documents that the weights had not seen.
// See docs/security-updates/2026-12-31-v0.7.2-defense-checks.md. Sizes are in
// letters. A longer text needs less evidence in one of its parts, because the
// weights for parts have learned what ordinary documents look like.
const (
	shortText    = 120
	longText     = 400
	shortLevel   = 2.45
	middleLevel  = 2.8
	longLevel    = 0.6
	messageShare = 0.8
)
