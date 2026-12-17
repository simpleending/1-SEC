package aiengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"time"
)

type openRouterPurpose string

const (
	openRouterTriagePurpose       openRouterPurpose = "triage"
	openRouterDeepAnalysisPurpose openRouterPurpose = "deep_analysis"
	openRouterTriageSmokeModel                      = "nvidia/nemotron-3.5-lightning-20260807"
	openRouterOperatorBYOK                          = "operator_byok"

	openRouterBudgetName        = "openrouter-smoke-budget.v1"
	openRouterBudgetHeader      = "1SEC-OPENROUTER-SMOKE-BUDGET-V1\n"
	openRouterBudgetPayloadSize = sha256.Size + 4*8 + 2*4*8
	openRouterBudgetSize        = len(openRouterBudgetHeader) + openRouterBudgetPayloadSize + sha256.Size
)

type openRouterPurposePolicy struct {
	model                     string
	inputTokens, outputTokens int64
	timeout                   time.Duration
}

func (p openRouterPurpose) policy() (openRouterPurposePolicy, bool) {
	switch p {
	case openRouterTriagePurpose:
		return openRouterPurposePolicy{openRouterTriageSmokeModel, 768, 24, 3 * time.Second}, true
	case openRouterDeepAnalysisPurpose:
		return openRouterPurposePolicy{openRouterSmokeModel, openRouterSmokeInputTokens, openRouterSmokeOutputTokens, openRouterSmokeTimeout}, true
	default:
		return openRouterPurposePolicy{}, false
	}
}

type openRouterBudgetLane struct {
	MaxMicros, MaxAttempts           int64
	ReservedMicros, ReservedAttempts int64
}

// A fixed, pre-provisioned window shared by both smoke purposes in the same
// protected host root. No timer resets budgets or refunds a reservation.
type openRouterBudget struct {
	ID                     [sha256.Size]byte
	StartsUnix, EndsUnix   int64
	MaxMicros, MaxAttempts int64
	Triage, Deep           openRouterBudgetLane
}

func (b openRouterBudget) bytes() []byte {
	data := make([]byte, len(openRouterBudgetHeader)+openRouterBudgetPayloadSize)
	copy(data, openRouterBudgetHeader)
	if n, err := binary.Encode(data[len(openRouterBudgetHeader):], binary.BigEndian, b); err != nil || n != openRouterBudgetPayloadSize {
		return nil
	}
	hash := sha256.Sum256(data)
	return append(data, hash[:]...)
}

func decodeOpenRouterBudget(data []byte) (openRouterBudget, bool) {
	var b openRouterBudget
	if len(data) != openRouterBudgetSize || !bytes.HasPrefix(data, []byte(openRouterBudgetHeader)) {
		return b, false
	}
	end := len(data) - sha256.Size
	hash := sha256.Sum256(data[:end])
	if !bytes.Equal(hash[:], data[end:]) {
		return b, false // A torn or unknown budget never becomes a fresh window.
	}
	n, err := binary.Decode(data[len(openRouterBudgetHeader):end], binary.BigEndian, &b)
	return b, err == nil && n == openRouterBudgetPayloadSize && b.valid()
}

func (b openRouterBudget) valid() bool {
	if b.ID == [sha256.Size]byte{} || b.StartsUnix <= 0 || b.EndsUnix <= b.StartsUnix ||
		b.EndsUnix-b.StartsUnix > int64((24*time.Hour)/time.Second) || b.MaxMicros <= 0 ||
		b.MaxMicros > openRouterSmokeMaxChargeMicros || b.MaxAttempts <= 0 || b.MaxAttempts > 8 {
		return false
	}
	for _, l := range []openRouterBudgetLane{b.Triage, b.Deep} {
		if l.MaxMicros < 0 || l.MaxMicros > b.MaxMicros || l.MaxAttempts < 0 || l.MaxAttempts > b.MaxAttempts ||
			(l.MaxMicros == 0) != (l.MaxAttempts == 0) ||
			l.ReservedMicros < 0 || l.ReservedMicros > l.MaxMicros ||
			l.ReservedAttempts < 0 || l.ReservedAttempts > l.MaxAttempts ||
			(l.ReservedMicros == 0) != (l.ReservedAttempts == 0) {
			return false
		}
	}
	return b.Triage.ReservedMicros+b.Deep.ReservedMicros <= b.MaxMicros &&
		b.Triage.ReservedAttempts+b.Deep.ReservedAttempts <= b.MaxAttempts
}

func (b *openRouterBudget) reserve(a openRouterSmokeApproval, now time.Time) bool {
	if _, ok := a.reserveMicros(now); !ok {
		return false
	}
	start, end := time.Unix(b.StartsUnix, 0), time.Unix(b.EndsUnix, 0)
	if a.BudgetID != hex.EncodeToString(b.ID[:]) || a.ApprovedAt.Before(start) || a.ExpiresAt.After(end) {
		return false
	}
	lane := &b.Deep
	if a.Purpose == openRouterTriagePurpose {
		lane = &b.Triage
	}
	// Reserve the full independent key ceiling, not the estimate or later
	// receipt. Unknown outcomes (including lookup failures) never refund it.
	usedMicros := b.Triage.ReservedMicros + b.Deep.ReservedMicros
	usedAttempts := b.Triage.ReservedAttempts + b.Deep.ReservedAttempts
	if a.KeyCapMicros > b.MaxMicros-usedMicros || a.KeyCapMicros > lane.MaxMicros-lane.ReservedMicros ||
		usedAttempts >= b.MaxAttempts || lane.ReservedAttempts >= lane.MaxAttempts {
		return false
	}
	lane.ReservedMicros += a.KeyCapMicros
	lane.ReservedAttempts++
	return true
}

// Hold the host lock through the single bounded exchange. Missing state,
// competing work or a failed flush cannot reach the credential resolver.
func (s *openRouterSmoke) holdBudget(root *os.Root, a openRouterSmokeApproval) (func(), bool) {
	file, closeState, ok := lockOpenRouterState(root, openRouterBudgetName, int64(openRouterBudgetSize))
	if !ok {
		return nil, false
	}
	var data [openRouterBudgetSize]byte
	var persisted bool
	defer func() {
		if !persisted {
			closeState()
		}
	}()
	if n, err := file.ReadAt(data[:], 0); err != nil || n != len(data) {
		return nil, false
	}
	budget, ok := decodeOpenRouterBudget(data[:])
	if !ok || !budget.reserve(a, s.now()) {
		return nil, false
	}
	frame := budget.bytes()
	if n, err := file.WriteAt(frame, 0); err != nil || n != openRouterBudgetSize {
		return nil, false
	}
	if s.syncBudget != nil {
		persisted = s.syncBudget(file) == nil
	} else {
		persisted = file.Sync() == nil
	}
	if !persisted {
		return nil, false
	}
	return closeState, true
}
