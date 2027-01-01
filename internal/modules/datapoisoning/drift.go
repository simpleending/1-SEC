package datapoisoning

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxNames       = 10_000 // datasets and websites that are remembered
	maxModels      = 1_000
	learnFor       = 24 * time.Hour // a whole day, so that a quiet night is part of what is normal
	comparedFor    = time.Hour
	minPredictions = 500
	maxClasses     = 50
)

// remember makes a cache that counts the names it had to forget.
func remember[T any](limit int, forgotten *atomic.Int64) *lru.Cache[string, T] {
	c, _ := lru.NewWithEvict(limit, func(string, T) { forgotten.Add(1) })
	return c
}

// TrackedNames shows how much of the memory for names is used.
type TrackedNames struct {
	Datasets  int   `json:"datasets"`
	Websites  int   `json:"websites"`
	Models    int   `json:"models"`
	Forgotten int64 `json:"forgotten"` // pushed out by newer names; they start again as new
}

func (g *Guard) trackedNames() TrackedNames {
	return TrackedNames{g.dataTracker.datasets.Len(), g.webContentTracker.domains.Len(), g.driftMonitor.models.Len(),
		g.dataTracker.forgotten.Load() + g.webContentTracker.forgotten.Load() + g.driftMonitor.forgotten.Load()}
}

// ModelOutputStats counts what the check of running models did.
type ModelOutputStats struct {
	Learning         int   `json:"learning"` // models whose first day is not complete
	PeriodsCompared  int64 `json:"periods_compared"`
	PeriodsDifferent int64 `json:"periods_different"`
	OutOfRange       int64 `json:"confidence_out_of_range"` // not from 0 to 1, so not used
}

type modelOutputCounts struct{ compared, different, outOfRange atomic.Int64 }

// ModelDriftMonitor remembers what each model answers.
type ModelDriftMonitor struct {
	mu        sync.RWMutex
	models    *lru.Cache[string, *modelStats]
	forgotten atomic.Int64
	counts    modelOutputCounts
}

func NewModelDriftMonitor() *ModelDriftMonitor {
	dm := &ModelDriftMonitor{}
	dm.models = remember[*modelStats](maxModels, &dm.forgotten)
	return dm
}

func (dm *ModelDriftMonitor) stats() ModelOutputStats {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	s := ModelOutputStats{PeriodsCompared: dm.counts.compared.Load(), PeriodsDifferent: dm.counts.different.Load(), OutOfRange: dm.counts.outOfRange.Load()}
	for _, m := range dm.models.Values() {
		if m.normal == nil {
			s.Learning++
		}
	}
	return s
}

// period holds the answers of one model during some time.
type period struct {
	start    time.Time
	scored   int // answers with a confidence
	sum      float64
	buckets  [10]int
	classed  int // answers with a class
	classes  map[string]int
	tooMany  bool // more than maxClasses, so these are no classes
	warnings int
}

func (p *period) add(confidence float64, class string) {
	if confidence >= 0 {
		p.scored++
		p.sum += confidence
		p.buckets[bucketOf(confidence)]++
	}
	if class == "" || p.tooMany {
		return
	}
	if p.classes == nil {
		p.classes = map[string]int{}
	}
	p.classes[class]++
	p.classed++
	if len(p.classes) > maxClasses {
		p.tooMany, p.classes = true, nil
	}
}

func (p *period) complete(now time.Time, length time.Duration) bool {
	return now.Sub(p.start) >= length && max(p.scored, p.classed) >= minPredictions
}

// distance is how far the confidence values moved on average. Unlike a compare
// of single buckets, it stays small when 0.89 becomes 0.91.
func distance(a, b *period) (moved float64) {
	sumA, sumB := 0, 0
	for i := range a.buckets {
		sumA, sumB = sumA+a.buckets[i], sumB+b.buckets[i]
		moved += math.Abs(float64(sumA)/float64(a.scored)-float64(sumB)/float64(b.scored)) / 10
	}
	return moved
}

func bucketOf(confidence float64) int { return min(max(int(confidence*10), 0), 9) }

// changedFrom tells how the answers differ from the normal ones, or gives "".
// With minPredictions in both periods, chance alone does not reach the limits.
func (p *period) changedFrom(normal *period) string {
	if p.scored >= minPredictions && normal.scored >= minPredictions {
		before, now := normal.sum/float64(normal.scored), p.sum/float64(p.scored)
		if math.Abs(now-before) > 0.15 || distance(normal, p) > 0.15 {
			return fmt.Sprintf("its confidence is spread differently (average %.2f before, %.2f now)", before, now)
		}
	}
	if p.classed < minPredictions || normal.classed < minPredictions || p.tooMany || normal.tooMany {
		return ""
	}
	names := maps.Clone(normal.classes)
	maps.Copy(names, p.classes)
	text, most := "", 0.0
	for _, name := range slices.Sorted(maps.Keys(names)) {
		before := float64(normal.classes[name]) / float64(normal.classed)
		now := float64(p.classes[name]) / float64(p.classed)
		change := math.Abs(now - before)
		// A rare class matters too: fraud that goes from 4 % to none.
		rare := max(before, now) >= 0.03 && min(before, now) < max(before, now)/5
		if (change >= 0.15 || rare) && change > most {
			most = change
			text = fmt.Sprintf("the class %q went from %.1f%% to %.1f%% of its answers", core.PlainText(name, 60), before*100, now*100)
		}
	}
	return text
}

// Watch adds one answer. A confidence below 0 means that there was none. It
// gives a text when the model has answered differently for two periods in a row.
// Then it learns for a day again, so that one change is reported once.
func (dm *ModelDriftMonitor) Watch(modelID string, confidence float64, class string) string {
	dm.mu.Lock()
	defer dm.mu.Unlock()
	now := time.Now()
	m := dm.model(modelID, now)
	if confidence > 1 {
		dm.counts.outOfRange.Add(1)
		confidence = -1
	}
	if confidence < 0 && class == "" {
		return ""
	}
	if m.current == nil {
		m.current = &period{start: now}
	}
	p := m.current
	p.add(confidence, class)
	if m.normal == nil {
		if p.complete(now, learnFor) {
			m.normal, m.current = p, nil
		}
		return ""
	}
	if !p.complete(now, comparedFor) {
		return ""
	}
	m.current = nil
	dm.counts.compared.Add(1)
	change := p.changedFrom(m.normal)
	if change == "" {
		m.normal.warnings = 0
		return ""
	}
	dm.counts.different.Add(1)
	if m.normal.warnings++; m.normal.warnings < 2 {
		return ""
	}
	m.normal = nil
	return change
}

func (dm *ModelDriftMonitor) model(modelID string, now time.Time) *modelStats {
	m, ok := dm.models.Get(modelID)
	if !ok {
		m = &modelStats{windowStart: now}
		dm.models.Add(modelID, m)
	}
	return m
}

// predictedClass reads the answer of a model that sorts things into classes.
func predictedClass(event *core.SecurityEvent) string {
	for _, key := range []string{"predicted_class", "predicted_label", "label", "prediction"} {
		if class := getStringDetail(event, key); class != "" {
			return truncate(class, 100)
		}
	}
	return ""
}

// reportedConfidence gives -1 if the event has none.
func reportedConfidence(event *core.SecurityEvent) float64 {
	if getStringDetail(event, "confidence") == "" {
		return -1
	}
	return getFloatDetail(event, "confidence")
}
