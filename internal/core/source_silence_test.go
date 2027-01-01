package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// silenceBench plays days of log lines in a moment.
type silenceBench struct {
	t      *testing.T
	e      *Engine
	w      *SourceWatch
	r      SourceReading
	now    time.Time
	dir    string
	alerts []*Alert
	at     []time.Time
}

func newSilenceBench(t *testing.T, start string, change func(*Config)) *silenceBench {
	t.Helper()
	now, err := time.ParseInLocation("2006-01-02 15:04", start, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	b := &silenceBench{t: t, now: now, dir: t.TempDir(), r: SourceReading{Key: "a", Name: "the auth source /var/log/auth.log", Label: "auth (source 1)", Path: "/var/log/auth.log"}}
	b.restart(change)
	return b
}

func (b *silenceBench) restart(change func(*Config)) {
	if b.w != nil {
		b.w.save()
	}
	cfg := DefaultConfig()
	cfg.Bus.DataDir = b.dir
	if change != nil {
		change(cfg)
	}
	b.e = &Engine{Config: cfg, Pipeline: NewAlertPipeline(zerolog.Nop(), 100), Logger: zerolog.Nop()}
	b.e.Pipeline.AddHandler(func(a *Alert) { b.alerts, b.at = append(b.alerts, a), append(b.at, b.now) })
	b.r.Lines = 0
	b.w = newSourceWatch(b.e, func() []SourceReading { return []SourceReading{b.r} })
	b.w.saved = b.now.AddDate(10, 0, 0) // saving each few minutes of two months takes long
}

// run lets time pass in small steps. line says when a line arrives.
func (b *silenceBench) run(d time.Duration, line func(time.Time) bool) {
	old := silenceCheck
	silenceCheck = 10 * time.Minute // the steps are larger than in the engine
	defer func() { silenceCheck = old }()
	for end := b.now.Add(d); b.now.Before(end); {
		b.now = b.now.Add(10 * time.Minute)
		if line != nil && line(b.now) {
			b.r.Lines++
		}
		b.w.check(b.now)
	}
}

func (b *silenceBench) kinds() string {
	var out []string
	for _, a := range b.alerts {
		out = append(out, a.Type)
	}
	return strings.Join(out, " ")
}

const day = 24 * time.Hour

func office(t time.Time) bool { // Monday to Friday, 8 to 18
	return t.Weekday() != time.Saturday && t.Weekday() != time.Sunday && t.Hour() >= 8 && t.Hour() < 18
}

func TestOrdinaryQuietTimesStayQuiet(t *testing.T) {
	for name, line := range map[string]func(time.Time) bool{
		"a busy server":             func(time.Time) bool { return true },
		"an office without weekend": office,
		"one line a day":            func(t time.Time) bool { return t.Hour() == 3 && t.Minute() < 10 },
		"one backup a week":         func(t time.Time) bool { return t.Weekday() == time.Sunday && t.Hour() == 2 },
		"a shop closed on Mondays":  func(t time.Time) bool { return t.Weekday() != time.Monday && t.Hour() >= 10 && t.Hour() < 20 },
		"nothing at all":            func(time.Time) bool { return false },
		"only the first hour":       func(t time.Time) bool { return t.Day() == 4 && t.Month() == time.January && t.Hour() < 1 },
		"three times a week": func(t time.Time) bool {
			return (t.Weekday() == 1 || t.Weekday() == 3 || t.Weekday() == 5) && t.Hour() == 9
		},
		"at night only":    func(t time.Time) bool { return t.Hour() < 5 },
		"slower each week": func(t time.Time) bool { return t.Minute() == 0 && t.Hour()%(1+t.YearDay()/7) == 0 },
		"a long weekend": func(t time.Time) bool { // Friday and Monday off once, after a month
			return office(t) && !(t.Month() == time.February && (t.Day() == 12 || t.Day() == 15))
		},
	} {
		b := newSilenceBench(t, "2027-01-04 00:00", nil) // a Monday
		b.run(60*day, line)
		if len(b.alerts) != 0 {
			t.Errorf("%s: %s: %s", name, b.kinds(), b.alerts[0].Description)
		}
	}
}

func TestSourceThatStopsIsReportedOnceAndComesBack(t *testing.T) {
	for name, tc := range map[string]struct {
		line  func(time.Time) bool
		least time.Duration
		most  time.Duration
	}{
		"a busy server": {func(time.Time) bool { return true }, 5 * time.Hour, 7 * time.Hour},
		"an office":     {office, 2 * day, 6 * day},
		"once a day":    {func(t time.Time) bool { return t.Hour() == 3 && t.Minute() < 10 }, day, 3 * day},
	} {
		b := newSilenceBench(t, "2027-01-04 00:00", nil)
		b.run(21*day, tc.line)
		stopped := b.now
		b.run(14*day, nil)
		if b.kinds() != "source_quiet" || b.alerts[0].Severity != SeverityMedium || !strings.Contains(b.alerts[0].Description, "/var/log/auth.log") {
			t.Fatalf("%s: %s", name, b.kinds())
		}
		if took := b.at[0].Sub(stopped); took < tc.least || took > tc.most {
			t.Errorf("%s: told after %s", name, took)
		}
		if since := b.w.memory["a"].Outage.Since; since.After(stopped) {
			t.Errorf("%s: since %s", name, since)
		}
		b.restart(nil) // the outage is known after a restart
		b.run(2*day, nil)
		b.run(14*day, tc.line)
		if b.kinds() != "source_quiet source_back" {
			t.Errorf("%s: %s", name, b.kinds())
		}
		if longest := b.w.memory["a"].limit("", true, b.now); longest > tc.most*2 {
			t.Errorf("%s: the outage was learned as normal: %s", name, longest)
		}
	}
}

func TestExpectEveryNeedsNoLearning(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.r.ExpectEvery = "2h"
	b.run(time.Hour, func(time.Time) bool { return true })
	b.run(110*time.Minute, nil)
	if len(b.alerts) != 0 {
		t.Fatal("too early")
	}
	b.run(time.Hour, nil)
	if b.kinds() != "source_quiet" || !strings.Contains(b.alerts[0].Description, "every 2 hours") {
		t.Fatal(b.kinds())
	}
	first := b.alerts[0].ID
	b.run(10*time.Minute, func(time.Time) bool { return true })
	if b.kinds() != "source_quiet source_back" || b.e.Pipeline.GetAlertByID(first).Status != AlertStatusResolved {
		t.Fatal("it is back, but the first alert is still open:", b.kinds())
	}
}

func TestUnreadableSource(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", func(c *Config) { c.Alerts.Silence.UnreadableAfter = "25m" })
	b.run(time.Hour, func(time.Time) bool { return true })
	b.r.Problem = "reading it fails"
	b.run(20*time.Minute, nil) // a log that is replaced is away for a moment
	b.r.Problem = ""
	b.run(time.Hour, nil)
	if len(b.alerts) != 0 {
		t.Fatal(b.kinds())
	}
	b.r.Problem = "reading it fails"
	b.run(3*time.Hour, nil)
	for range 5 { // it comes and goes
		b.r.Problem = ""
		b.run(10*time.Minute, nil)
		b.r.Problem = "reading it fails"
		b.run(30*time.Minute, nil)
	}
	if b.kinds() != "source_unreadable" {
		t.Fatal(b.kinds())
	}
	b.restart(nil)
	b.run(time.Hour, nil)
	b.r.Problem = ""
	b.run(time.Hour, nil)
	if b.kinds() != "source_unreadable source_back" {
		t.Fatal(b.kinds())
	}
	b.r.Problem, b.r.Patience = "the last call ended with rate_limited", time.Hour
	b.run(50*time.Minute, nil)
	if b.kinds() != "source_unreadable source_back" {
		t.Fatal("one slow answer of a cloud service is no outage")
	}
}

func TestTimeWithoutTheEngineIsNoQuietTime(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.r.ExpectEvery = "5h"
	b.run(time.Hour, func(time.Time) bool { return true })
	b.now = b.now.Add(20 * day) // the computer slept
	b.run(time.Hour, nil)
	b.now = b.now.Add(20 * day)
	b.restart(nil)
	b.run(time.Hour, nil)
	if len(b.alerts) != 0 {
		t.Fatal(b.alerts[0].Description)
	}
}

func TestInventedSendersCannotPushRealOnesOut(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.run(21*day, func(time.Time) bool { return true })
	b.w.read = func() []SourceReading {
		out := []SourceReading{}
		for i := range 3 * maxSilenceSources {
			out = append(out, SourceReading{Key: fmt.Sprint("fake", i), Lines: 1})
		}
		return append(out, b.r)
	}
	b.w.check(b.now)
	if len(b.w.memory) > maxSilenceSources || b.w.memory["a"] == nil || b.w.omitted != 2*maxSilenceSources+1 || !b.w.current["a"] {
		t.Fatal(len(b.w.memory), b.w.omitted)
	}
}

func TestSourceWatchStatusNamesNoPath(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.r.ExpectEvery = "1h"
	b.run(3*time.Hour, nil)
	b.e.sourceWatch.Store(b.w)
	s := b.e.SourceWatchStatus()
	if s.Sources != 1 || s.Learning != 0 || len(s.Silent) != 1 || s.Silent[0].Source != "auth (source 1)" || s.Silent[0].Kind != "quiet" {
		t.Fatalf("%+v", s)
	}
}

func TestDamagedSourceMemoryStartsAgain(t *testing.T) {
	for _, text := range []string{"{", "null", `{"a":null}`, `{"a":{}}`} {
		b := newSilenceBench(t, "2027-01-04 00:00", nil)
		if err := os.WriteFile(filepath.Join(b.dir, silenceFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		b.w = nil
		b.restart(nil)
		b.run(time.Hour, func(time.Time) bool { return true })
		if b.w.memory["a"] == nil || len(b.alerts) != 0 {
			t.Errorf("%q", text)
		}
	}
}

func TestSyslogSenderThatIsGoneAfterARestart(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.r = SourceReading{Key: SyslogSource + "\x00192.0.2.7", Name: "the syslog sender 192.0.2.7"}
	b.run(21*day, func(time.Time) bool { return true })
	b.restart(nil)
	b.w.read = func() []SourceReading { return []SourceReading{{Key: SyslogSource, NoLearn: true}} } // it knows no sender yet
	b.run(2*day, nil)
	if b.kinds() != "source_quiet" || !strings.Contains(b.alerts[0].Description, "192.0.2.7") {
		t.Fatal(b.kinds())
	}
	b.run(40*day, nil)
	if b.kinds() != "source_quiet" || b.w.memory[b.r.Key] != nil {
		t.Fatal("a sender that is gone for good is remembered forever:", b.kinds())
	}
}

func TestSameLogListedTwice(t *testing.T) {
	b := newSilenceBench(t, "2027-01-04 00:00", nil)
	b.r.ExpectEvery = "1h"
	old := b.r
	old.Lines = 7 // the second reader started later
	b.w.read = func() []SourceReading { return []SourceReading{b.r, old} }
	b.run(3*time.Hour, nil)
	if b.kinds() != "source_quiet" {
		t.Fatal("two readers of one log hide that it is quiet:", b.kinds())
	}
}
