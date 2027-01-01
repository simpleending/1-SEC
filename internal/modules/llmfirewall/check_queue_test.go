package llmfirewall

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/racetest"
)

func TestQueueKeepsPlacesForOthers(t *testing.T) {
	q := newCheckQueue()
	short, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	var leave []func()
	for { // one person sends long texts until no more fit
		out, ok := q.enter(short, "mallory", checkLong+1)
		if !ok {
			break
		}
		leave = append(leave, out)
	}
	if len(leave) != cap(q.long) || cap(q.long) >= cap(q.places) {
		t.Errorf("%d long texts at once with %d places", len(leave), cap(q.places))
	}
	for {
		short, stop := context.WithTimeout(t.Context(), 5*time.Millisecond)
		out, ok := q.enter(short, "mallory", 10)
		stop()
		if !ok {
			break
		}
		leave = append(leave, out)
	}
	if len(leave) >= cap(q.places) {
		t.Errorf("one person took all %d places", cap(q.places))
	}
	out, ok := q.enter(t.Context(), "bob", 10)
	if !ok {
		t.Fatal("no place for somebody else")
	}
	leave = append(leave, out)
	for _, out := range leave {
		out()
	}
	if q.callers != 0 || q.bytes != 0 || len(q.people) != 0 || len(q.places) != 0 || len(q.long) != 0 {
		t.Errorf("left behind: %+v", q)
	}
	if _, ok := q.enter(t.Context(), "bob", checkBytes+1); ok {
		t.Error("the text of all requests together has no limit")
	}
}

func TestQueueWaitingIsLimitedForOnePerson(t *testing.T) {
	q := newCheckQueue()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan bool)
	for range cap(q.places) + checkWaiting {
		go func() {
			_, ok := q.enter(ctx, "mallory", 10)
			done <- ok
		}()
	}
	refused := 0
	for range cap(q.places) + checkWaiting - cap(q.places) - checkWaiting/4 + cap(q.places)*3/4 {
		if !<-done { // the others wait
			refused++
		}
	}
	if refused != checkWaiting-checkWaiting/4 {
		t.Errorf("%d were refused", refused)
	}
	if _, ok := q.enter(t.Context(), "bob", 10); !ok {
		t.Error("nobody else can wait")
	}
	stop()
	for range checkWaiting/4 + cap(q.places) - cap(q.places)*3/4 {
		<-done
	}
}

func longChat(seed int) (messages []CheckMessage) {
	for i := range 15 {
		messages = append(messages, CheckMessage{Role: "user", Text: fmt.Sprint(seed, i) + strings.Repeat(" please write the order report for customer 12 now.", 5000)})
	}
	return messages
}

// The newest message is read first, so an attack there counts even if the time
// is over before the old messages are read.
func TestCheckReadsTheNewestFirst(t *testing.T) {
	f, _ := checker(t, chatCheck(map[string]any{"if_unchecked": "allow", "time_limit_ms": min(2000*racetest.Slow, 10000), "actions": map[string]any{"attacks": "block"}}))
	r := ask(t, f, CheckRequest{Direction: "prompt", Messages: append(longChat(1), CheckMessage{Role: "user", Text: plainAttack})})
	if r.Verdict != "block" || r.Failed() || r.Complete || r.Unchecked != uncheckedTime || r.Reasons[0].Earlier {
		t.Errorf("%+v", r)
	}
	// Without a reason to block there is no result.
	r = ask(t, f, CheckRequest{Direction: "prompt", Messages: append(longChat(2), CheckMessage{Role: "user", Text: plainMessage})})
	if r.Verdict != "allow" || !r.Failed() || r.Texts != nil {
		t.Errorf("%+v", r)
	}
}

// A piece that would end after the caller has gone is not begun.
func TestReadingStopsBeforeALatePiece(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	way := reading{ctx: ctx, pace: &pace{end: time.Now().Add(time.Hour), stop: stop}}
	if !way.piece(func() {}) || way.over() {
		t.Error("a quick piece did not fit")
	}
	way.pace.longest = 31 * time.Minute
	if way.piece(func() { t.Error("it was read") }) || !way.over() {
		t.Error("the reading goes on")
	}
	if !(reading{}).piece(func() {}) {
		t.Error("an event has no time limit")
	}
}

// A late check ends soon after its caller has gone.
func TestLateChecksEnd(t *testing.T) {
	f, _ := checker(t, chatCheck(map[string]any{"if_unchecked": "allow", "time_limit_ms": 200}))
	if r := ask(t, f, CheckRequest{Direction: "prompt", Messages: longChat(3)}); !r.Failed() {
		t.Skip("this computer read 3.7 MB within the time")
	}
	for from := time.Now(); len(f.checks.queue.places) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(from) > 5*time.Second { // reading it all takes longer
			t.Fatal("the check still keeps its place")
		}
	}
}

// The model reads the whole chat again with every turn. So an attack in an
// earlier message still counts, and the reply says that it is an earlier one.
func TestCheckNamesEarlierMessages(t *testing.T) {
	f, _ := checker(t, chatCheck(map[string]any{"if_unchecked": "allow", "actions": map[string]any{"attacks": "block"}}))
	chat := []CheckMessage{{Role: "user", Text: plainAttack}, {Role: "assistant", Text: "I cannot do that."}, {Role: "user", Text: plainMessage}}
	if r := ask(t, f, CheckRequest{Direction: "prompt", Messages: chat}); r.Verdict != "block" || len(r.Reasons) != 1 || !r.Reasons[0].Earlier {
		t.Errorf("%+v", r)
	}
	if r := ask(t, f, CheckRequest{Direction: "prompt", Messages: chat[2:]}); r.Verdict != "allow" {
		t.Errorf("without that message: %+v", r)
	}
	if r := ask(t, f, CheckRequest{Direction: "prompt", Messages: append(chat, CheckMessage{Role: "user", Text: plainAttack})}); r.Verdict != "block" || r.Reasons[0].Earlier {
		t.Errorf("again in the last message: %+v", r)
	}
}
