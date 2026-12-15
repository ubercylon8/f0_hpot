// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeEvent is one event of the fake log: its rendering, or a size the
// render asks for, or an error.
type fakeEvent struct {
	xml       []uint16
	needBytes uint32 // > 0: render answers errShort with this size
	renderErr error
}

// fakeLog is an eventLog in memory. Record ids are 1, 2, ... in the order
// events are added; a handle names its record.
type fakeLog struct {
	t           *testing.T
	pending     []evtHandle // in the log, not yet returned by next
	events      map[evtHandle]fakeEvent
	open        map[evtHandle]bool
	added       int
	bookmark    evtHandle // the record the bookmark names
	bookmarkPad int       // extra units in the rendered bookmark
	ops         []string
	perNext     int // most events one next returns (0: all it can)
	nextErr     error
	nextErrs    []error // the answer of each next in turn (nil: as usual), before nextErr
	lastDrained bool    // the last pending events come with errDrained
	withEvents  error   // next returns what it takes with this error
	ended       int     // end calls
	onWait      func(waits int)
	waits       int
}

func newFakeLog(t *testing.T) *fakeLog {
	return &fakeLog{t: t, events: map[evtHandle]fakeEvent{}, open: map[evtHandle]bool{}}
}

func (l *fakeLog) add(e fakeEvent) {
	l.added++
	h := evtHandle(l.added)
	l.events[h] = e
	l.pending = append(l.pending, h)
}

func (l *fakeLog) addXML(s string) { l.add(fakeEvent{xml: append(utf16.Encode([]rune(s)), 0)}) }

func (l *fakeLog) wait() error {
	l.waits++
	if l.waits > 1000 {
		// A run that does not end would grow ops without bound.
		l.t.Fatalf("wait called %d times: the run does not end", l.waits)
	}
	l.ops = append(l.ops, "wait")
	if l.onWait != nil {
		l.onWait(l.waits)
	}
	return nil
}

func (l *fakeLog) next(events []evtHandle) (int, error) {
	if len(l.nextErrs) > 0 {
		err := l.nextErrs[0]
		l.nextErrs = l.nextErrs[1:]
		if err != nil {
			return 0, err
		}
	}
	if l.nextErr != nil {
		return 0, l.nextErr
	}
	if len(l.pending) == 0 {
		return 0, errDrained
	}
	n := min(len(events), len(l.pending))
	if l.perNext > 0 {
		n = min(n, l.perNext)
	}
	for i := 0; i < n; i++ {
		events[i] = l.pending[i]
		l.open[l.pending[i]] = true
	}
	l.pending = l.pending[n:]
	if l.withEvents != nil {
		return n, l.withEvents
	}
	if l.lastDrained && len(l.pending) == 0 {
		return n, errDrained
	}
	return n, nil
}

func (l *fakeLog) reset() error {
	l.ops = append(l.ops, "reset")
	return nil
}

func (l *fakeLog) render(h evtHandle, buf []uint16) (uint32, error) {
	if !l.open[h] {
		l.t.Errorf("render of handle %d, not open", h)
	}
	e := l.events[h]
	switch {
	case e.renderErr != nil:
		return 0, e.renderErr
	case e.needBytes > 0:
		return e.needBytes, errShort
	case len(e.xml) > len(buf):
		return uint32(2 * len(e.xml)), errShort
	}
	copy(buf, e.xml)
	return uint32(2 * len(e.xml)), nil
}

func (l *fakeLog) bookmarkXML() []uint16 {
	s := fmt.Sprintf("<BookmarkList><Bookmark RecordId='%d'/>%s</BookmarkList>", l.bookmark, strings.Repeat(" ", l.bookmarkPad))
	return append(utf16.Encode([]rune(s)), 0)
}

func (l *fakeLog) renderBookmark(buf []uint16) (uint32, error) {
	x := l.bookmarkXML()
	if len(x) > len(buf) {
		return uint32(2 * len(x)), errShort
	}
	copy(buf, x)
	return uint32(2 * len(x)), nil
}

func (l *fakeLog) update(h evtHandle) error {
	if !l.open[h] {
		l.t.Errorf("update to handle %d, not open", h)
	}
	if h <= l.bookmark {
		l.t.Errorf("bookmark moved back from %d to %d", l.bookmark, h)
	}
	l.bookmark = h
	l.ops = append(l.ops, "update "+strconv.Itoa(int(h)))
	return nil
}

func (l *fakeLog) close(h evtHandle) {
	if !l.open[h] {
		l.t.Errorf("close of handle %d, not open", h)
	}
	delete(l.open, h)
	l.ops = append(l.ops, "close "+strconv.Itoa(int(h)))
}

func (l *fakeLog) end() {
	l.ended++
	l.ops = append(l.ops, "end")
}

// leftOpen fails the test for any handle next returned and nothing closed.
func (l *fakeLog) leftOpen() {
	l.t.Helper()
	if len(l.open) > 0 {
		l.t.Errorf("handles left open: %v", l.open)
	}
}

// harness runs a reader over a fake log with a fake clock, recording what
// it hands on.
type harness struct {
	log     *fakeLog
	clock   time.Time
	handled []string
	saves   []string
	saveAt  []time.Time
	skipped []int
	r       *reader
}

func newHarness(t *testing.T, log *fakeLog) *harness {
	h := &harness{log: log, clock: time.Unix(1_700_000_000, 0)}
	o := Options{
		Save: func(b string) {
			h.saves = append(h.saves, b)
			h.saveAt = append(h.saveAt, h.clock)
			log.ops = append(log.ops, "save "+strconv.Itoa(int(log.bookmark)))
		},
		Skipped: func(n int) {
			h.skipped = append(h.skipped, n)
			log.ops = append(log.ops, "skipped "+strconv.Itoa(n))
		},
	}
	h.r = newReader(log, o, func(b []byte) {
		h.handled = append(h.handled, string(b))
		log.ops = append(log.ops, "handle")
	})
	h.r.now = func() time.Time { return h.clock }
	return h
}

func savedRecord(t *testing.T, b string) int {
	t.Helper()
	_, rest, ok := strings.Cut(b, "RecordId='")
	n, _, ok2 := strings.Cut(rest, "'")
	id, err := strconv.Atoi(n)
	if !ok || !ok2 || err != nil {
		t.Fatalf("not a fake bookmark: %q", b)
	}
	return id
}

func event(n int) string {
	return fmt.Sprintf("<Event><System><EventRecordID>%d</EventRecordID></System></Event>", n)
}

func TestReaderHandsOnEachEventInOrderThenMovesTheBookmark(t *testing.T) {
	log := newFakeLog(t)
	for i := 1; i <= 20; i++ {
		log.addXML(event(i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	log.onWait = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	h := newHarness(t, log)
	if err := h.r.run(ctx); err != nil {
		t.Fatal(err)
	}
	log.leftOpen()
	if len(h.handled) != 20 {
		t.Fatalf("%d events handled, want 20", len(h.handled))
	}
	for i, x := range h.handled {
		if x != event(i+1) {
			t.Errorf("event %d handled as %q", i+1, x)
		}
	}
	// Each event: handled, then the bookmark moved to it, then closed.
	var want []string
	for i := 1; i <= 20; i++ {
		want = append(want, "handle", "update "+strconv.Itoa(i), "close "+strconv.Itoa(i))
		if i == 16 {
			want = append(want, "save 16") // the first batch: the first Save comes at once
		}
	}
	// The rest is saved a second later, or (here) when ctx is done.
	want = append(want, "reset", "wait", "save 20")
	want = append([]string{"wait"}, want...)
	if !slices.Equal(log.ops, want) {
		t.Errorf("ops:\n got %q\nwant %q", log.ops, want)
	}
	if len(h.saves) != 2 || savedRecord(t, h.saves[1]) != 20 {
		t.Errorf("saves %q, want the last naming record 20", h.saves)
	}
}

func TestReaderDeliversUTF8WithoutProlog(t *testing.T) {
	log := newFakeLog(t)
	log.add(fakeEvent{xml: append(append([]uint16{0xFEFF}, utf16.Encode([]rune("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Event>é\U0001F600"))...),
		0xD800, '<', '/', 'E', 'v', 'e', 'n', 't', '>', 0, 0, 0)})
	ctx, cancel := context.WithCancel(context.Background())
	log.onWait = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	h := newHarness(t, log)
	if err := h.r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := "<Event>é\U0001F600�</Event>"; len(h.handled) != 1 || h.handled[0] != want {
		t.Errorf("handled %q, want %q", h.handled, want)
	}
}

func TestReaderSavesAtMostOnceASecondAndNeverWhenNothingMoved(t *testing.T) {
	t.Run("events every 300 ms", func(t *testing.T) {
		log := newFakeLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		h := newHarness(t, log)
		log.onWait = func(n int) {
			h.clock = h.clock.Add(300 * time.Millisecond)
			if n > 20 {
				cancel()
				return
			}
			log.addXML(event(n))
		}
		if err := h.r.run(ctx); err != nil {
			t.Fatal(err)
		}
		log.leftOpen()
		if len(h.saves) < 3 {
			t.Fatalf("saves %q: want several", h.saves)
		}
		for i := 1; i < len(h.saveAt)-1; i++ {
			if d := h.saveAt[i].Sub(h.saveAt[i-1]); d < time.Second {
				t.Errorf("save %d came %v after the one before", i, d)
			}
		}
		if got := savedRecord(t, h.saves[len(h.saves)-1]); got != 20 {
			t.Errorf("the last save names record %d, want 20", got)
		}
	})
	t.Run("nothing", func(t *testing.T) {
		log := newFakeLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		h := newHarness(t, log)
		log.onWait = func(n int) {
			h.clock = h.clock.Add(time.Second)
			if n == 5 {
				cancel()
			}
		}
		if err := h.r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(h.saves) != 0 || len(h.skipped) != 0 {
			t.Errorf("saves %q, skipped %v with no event", h.saves, h.skipped)
		}
	})
	t.Run("nothing since the last", func(t *testing.T) {
		log := newFakeLog(t)
		log.addXML(event(1))
		ctx, cancel := context.WithCancel(context.Background())
		h := newHarness(t, log)
		log.onWait = func(n int) {
			h.clock = h.clock.Add(time.Second)
			if n == 5 {
				cancel()
			}
		}
		if err := h.r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(h.saves) != 1 {
			t.Errorf("saves %q, want exactly one", h.saves)
		}
	})
}

func TestReaderSkipsWhatIsOverTheCap(t *testing.T) {
	log := newFakeLog(t)
	atCap := "<Event>" + strings.Repeat("a", MaxEventXML-len("<Event></Event>")) + "</Event>"
	overByOne := "<Event>" + strings.Repeat("a", MaxEventXML-len("<Event></Event>")+1) + "</Event>"
	// Fewer UTF-16 code units than the cap, more UTF-8 bytes.
	wide := "<Event>" + strings.Repeat("é", MaxEventXML/2) + "</Event>"
	log.addXML(event(1))
	log.add(fakeEvent{needBytes: 1 << 30}) // the API asks for a gigabyte
	log.addXML(atCap)
	log.addXML(overByOne)
	log.addXML(wide)
	log.add(fakeEvent{xml: append(utf16.Encode([]rune(strings.Repeat("a", eventUnits+10))), 0)})
	log.addXML(event(7))
	ctx, cancel := context.WithCancel(context.Background())
	log.onWait = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	h := newHarness(t, log)
	if err := h.r.run(ctx); err != nil {
		t.Fatal(err)
	}
	log.leftOpen()
	if len(h.handled) != 3 || h.handled[0] != event(1) || h.handled[1] != atCap || h.handled[2] != event(7) {
		t.Errorf("handled %d events, want event 1, the one at the cap, event 7", len(h.handled))
	}
	total := 0
	for _, n := range h.skipped {
		total += n
	}
	if total != 4 {
		t.Errorf("skipped %v, want 4 in all", h.skipped)
	}
	for i := 1; i <= 7; i++ {
		if !slices.Contains(log.ops, "update "+strconv.Itoa(i)) {
			t.Errorf("the bookmark did not move past event %d", i)
		}
	}
	if got := savedRecord(t, h.saves[len(h.saves)-1]); got != 7 {
		t.Errorf("the last save names record %d, want 7", got)
	}
	if cap(h.r.buf) != eventUnits {
		t.Errorf("the render buffer grew to %d units", cap(h.r.buf))
	}
}

func TestReaderClosesEveryHandle(t *testing.T) {
	t.Run("a panic in handle", func(t *testing.T) {
		log := newFakeLog(t)
		for i := 1; i <= 5; i++ {
			log.addXML(event(i))
		}
		h := newHarness(t, log)
		calls := 0
		h.r.handle = func([]byte) {
			if calls++; calls == 3 {
				panic("handler")
			}
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Error("the panic did not come through")
				}
			}()
			_ = h.r.run(context.Background())
		}()
		log.leftOpen()
		if log.bookmark != 2 {
			t.Errorf("bookmark at %d after a panic handling event 3, want 2", log.bookmark)
		}
	})
	t.Run("ctx done in the middle of a batch", func(t *testing.T) {
		log := newFakeLog(t)
		for i := 1; i <= 5; i++ {
			log.addXML(event(i))
		}
		ctx, cancel := context.WithCancel(context.Background())
		h := newHarness(t, log)
		calls := 0
		h.r.handle = func([]byte) {
			if calls++; calls == 2 {
				cancel()
			}
		}
		if err := h.r.run(ctx); err != nil {
			t.Fatal(err)
		}
		log.leftOpen()
		if calls != 2 || log.bookmark != 2 {
			t.Errorf("%d handled, bookmark at %d: want 2 and 2", calls, log.bookmark)
		}
		if len(h.saves) == 0 || savedRecord(t, h.saves[len(h.saves)-1]) != 2 {
			t.Errorf("saves %q: want the last naming record 2", h.saves)
		}
	})
}

func TestReaderFailsAndSavesWhatMoved(t *testing.T) {
	t.Run("next", func(t *testing.T) {
		log := newFakeLog(t)
		log.addXML(event(1))
		log.addXML(event(2))
		h := newHarness(t, log)
		boom := errors.New("next failed")
		log.onWait = func(n int) {
			h.clock = h.clock.Add(100 * time.Millisecond)
			if n == 2 {
				log.addXML(event(3))
				log.nextErr = boom
			}
		}
		h.r.handle = func([]byte) {}
		log.perNext = 1
		if err := h.r.run(context.Background()); !errors.Is(err, boom) {
			t.Fatalf("run: %v, want %v", err, boom)
		}
		log.leftOpen()
		if got := savedRecord(t, h.saves[len(h.saves)-1]); got != 2 {
			t.Errorf("the last save names record %d, want 2", got)
		}
	})
	t.Run("render", func(t *testing.T) {
		// Render failures are skipped up to a run of maxRenderFailures,
		// which ends the subscription before the last of them.
		log := newFakeLog(t)
		boom := errors.New("render failed")
		log.addXML(event(1))
		log.addXML(event(2))
		for range maxRenderFailures {
			log.add(fakeEvent{renderErr: boom})
		}
		log.addXML(event(log.added + 1))
		h := newHarness(t, log)
		if err := h.r.run(context.Background()); !errors.Is(err, boom) {
			t.Fatalf("run: %v, want %v", err, boom)
		}
		log.leftOpen()
		want := 2 + maxRenderFailures - 1
		if int(log.bookmark) != want || len(h.handled) != 2 {
			t.Errorf("bookmark at %d, %d handled: want %d and 2", log.bookmark, len(h.handled), want)
		}
		if got := savedRecord(t, h.saves[len(h.saves)-1]); got != want {
			t.Errorf("the last save names record %d, want %d", got, want)
		}
	})
}

func TestReaderToleratesNilCallbacks(t *testing.T) {
	log := newFakeLog(t)
	log.addXML(event(1))
	log.add(fakeEvent{needBytes: 1 << 20})
	ctx, cancel := context.WithCancel(context.Background())
	log.onWait = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	if err := newReader(log, Options{}, nil).run(ctx); err != nil {
		t.Fatal(err)
	}
	log.leftOpen()
	if log.bookmark != 2 {
		t.Errorf("bookmark at %d, want 2", log.bookmark)
	}
}

func TestReaderGrowsTheBookmarkBufferToItsCap(t *testing.T) {
	for _, tc := range []struct {
		pad int
		ok  bool
	}{{2000, true}, {bookmarkUnits, false}} {
		log := newFakeLog(t)
		log.bookmarkPad = tc.pad
		log.addXML(event(1))
		ctx, cancel := context.WithCancel(context.Background())
		log.onWait = func(n int) {
			if n == 2 {
				cancel()
			}
		}
		h := newHarness(t, log)
		err := h.r.run(ctx)
		cancel()
		if !tc.ok {
			if err == nil || len(h.saves) != 0 {
				t.Errorf("pad %d: run %v, saves %d: want an error and no save", tc.pad, err, len(h.saves))
			}
			continue
		}
		if err != nil || len(h.saves) != 1 || len(h.saves[0]) < tc.pad || savedRecord(t, h.saves[0]) != 1 {
			t.Errorf("pad %d: run %v, saves %d", tc.pad, err, len(h.saves))
		}
	}
}

// fakeOpener hands out fake logs and records what was opened.
type fakeOpener struct {
	afterLog, nowLog *fakeLog
	nowLogs          []*fakeLog // taken in turn before nowLog
	afterErr, nowErr error
	opened           []string // "after <bookmark>", "now"
}

func (op *fakeOpener) after(b string) (eventLog, error) {
	op.opened = append(op.opened, "after "+b)
	if op.afterErr != nil {
		return nil, op.afterErr
	}
	return op.afterLog, nil
}

func (op *fakeOpener) fromNow() (eventLog, error) {
	op.opened = append(op.opened, "now")
	if op.nowErr != nil {
		return nil, op.nowErr
	}
	if len(op.nowLogs) > 0 {
		l := op.nowLogs[0]
		op.nowLogs = op.nowLogs[1:]
		return l, nil
	}
	return op.nowLog, nil
}

// stale is what the binding's next answers for ERROR_EVT_QUERY_RESULT_STALE.
var stale = fmt.Errorf("%w: EvtNext: the query result is stale", errStale)

// startRun runs subscribeWith over op until the cancel the logs' onWait
// hooks call, recording Lost, Save and handle in one trace.
type startRun struct {
	trace []string
	saves []string
}

func (sr *startRun) options(bookmark string) Options {
	return Options{
		Bookmark: bookmark,
		Lost:     func() { sr.trace = append(sr.trace, "lost") },
		Save: func(b string) {
			sr.saves = append(sr.saves, b)
			sr.trace = append(sr.trace, "save")
		},
	}
}

func (sr *startRun) handle(b []byte) { sr.trace = append(sr.trace, "handle") }

// cancelOnWait makes each log cancel ctx on its n-th wait, after adding
// one event on its first.
func cancelOnWait(cancel context.CancelFunc, n int, logs ...*fakeLog) {
	for _, l := range logs {
		l := l
		l.onWait = func(w int) {
			if w == 1 {
				l.addXML(event(l.added + 1))
			}
			if w == n {
				cancel()
			}
		}
	}
}

func TestAStoredBookmarkIsUsedWhileTheLogHoldsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	op := &fakeOpener{afterLog: newFakeLog(t), nowLog: newFakeLog(t)}
	cancelOnWait(cancel, 2, op.afterLog, op.nowLog)
	sr := &startRun{}
	if err := subscribeWith(ctx, op, sr.options("<B/>"), sr.handle); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(op.opened, []string{"after <B/>"}) || slices.Contains(sr.trace, "lost") {
		t.Errorf("opened %q, trace %q: want the bookmark used and nothing lost", op.opened, sr.trace)
	}
	if op.afterLog.ended != 1 {
		t.Errorf("subscription ended %d times, want 1", op.afterLog.ended)
	}
}

func TestNoStoredBookmarkReadsFromNowAndLosesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	op := &fakeOpener{nowLog: newFakeLog(t)}
	cancelOnWait(cancel, 2, op.nowLog)
	sr := &startRun{}
	if err := subscribeWith(ctx, op, sr.options(""), sr.handle); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(op.opened, []string{"now"}) || slices.Contains(sr.trace, "lost") || op.nowLog.ended != 1 {
		t.Errorf("opened %q, trace %q, ended %d", op.opened, sr.trace, op.nowLog.ended)
	}
}

func TestABookmarkTheLogNoLongerHoldsIsLostOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		afterErr error   // the strict subscribe fails
		first    []error // the strict subscription's first reads
	}{
		{name: "the strict subscribe fails", afterErr: errors.New("EvtSubscribe: Element not found.")},
		{name: "the first read is stale", first: []error{stale}},
		{name: "the first read is at an invalid position", first: []error{fmt.Errorf("%w: EvtNext: invalid position", errStale)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			op := &fakeOpener{afterLog: newFakeLog(t), nowLog: newFakeLog(t), afterErr: tc.afterErr}
			op.afterLog.nextErrs = tc.first
			op.afterLog.addXML(event(1)) // never read: the position is gone
			cancelOnWait(cancel, 2, op.nowLog)
			sr := &startRun{}
			if err := subscribeWith(ctx, op, sr.options("<B/>"), sr.handle); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(op.opened, []string{"after <B/>", "now"}) {
				t.Errorf("opened %q, want after then now", op.opened)
			}
			if want := []string{"lost", "handle", "save"}; !slices.Equal(sr.trace, want) {
				t.Errorf("trace %q, want %q (Lost once, before the first handle)", sr.trace, want)
			}
			if tc.afterErr == nil && op.afterLog.ended != 1 {
				t.Errorf("the stale subscription ended %d times, want 1", op.afterLog.ended)
			}
			if op.nowLog.ended != 1 {
				t.Errorf("the subscription from now ended %d times, want 1", op.nowLog.ended)
			}
			if len(sr.saves) != 1 || savedRecord(t, sr.saves[0]) != 1 {
				t.Errorf("saves %q: want one, of the event read from now", sr.saves)
			}
		})
	}
}

// A stale position after the first read (the log wrapped past a reader
// that fell behind, or was cleared while it ran) is lost the same way:
// what was handled is saved, then Lost, then the events from now on, as
// often as it happens.
func TestAStalePositionLaterInARunIsLostAndReadingGoesOn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		bookmark string
		opened   []string
	}{
		{"after a stored bookmark", "<B/>", []string{"after <B/>", "now", "now"}},
		{"from now", "", []string{"now", "now", "now"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			first, second, third := newFakeLog(t), newFakeLog(t), newFakeLog(t)
			op := &fakeOpener{}
			if tc.bookmark != "" {
				op.afterLog, op.nowLogs = first, []*fakeLog{second, third}
			} else {
				op.nowLogs = []*fakeLog{first, second, third}
			}
			// first and second each give one event, then their position
			// is gone; third gives one and the run is cancelled.
			for _, l := range []*fakeLog{first, second} {
				l := l
				l.onWait = func(w int) {
					switch w {
					case 1:
						l.addXML(event(l.added + 1))
					case 2:
						l.nextErrs = []error{stale}
					}
				}
			}
			cancelOnWait(cancel, 2, third)
			sr := &startRun{}
			if err := subscribeWith(ctx, op, sr.options(tc.bookmark), sr.handle); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(op.opened, tc.opened) {
				t.Errorf("opened %q, want %q", op.opened, tc.opened)
			}
			want := []string{"handle", "save", "lost", "handle", "save", "lost", "handle", "save"}
			if !slices.Equal(sr.trace, want) {
				t.Errorf("trace %q, want %q", sr.trace, want)
			}
			for i, l := range []*fakeLog{first, second, third} {
				if l.ended != 1 {
					t.Errorf("subscription %d ended %d times, want 1", i+1, l.ended)
				}
				l.leftOpen()
			}
		})
	}
}

// A subscription from now on whose position is gone before it gave one
// event ends Subscribe with the error (the caller starts again) rather
// than open one subscription after another.
func TestAFreshSubscriptionStaleAtOnceEndsIt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		bookmark string
		trace    []string
	}{
		{"no bookmark", "", nil},
		{"after a bookmark found gone", "<B/>", []string{"lost"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stuck := newFakeLog(t)
			stuck.nextErrs = []error{stale}
			op := &fakeOpener{afterLog: newFakeLog(t), nowLogs: []*fakeLog{stuck}, nowLog: newFakeLog(t)}
			op.afterLog.nextErrs = []error{stale}
			sr := &startRun{}
			err := subscribeWith(context.Background(), op, sr.options(tc.bookmark), sr.handle)
			if !errors.Is(err, errStale) {
				t.Fatalf("run: %v, want the stale error", err)
			}
			if !slices.Equal(sr.trace, tc.trace) || stuck.ended != 1 || op.nowLog.ended != 0 {
				t.Errorf("trace %q, ended %d/%d", sr.trace, stuck.ended, op.nowLog.ended)
			}
		})
	}
}

// Any other failure ends Subscribe with it, and is not a lost position.
func TestAnotherReadFailureEndsTheRun(t *testing.T) {
	boom := errors.New("EvtNext: The RPC server is unavailable.")
	op := &fakeOpener{afterLog: newFakeLog(t), nowLog: newFakeLog(t)}
	l := op.afterLog
	l.addXML(event(1))
	l.onWait = func(w int) {
		if w == 2 {
			l.nextErr = boom
		}
	}
	sr := &startRun{}
	if err := subscribeWith(context.Background(), op, sr.options("<B/>"), sr.handle); !errors.Is(err, boom) {
		t.Fatalf("run: %v, want %v", err, boom)
	}
	if want := []string{"handle", "save"}; !slices.Equal(sr.trace, want) || len(op.opened) != 1 {
		t.Errorf("trace %q, opened %q: want no Lost and no other subscription", sr.trace, op.opened)
	}
}

// Events that come with the answer that there are no more are handed on,
// and handles that come with a failure are closed.
func TestTheLastEventsOfADrainAreHandedOn(t *testing.T) {
	log := newFakeLog(t)
	log.lastDrained = true
	for i := 1; i <= 3; i++ {
		log.addXML(event(i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	log.onWait = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	h := newHarness(t, log)
	if err := h.r.run(ctx); err != nil {
		t.Fatal(err)
	}
	log.leftOpen()
	if len(h.handled) != 3 || log.bookmark != 3 {
		t.Errorf("%d handled, bookmark at %d: want 3 and 3", len(h.handled), log.bookmark)
	}
	if i, j := slices.Index(log.ops, "close 3"), slices.Index(log.ops, "reset"); i < 0 || j < i {
		t.Errorf("ops %q: want the last event closed before the reset", log.ops)
	}

	boom := errors.New("EvtNext failed")
	log = newFakeLog(t)
	log.withEvents = boom
	log.addXML(event(1))
	log.addXML(event(2))
	h = newHarness(t, log)
	if err := h.r.run(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("run: %v, want %v", err, boom)
	}
	log.leftOpen()
	if len(h.handled) != 0 || log.bookmark != 0 {
		t.Errorf("%d handled, bookmark at %d: handles that come with a failure are closed unread", len(h.handled), log.bookmark)
	}
}

func TestWhenTheFallbackFailsTooNothingIsLost(t *testing.T) {
	nowErr := errors.New("EvtSubscribe: Access is denied.")
	for _, tc := range []struct {
		name     string
		afterErr error
		first    []error
	}{
		{name: "the strict subscribe fails", afterErr: errors.New("EvtSubscribe: Element not found.")},
		{name: "the first read is stale", first: []error{stale}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := &fakeOpener{afterLog: newFakeLog(t), afterErr: tc.afterErr, nowErr: nowErr}
			op.afterLog.nextErrs = tc.first
			sr := &startRun{}
			err := subscribeWith(context.Background(), op, sr.options("<B/>"), sr.handle)
			if !errors.Is(err, nowErr) {
				t.Fatalf("run: %v, want %v", err, nowErr)
			}
			if len(sr.trace) != 0 || len(sr.saves) != 0 {
				t.Errorf("trace %q, saves %q: want nothing", sr.trace, sr.saves)
			}
		})
	}
	t.Run("no bookmark", func(t *testing.T) {
		op := &fakeOpener{nowErr: nowErr}
		sr := &startRun{}
		if err := subscribeWith(context.Background(), op, sr.options(""), sr.handle); !errors.Is(err, nowErr) || len(sr.trace) != 0 {
			t.Fatalf("run: %v, trace %q", err, sr.trace)
		}
	})
}

// staleOnRead is a subscription whose read cancels ctx and answers that its
// position is gone.
type staleOnRead struct {
	*fakeLog
	cancel context.CancelFunc
}

func (l staleOnRead) next([]evtHandle) (int, error) {
	l.cancel()
	return 0, stale
}

// oneLogOpener opens log, whatever is asked.
type oneLogOpener struct {
	log    eventLog
	opened []string
}

func (op *oneLogOpener) after(b string) (eventLog, error) {
	op.opened = append(op.opened, "after "+b)
	return op.log, nil
}

func (op *oneLogOpener) fromNow() (eventLog, error) {
	op.opened = append(op.opened, "now")
	return op.log, nil
}

// A position lost while ctx is done opens no subscription from now on and
// calls no Lost: Subscribe ends, and the next start finds the position gone.
func TestALostPositionWithCtxDoneSubscribesNoMore(t *testing.T) {
	t.Run("the strict subscribe fails", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		op := &fakeOpener{nowLog: newFakeLog(t), afterErr: errors.New("EvtSubscribe: Element not found.")}
		sr := &startRun{}
		if err := subscribeWith(ctx, op, sr.options("<B/>"), sr.handle); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(op.opened, []string{"after <B/>"}) || len(sr.trace) != 0 {
			t.Errorf("opened %q, trace %q: want only the strict subscribe, nothing lost", op.opened, sr.trace)
		}
	})
	t.Run("a read finds the position gone", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		log := staleOnRead{fakeLog: newFakeLog(t), cancel: cancel}
		op := &oneLogOpener{log: log}
		sr := &startRun{}
		if err := subscribeWith(ctx, op, sr.options("<B/>"), sr.handle); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(op.opened, []string{"after <B/>"}) || len(sr.trace) != 0 || log.ended != 1 {
			t.Errorf("opened %q, trace %q, ended %d: want only the strict subscription, ended once, nothing lost", op.opened, sr.trace, log.ended)
		}
	})
}

func TestEventsThatCannotBeRenderedAreSkippedUpToARun(t *testing.T) {
	boom := errors.New("EvtRender: The parameter is incorrect.")
	for _, tc := range []struct {
		name    string
		pattern string // per event: o renders, x fails
		err     bool   // the run ends with the error
		skipped int
		mark    int // the bookmark at the end
	}{
		{"one", "oxo", false, 1, 3},
		{"fifteen in a row", "o" + strings.Repeat("x", 15) + "o", false, 15, 17},
		{"sixteen in a row", "o" + strings.Repeat("x", 16) + "o", true, 15, 16},
		{"fifteen, one good, fifteen", strings.Repeat("x", 15) + "o" + strings.Repeat("x", 15) + "o", false, 30, 32},
		{"an oversize one does not end a run", strings.Repeat("x", 15) + "s" + "x", false, 17, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := newFakeLog(t)
			for _, c := range tc.pattern {
				switch c {
				case 'o':
					log.addXML(event(log.added + 1))
				case 'x':
					log.add(fakeEvent{renderErr: boom})
				case 's':
					log.add(fakeEvent{needBytes: 1 << 20})
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			log.onWait = func(n int) {
				if n == 2 {
					cancel()
				}
			}
			h := newHarness(t, log)
			err := h.r.run(ctx)
			if tc.err != errors.Is(err, boom) {
				t.Fatalf("run: %v, want the render error: %v", err, tc.err)
			}
			log.leftOpen()
			total := 0
			for _, n := range h.skipped {
				total += n
			}
			if total != tc.skipped || int(log.bookmark) != tc.mark {
				t.Errorf("skipped %d, bookmark at %d: want %d and %d", total, log.bookmark, tc.skipped, tc.mark)
			}
			if got := savedRecord(t, h.saves[len(h.saves)-1]); got != tc.mark {
				t.Errorf("the last save names record %d, want %d", got, tc.mark)
			}
		})
	}
}
