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
	l.ops = append(l.ops, "wait")
	if l.onWait != nil {
		l.onWait(l.waits)
	}
	return nil
}

func (l *fakeLog) next(events []evtHandle) (int, error) {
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
		log := newFakeLog(t)
		boom := errors.New("render failed")
		log.addXML(event(1))
		log.addXML(event(2))
		log.add(fakeEvent{renderErr: boom})
		log.addXML(event(4))
		h := newHarness(t, log)
		if err := h.r.run(context.Background()); !errors.Is(err, boom) {
			t.Fatalf("run: %v, want %v", err, boom)
		}
		log.leftOpen()
		if log.bookmark != 2 || len(h.handled) != 2 {
			t.Errorf("bookmark at %d, %d handled: want 2 and 2", log.bookmark, len(h.handled))
		}
		if got := savedRecord(t, h.saves[len(h.saves)-1]); got != 2 {
			t.Errorf("the last save names record %d, want 2", got)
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
