// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winevt

import (
	"bytes"
	"context"
	"encoding/xml"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// These tests read the machine's real event log. They write nothing to it
// and change no setting: they wait for events the machine writes anyway
// (or that the person running them causes, by logging on), and skip with
// the reason when there are none or the log cannot be opened.

// recorder collects what one Subscribe hands on, and checks the contract
// in each callback.
type recorder struct {
	t    *testing.T
	want func(id int) bool // the events that close got
	got  chan struct{}
	// logNames logs the names (never the values) of the Data elements of
	// the first event want accepts.
	logNames bool

	goroutine string      // the goroutine that called Subscribe
	returned  atomic.Bool // Subscribe has returned

	mu        sync.Mutex
	records   []uint64 // EventRecordID of each event handled, in order
	handled   int
	skipped   int
	lost      int
	saves     []string
	saveTimes []time.Time
	movedAt   int // handled+skipped at the last Save
	gotOnce   sync.Once
}

func newRecorder(t *testing.T, want func(id int) bool) *recorder {
	return &recorder{t: t, want: want, got: make(chan struct{})}
}

func goroutineID() string {
	b := make([]byte, 64)
	b = b[:runtime.Stack(b, false)]
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

func (r *recorder) callback(name string) {
	if r.returned.Load() {
		r.t.Errorf("%s called after Subscribe returned", name)
	}
	if g := goroutineID(); g != r.goroutine {
		r.t.Errorf("%s called on goroutine %s, Subscribe on %s", name, g, r.goroutine)
	}
}

type eventIDs struct {
	XMLName xml.Name
	System  struct {
		EventID       int    `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name string `xml:"Name,attr"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func (r *recorder) handle(b []byte) {
	r.callback("handle")
	switch {
	case len(b) > MaxEventXML:
		r.t.Errorf("an event of %d bytes, over MaxEventXML", len(b))
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")):
		r.t.Errorf("an event starts with a byte order mark")
	case bytes.HasPrefix(b, []byte("<?xml")):
		r.t.Errorf("an event starts with an XML declaration")
	case !utf8.Valid(b):
		r.t.Errorf("an event is not UTF-8")
	}
	var e eventIDs
	if err := xml.Unmarshal(b, &e); err != nil || e.XMLName.Local != "Event" || e.System.EventRecordID == 0 {
		r.t.Errorf("an event does not parse (%v): %.300q", err, b)
		return
	}
	r.mu.Lock()
	r.handled++
	r.records = append(r.records, e.System.EventRecordID)
	r.mu.Unlock()
	if r.want == nil || r.want(e.System.EventID) {
		r.t.Logf("event %d, record %d", e.System.EventID, e.System.EventRecordID)
		r.gotOnce.Do(func() {
			if r.logNames {
				// The names only: a value may be an account, an address or
				// a host name of this machine.
				names := make([]string, 0, len(e.EventData.Data))
				for _, d := range e.EventData.Data {
					if d.Name == "" {
						d.Name = "(no name)"
					}
					names = append(names, d.Name)
				}
				r.t.Logf("event %d carries %d Data elements: %s", e.System.EventID, len(names), strings.Join(names, ", "))
			}
			close(r.got)
		})
	}
}

func (r *recorder) save(b string) {
	r.callback("Save")
	r.mu.Lock()
	defer r.mu.Unlock()
	if b == "" {
		r.t.Error("Save given an empty bookmark")
	}
	if moved := r.handled + r.skipped; moved == r.movedAt {
		r.t.Error("Save called with nothing handled or skipped since the last")
	} else {
		r.movedAt = moved
	}
	r.saves = append(r.saves, b)
	r.saveTimes = append(r.saveTimes, time.Now())
}

func (r *recorder) markLost() {
	// Lost may come after events were handled (a position lost later in
	// a run), each time it is lost; callback checks it is never while
	// handle runs (the same goroutine) nor after Subscribe returned.
	r.callback("Lost")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lost++
}

func (r *recorder) markSkipped(n int) {
	r.callback("Skipped")
	if n < 1 {
		r.t.Errorf("Skipped(%d)", n)
	}
	r.mu.Lock()
	r.skipped += n
	r.mu.Unlock()
}

// check is the contract over the whole run, once Subscribe has returned.
func (r *recorder) check() {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 1; i < len(r.records); i++ {
		if r.records[i] <= r.records[i-1] {
			r.t.Errorf("record %d handled after record %d: not in log order", r.records[i], r.records[i-1])
		}
	}
	if r.handled+r.skipped > 0 && r.handled+r.skipped != r.movedAt {
		r.t.Errorf("%d events handled or skipped, the last Save covered %d", r.handled+r.skipped, r.movedAt)
	}
	// At most once a second, plus the one before Subscribe returned.
	short := 0
	for i := 1; i < len(r.saveTimes); i++ {
		if r.saveTimes[i].Sub(r.saveTimes[i-1]) < time.Second-50*time.Millisecond {
			if short++; short > 1 || i != len(r.saveTimes)-1 {
				r.t.Errorf("Save %d came %v after the one before", i, r.saveTimes[i].Sub(r.saveTimes[i-1]))
			}
		}
	}
}

func (r *recorder) lastSave() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.saves) == 0 {
		return ""
	}
	return r.saves[len(r.saves)-1]
}

func (r *recorder) lastRecord() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.records) == 0 {
		return 0
	}
	return r.records[len(r.records)-1]
}

// run is one Subscribe on its own goroutine.
type run struct {
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func start(t *testing.T, o Options, r *recorder) *run {
	ctx, cancel := context.WithCancel(context.Background())
	s := &run{cancel: cancel, done: make(chan error, 1)}
	o.Save, o.Lost, o.Skipped = r.save, r.markLost, r.markSkipped
	go func() {
		r.goroutine = goroutineID()
		err := Open()(ctx, o, r.handle)
		r.returned.Store(true)
		s.done <- err
	}()
	t.Cleanup(func() { s.stop(t) })
	return s
}

// stop cancels and waits: the subscription sees a cancelled ctx within its
// one-second wait.
func (s *run) stop(t *testing.T) error {
	s.once.Do(func() {
		s.cancel()
		select {
		case s.err = <-s.done:
		case <-time.After(5 * time.Second):
			t.Error("Subscribe did not return within 5 s of its ctx being cancelled")
		}
	})
	return s.err
}

// readAgain subscribes from the bookmark first saved, for a while, and
// checks nothing at or before lastRecord is handled again.
func readAgain(t *testing.T, channel, query, bookmark string, lastRecord uint64, wait time.Duration) {
	t.Helper()
	r := newRecorder(t, nil)
	s := start(t, Options{Channel: channel, Query: query, Bookmark: bookmark}, r)
	time.Sleep(wait)
	if err := s.stop(t); err != nil {
		t.Fatalf("again from the bookmark: %v", err)
	}
	r.check()
	if r.lost != 0 {
		t.Error("the bookmark just saved was reported lost")
	}
	for _, rec := range r.records {
		if rec <= lastRecord {
			t.Errorf("record %d handled again from a bookmark after record %d", rec, lastRecord)
		}
	}
	t.Logf("again from the bookmark: %d events after record %d", len(r.records), lastRecord)
}

// subscribeAndWait subscribes from now and waits for an event want
// accepts; it skips (with skipUnopened, the reason) when Subscribe fails,
// and when none comes within wait. logNames logs the names of the first
// such event's Data elements.
func subscribeAndWait(t *testing.T, channel, query string, want func(int) bool, wait time.Duration, skipUnopened, logNames bool) *recorder {
	t.Helper()
	r := newRecorder(t, want)
	r.logNames = logNames
	s := start(t, Options{Channel: channel, Query: query}, r)
	select {
	case err := <-s.done:
		if err != nil && skipUnopened {
			t.Skipf("cannot open the %s log (run elevated, or as a member of Event Log Readers): %v", channel, err)
		}
		t.Fatalf("Subscribe returned before it was cancelled: %v", err)
	case <-r.got:
	case <-time.After(wait):
		s.stop(t)
		t.Skipf("no matching event in the %s log within %v", channel, wait)
	}
	time.Sleep(200 * time.Millisecond) // the rest of the batch
	if err := s.stop(t); err != nil {
		t.Fatalf("Subscribe after cancel: %v, want nil", err)
	}
	r.check()
	if r.lost != 0 {
		t.Error("Lost called with no bookmark given")
	}
	if r.lastSave() == "" {
		t.Fatal("events were handled and no bookmark was saved")
	}
	return r
}

func TestSubscribeSeesANewLogon(t *testing.T) {
	const query = "*[System[(EventID=4624 or EventID=4625)]]"
	t.Log("waiting up to 20 s for a logon (4624) or a failed logon (4625) on this machine")
	r := subscribeAndWait(t, "Security", query, func(id int) bool { return id == 4624 || id == 4625 }, 20*time.Second, true, true)
	readAgain(t, "Security", query, r.lastSave(), r.lastRecord(), 3*time.Second)
}

// The same path with no privilege: the Application log is readable by
// every user.
func TestSubscribeReadsTheApplicationLog(t *testing.T) {
	t.Log("waiting up to 10 s for any event in the Application log")
	r := subscribeAndWait(t, "Application", "*", nil, 10*time.Second, false, false)
	readAgain(t, "Application", "*", r.lastSave(), r.lastRecord(), 2*time.Second)
}

func TestABookmarkThatDoesNotParseIsLostOnce(t *testing.T) {
	r := newRecorder(t, nil)
	s := start(t, Options{Channel: "Application", Query: "*", Bookmark: "<BookmarkList><Bookmark"}, r)
	time.Sleep(1500 * time.Millisecond)
	if err := s.stop(t); err != nil {
		t.Fatalf("Subscribe: %v, want nil", err)
	}
	r.check()
	if r.lost != 1 {
		t.Errorf("Lost called %d times, want 1", r.lost)
	}
}

func TestEveryCallbackMayBeNil(t *testing.T) {
	for _, bookmark := range []string{"", "<BookmarkList><Bookmark"} {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		err := Open()(ctx, Options{Channel: "Application", Bookmark: bookmark}, nil)
		cancel()
		if err != nil {
			t.Errorf("bookmark %q: %v, want nil", bookmark, err)
		}
	}
}

func TestADoneContextReturnsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := Open()(ctx, Options{Channel: "Application", Lost: func() { called = true }, Bookmark: "x"}, func([]byte) { called = true })
	if err != nil || called {
		t.Errorf("err %v, callback called %v: want nil and none", err, called)
	}
}
