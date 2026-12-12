// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	"github.com/f0rt1ka/f0-deception-agent/internal/winevt"
)

// WinlogSensor watches the Security event log of a domain controller for
// events naming a decoy Active Directory account (an ad_account token): a
// ticket requested for it or by it, a failed or successful logon as it,
// its NTLM credentials validated. It subscribes to six event ids; account
// names are matched here, never
// put in the query. It reads the log through internal/winevt, runs nothing
// and connects nowhere.
type WinlogSensor struct {
	// source is the event log; nil is winevt.Open(). Tests set a fake.
	source winevt.Subscribe
	// now is the clock of the rate limit; nil is time.Now.
	now func() time.Time
	// every is how often a closed window's summary and the counts of
	// unreadable and skipped events are looked at; 0 is a second.
	every time.Duration
}

func (WinlogSensor) Name() string { return "winlog" }

const (
	// winlogQuery selects the events the sensor reads, by id alone.
	winlogQuery = "*[System[(EventID=4768 or EventID=4769 or EventID=4771 or EventID=4625 or EventID=4624 or EventID=4776)]]"
	// winlogBookmarkKey names the stored bookmark in the key store.
	winlogBookmarkKey = "winlog-bookmark"
	// winlogMaxPerSecond is the most reports per second of the log.
	winlogMaxPerSecond = 20
	// winlogUnsupported is Start's error where there is no event log.
	winlogUnsupported = "winlog runs on Windows only"
)

func (s WinlogSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	conf, err := parseWinlogConfig(cfg)
	if err != nil {
		return err
	}
	source := s.source
	if source == nil {
		source = winevt.Open()
	}
	now := s.now
	if now == nil {
		now = time.Now
	}
	every := s.every
	if every <= 0 {
		every = time.Second
	}
	w := &winlogRun{
		ctx:    ctx,
		conf:   conf,
		report: report,
		rec:    recordFrom(ctx),
		keys:   sensorKeys(),
		now:    now,
	}
	bookmark := w.loadBookmark()

	tickCtx, stopTick := context.WithCancel(ctx)
	var ticking sync.WaitGroup
	ticking.Add(1)
	go func() {
		defer ticking.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-t.C:
				guardConn(ctx, "winlog", func() { w.tick(false) })
			}
		}
	}()

	log.Printf("[winlog] watching %d decoy account(s) in the Security log", len(conf.Match.byName))
	err = source(ctx, winevt.Options{
		Channel:  "Security",
		Query:    winlogQuery,
		Bookmark: bookmark,
		Save:     w.save,
		Lost:     w.lost,
		Skipped:  func(n int) { w.skipped.Add(int64(n)) },
	}, w.handle)
	stopTick()
	ticking.Wait()
	w.tick(true)
	if errors.Is(err, winevt.ErrUnsupported) {
		return errConfig(winlogUnsupported)
	}
	return err
}

// winlogRun is one run of the sensor. handle, save and lost are called by
// the source on one goroutine; tick on the ticker's.
type winlogRun struct {
	ctx    context.Context
	conf   winlogConfig
	report Reporter
	rec    *runRecord // nil outside StartAll
	keys   KeyStore
	now    func() time.Time
	limit  winlogLimiter

	// Touched by the source's goroutine only.
	saved      string // the bookmark last stored
	failing    bool   // the bookmark could not be read or stored
	lostOnce   bool   // bookmark_lost was reported
	unreadable atomic.Int64
	skipped    atomic.Int64
}

// handle reads one event. A panic is counted against the sensor and the
// next event is read.
func (w *winlogRun) handle(raw []byte) {
	guardConn(w.ctx, "winlog", func() {
		w.flushSummary(false)
		if len(raw) > winevt.MaxEventXML {
			w.skipped.Add(1)
			return
		}
		safe := xmlSafe(raw)
		if !w.conf.Match.mentions(safe) {
			return
		}
		ev, ok := parseWinlogSafe(safe)
		if !ok {
			w.unreadable.Add(1)
			return
		}
		t, ok := w.conf.Match.trigger(&ev)
		if !ok {
			return
		}
		now := w.now()
		if !w.limit.allow(ev.Time, now, ev.EventID) {
			return
		}
		if t.SeenAt.IsZero() {
			t.SeenAt = now.UTC()
		}
		w.report(t)
	})
}

// tick sends a closed window's summary (every one still open, when
// final) and logs how many events could not be read or were too large.
func (w *winlogRun) tick(final bool) {
	w.flushSummary(final)
	if n := w.unreadable.Swap(0); n > 0 {
		log.Printf("[winlog] %d event(s) could not be read and were dropped", n)
	}
	if n := w.skipped.Swap(0); n > 0 {
		log.Printf("[winlog] %d event(s) over %d bytes were skipped", n, winevt.MaxEventXML)
	}
}

func (w *winlogRun) flushSummary(final bool) {
	count, ids, ok := w.limit.take(w.now(), final)
	if !ok {
		return
	}
	w.report(Trigger{
		Sensor:   "winlog",
		TokenID:  w.conf.TokenID,
		Severity: "low",
		Detail: map[string]interface{}{
			"event":     "events_truncated",
			"count":     count,
			"event_ids": ids,
		},
		SeenAt: w.now().UTC(),
	})
}

// loadBookmark returns the stored bookmark, "" when there is none or it
// cannot be read (the subscription then starts with new events).
func (w *winlogRun) loadBookmark() string {
	raw, _, err := w.keys.LoadOrCreate(winlogBookmarkKey, func() ([]byte, error) { return []byte{}, nil })
	if err != nil {
		w.fail(fmt.Sprintf("winlog: the stored event log bookmark cannot be read (%v); reading events from now on", err))
		return ""
	}
	w.saved = string(raw)
	return w.saved
}

// save stores the source's bookmark. One the key store cannot hold is not
// stored, and the sensor is marked failed until a later one is.
func (w *winlogRun) save(bookmark string) {
	if bookmark == w.saved {
		return
	}
	if len(bookmark) > keystore.MaxValue {
		w.fail(fmt.Sprintf("winlog: the event log bookmark is %d bytes, over the key store's %d; it is not saved, and a restart reads from the last one saved", len(bookmark), keystore.MaxValue))
		return
	}
	if err := w.keys.Replace(winlogBookmarkKey, []byte(bookmark)); err != nil {
		w.fail(fmt.Sprintf("winlog: the event log bookmark cannot be saved (%v); a restart reads from the last one saved", err))
		return
	}
	w.saved = bookmark
	if w.failing {
		w.failing = false
		if w.rec != nil {
			w.rec.resume()
		}
	}
}

func (w *winlogRun) fail(msg string) {
	log.Printf("[winlog] %s", msg)
	w.failing = true
	if w.rec != nil {
		w.rec.fail(msg)
	}
}

// lost reports, once, that the stored bookmark could not be used: events
// between the last run and this one may be missing, which a cleared
// Security log also causes. The stored bookmark is cleared so the next
// start does not report it again.
func (w *winlogRun) lost() {
	if w.lostOnce {
		return
	}
	w.lostOnce = true
	log.Printf("[winlog] the stored event log bookmark could not be used; reading events from now on")
	if err := w.keys.Replace(winlogBookmarkKey, []byte{}); err == nil {
		w.saved = ""
	}
	w.report(Trigger{
		Sensor:   "winlog",
		TokenID:  w.conf.TokenID,
		Severity: "medium",
		Detail:   map[string]interface{}{"event": "bookmark_lost"},
		SeenAt:   w.now().UTC(),
	})
}

// winlogLimiter allows at most winlogMaxPerSecond reports per second of
// the log: the window is the event's own second (SystemTime), so a backlog
// replayed after a restart is reported as it was spread when it was
// logged. An event without a readable time counts in the agent's current
// second. Events arrive in log order, so one window is kept: an event of
// another second opens a new one. What it refuses is counted, and the
// agent's clock decides when that count is sent: a second after the first
// refusal. The clocks are given, so tests do not sleep.
type winlogLimiter struct {
	mu        sync.Mutex
	window    int64 // the second being counted, in Unix seconds
	inWindow  int   // reports allowed in it
	opened    bool
	dropped   int
	dropStart time.Time // the agent's time of the first refusal
	ids       []int     // distinct event ids among the dropped, at most 5
}

// allow says whether the report of an event logged at eventTime (zero
// when unknown) may go; when not, it is counted. now is the agent's time.
func (l *winlogLimiter) allow(eventTime, now time.Time, eventID int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := eventTime
	if at.IsZero() {
		at = now
	}
	if second := at.Unix(); !l.opened || second != l.window {
		l.window, l.inWindow, l.opened = second, 0, true
	}
	if l.inWindow < winlogMaxPerSecond {
		l.inWindow++
		return true
	}
	if l.dropped == 0 {
		l.dropStart = now
	}
	l.dropped++
	known := false
	for _, id := range l.ids {
		known = known || id == eventID
	}
	if !known && len(l.ids) < 5 {
		l.ids = append(l.ids, eventID)
	}
	return false
}

// take returns what was dropped, once a second of the agent's clock has
// passed since the first refusal (at once, when final), and starts
// counting afresh.
func (l *winlogLimiter) take(now time.Time, final bool) (count int, ids []int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dropped == 0 {
		return 0, nil, false
	}
	if d := now.Sub(l.dropStart); !final && d < time.Second && d >= 0 {
		return 0, nil, false
	}
	count, ids = l.dropped, l.ids
	sort.Ints(ids)
	l.dropped, l.ids = 0, nil
	return count, ids, true
}
