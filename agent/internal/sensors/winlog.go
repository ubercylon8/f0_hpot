// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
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
	// sleep waits d before subscribing again, false when ctx ended first;
	// nil waits on a timer.
	sleep func(ctx context.Context, d time.Duration) bool
	// runningAfter is how long a subscription lasts before the sensor
	// counts itself running again; 0 is 2 s.
	runningAfter time.Duration
}

func (WinlogSensor) Name() string { return "winlog" }

const (
	// winlogQuery selects the events the sensor reads, by id alone.
	winlogQuery = "*[System[(EventID=4768 or EventID=4769 or EventID=4771 or EventID=4625 or EventID=4624 or EventID=4776)]]"
	// winlogBookmarkKey names the stored bookmark in the key store.
	winlogBookmarkKey = "winlog-bookmark"
	// winlogMaxPerToken is the most reports of one decoy per second of
	// the log, so junk about one decoy does not hide another's events.
	winlogMaxPerToken = 20
	// winlogMaxPerSecond is the most reports per second of the log, of
	// every decoy together.
	winlogMaxPerSecond = 200
	// winlogMaxListed is the most event ids, and decoy account names, a
	// summary of dropped reports lists.
	winlogMaxListed = 5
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
	sleep := s.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	runningAfter := s.runningAfter
	if runningAfter <= 0 {
		runningAfter = 2 * time.Second
	}
	w := &winlogRun{
		ctx:    ctx,
		conf:   conf,
		report: report,
		rec:    recordFrom(ctx),
		keys:   sensorKeys(),
		now:    now,
	}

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
	defer func() {
		stopTick()
		ticking.Wait()
		w.tick(true)
	}()

	log.Printf("[winlog] watching %d decoy account(s) in the Security log", len(conf.Match.byName))
	// A subscription that fails (the event log service restarted, an RPC
	// error) is started again from the last bookmark saved, after 1 s,
	// 2 s, 4 s ... at most a minute; the wait starts again at 1 s after a
	// subscription that delivered an event or lasted a minute. Meanwhile
	// the sensor is marked failed with the error.
	delay := time.Second
	for {
		started := now()
		err = w.subscribe(source, runningAfter)
		switch {
		case ctx.Err() != nil:
			return nil
		case err == nil:
			// Only a done ctx ends a subscription without an error; a
			// source that ends anyway ends the run.
			return nil
		case errors.Is(err, winevt.ErrUnsupported):
			return errConfig(winlogUnsupported)
		}
		if w.attemptDelivered.Load() > 0 || now().Sub(started) >= time.Minute {
			delay = time.Second
		}
		// The delay is in the log line only: the API reads a changed
		// failure text as a new error.
		w.subscriptionFailed(fmt.Sprintf("winlog: the Security log subscription failed: %v", err), delay)
		if !sleep(ctx, delay) {
			return nil
		}
		delay = min(2*delay, time.Minute)
	}
}

// sleepCtx waits d, false when ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// subscribe runs one subscription from the stored bookmark. The sensor
// counts itself running again (after a failed subscription) at the
// source's first callback, or once the subscription has lasted
// runningAfter without returning: a quiet log delivers nothing for long.
func (w *winlogRun) subscribe(source winevt.Subscribe, runningAfter time.Duration) error {
	bookmark := w.loadBookmark()
	w.attemptDelivered.Store(0)
	n := w.beginAttempt()
	timer := time.AfterFunc(runningAfter, func() { w.subscriptionRunning(n) })
	defer func() {
		timer.Stop()
		w.endAttempt()
	}()
	// callback is called at each of the source's callbacks; it costs one
	// atomic load unless a failed subscription is to be cleared.
	callback := func() {
		if w.subFailing.Load() {
			w.subscriptionRunning(n)
		}
	}
	return source(w.ctx, winevt.Options{
		Channel:  "Security",
		Query:    winlogQuery,
		Bookmark: bookmark,
		Save:     func(b string) { callback(); w.save(b) },
		Lost:     func() { callback(); w.lost() },
		Skipped:  func(k int) { callback(); w.skipped.Add(int64(k)) },
	}, func(raw []byte) {
		w.attemptDelivered.Add(1)
		callback()
		w.handle(raw)
	})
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

	saved      string // the bookmark last stored; the source's goroutine only
	unreadable atomic.Int64
	skipped    atomic.Int64
	// The agent's time of the last events_skipped report; tick only.
	skipSent bool
	skipAt   time.Time

	attemptDelivered atomic.Int64 // events the current subscription delivered
	subFailing       atomic.Bool  // the last subscription failed; read on every callback

	// The sensor's state: failed while either holds an error.
	stateMu  sync.Mutex
	attempts uint64 // subscriptions begun
	live     uint64 // the running subscription's number; 0 when none runs
	subErr   string // the last subscription failed
	bookErr  string // the bookmark could not be read or stored
}

// applyState sets the run record from subErr and bookErr. The caller holds
// stateMu.
func (w *winlogRun) applyState() {
	if w.rec == nil {
		return
	}
	switch {
	case w.subErr != "":
		w.rec.fail(w.subErr)
	case w.bookErr != "":
		w.rec.fail(w.bookErr)
	default:
		w.rec.resume()
	}
}

// beginAttempt numbers a subscription about to run and marks it live.
func (w *winlogRun) beginAttempt() uint64 {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	w.attempts++
	w.live = w.attempts
	return w.live
}

// endAttempt marks that no subscription runs.
func (w *winlogRun) endAttempt() {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	w.live = 0
}

// subscriptionFailed marks the sensor failed with msg; the log line also
// says when it subscribes again.
func (w *winlogRun) subscriptionFailed(msg string, retryIn time.Duration) {
	log.Printf("[winlog] %s; subscribing again in %s", msg, retryIn)
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	w.subErr = msg
	w.subFailing.Store(true)
	w.applyState()
}

// subscriptionRunning clears a failed subscription's error, if subscription
// n is the one running: a signal from one that has ended (its timer fired
// as it returned) clears nothing.
func (w *winlogRun) subscriptionRunning(n uint64) {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if n == 0 || w.live != n || w.subErr == "" {
		return
	}
	w.subErr = ""
	w.subFailing.Store(false)
	log.Printf("[winlog] the Security log subscription is running again")
	w.applyState()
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
		account, _ := t.Detail["account"].(string)
		if !w.limit.allow(ev.Time, now, winlogHit{TokenID: t.TokenID, EventID: ev.EventID, Severity: t.Severity, Account: account}) {
			return
		}
		if t.SeenAt.IsZero() {
			t.SeenAt = now.UTC()
		}
		w.report(t)
	})
}

// tick sends a closed window's summary (every one still open, when
// final), logs how many events could not be read, and reports how many
// were skipped.
func (w *winlogRun) tick(final bool) {
	w.flushSummary(final)
	if n := w.unreadable.Swap(0); n > 0 {
		log.Printf("[winlog] %d event(s) could not be read and were dropped", n)
	}
	w.reportSkipped(final)
}

// reportSkipped reports the events the source or handle skipped since the
// last report (too large, or not renderable): one of them may have named a
// decoy, padded so it would not be seen. At most one report a second of
// the agent's clock; what is skipped meanwhile waits for the next (every
// count left goes, when final).
func (w *winlogRun) reportSkipped(final bool) {
	now := w.now()
	if d := now.Sub(w.skipAt); !final && w.skipSent && d < time.Second && d >= 0 {
		return
	}
	n := w.skipped.Swap(0)
	if n <= 0 {
		return
	}
	log.Printf("[winlog] %d event(s) over %d bytes or not renderable were skipped", n, winevt.MaxEventXML)
	w.skipSent, w.skipAt = true, now
	w.report(Trigger{
		Sensor:   "winlog",
		TokenID:  w.conf.TokenID,
		Severity: "medium",
		Detail:   map[string]interface{}{"event": "events_skipped", "count": int(n)},
		SeenAt:   now.UTC(),
	})
}

// flushSummary sends a closed window's summary of dropped reports, with
// the highest severity among them.
func (w *winlogRun) flushSummary(final bool) {
	d, ok := w.limit.take(w.now(), final)
	if !ok {
		return
	}
	severity := d.Severity
	if winlogSeverityRank(severity) == 0 {
		severity = "low"
	}
	w.report(Trigger{
		Sensor:   "winlog",
		TokenID:  w.conf.TokenID,
		Severity: severity,
		Detail: map[string]interface{}{
			"event":     "events_truncated",
			"count":     d.Count,
			"event_ids": d.IDs,
			"accounts":  d.Accounts,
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
		w.saved = ""
		return ""
	}
	w.saved = string(raw)
	w.bookmarkOK()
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
	w.bookmarkOK()
}

// fail marks the sensor failed for its bookmark.
func (w *winlogRun) fail(msg string) {
	log.Printf("[winlog] %s", msg)
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	w.bookErr = msg
	w.applyState()
}

// bookmarkOK clears a bookmark failure.
func (w *winlogRun) bookmarkOK() {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if w.bookErr != "" {
		w.bookErr = ""
		w.applyState()
	}
}

// lost reports that the source lost its position (the stored bookmark
// could not be used, or the log was cleared under a running subscription)
// and continued with new events: events between may be missing. One
// report per call. The stored bookmark is cleared so the next start does
// not report it again.
func (w *winlogRun) lost() {
	log.Printf("[winlog] the event log position was lost; reading events from now on")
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

// winlogHit is what the limiter reads of a report.
type winlogHit struct {
	TokenID  string // the decoy's token
	EventID  int
	Severity string
	Account  string // the decoy's account name
}

// winlogDropped is a summary of the reports the limiter dropped.
type winlogDropped struct {
	Count    int
	IDs      []int    // distinct event ids, sorted, at most winlogMaxListed
	Accounts []string // distinct decoy names, through reportName, at most winlogMaxListed
	Severity string   // the highest among the dropped
}

// winlogSeverityRank orders the severities a report carries; 0 is none.
func winlogSeverityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	}
	return 0
}

// winlogLimiter allows at most winlogMaxPerToken reports of one decoy and
// winlogMaxPerSecond of every decoy together per second of the log: the
// window is the event's own second (SystemTime), so a backlog replayed
// after a restart is reported as it was spread when it was logged. An
// event without a readable time counts in the agent's current second.
// Events arrive in log order, so one window is kept: an event of another
// second opens a new one. What it refuses is counted, and the agent's
// clock decides when that count is sent: a second after the first
// refusal. The clocks are given, so tests do not sleep.
type winlogLimiter struct {
	mu        sync.Mutex
	window    int64 // the second being counted, in Unix seconds
	inWindow  int   // reports allowed in it, every decoy together
	opened    bool
	perToken  map[string]int // reports allowed in it per decoy token, at most maxWinlogAccounts keys
	dropped   int
	dropStart time.Time // the agent's time of the first refusal
	ids       []int     // distinct event ids among the dropped
	accounts  []string  // distinct decoy names among the dropped
	severity  string    // the highest severity among the dropped
}

// allow says whether the report h of an event logged at eventTime (zero
// when unknown) may go; when not, it is counted. now is the agent's time.
func (l *winlogLimiter) allow(eventTime, now time.Time, h winlogHit) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := eventTime
	if at.IsZero() {
		at = now
	}
	if second := at.Unix(); !l.opened || second != l.window {
		l.window, l.inWindow, l.opened = second, 0, true
		clear(l.perToken)
	}
	if l.perToken == nil {
		l.perToken = make(map[string]int, maxWinlogAccounts)
	}
	n, counted := l.perToken[h.TokenID]
	if l.inWindow < winlogMaxPerSecond && n < winlogMaxPerToken && (counted || len(l.perToken) < maxWinlogAccounts) {
		l.perToken[h.TokenID] = n + 1
		l.inWindow++
		return true
	}
	if l.dropped == 0 {
		l.dropStart = now
	}
	l.dropped++
	if !slices.Contains(l.ids, h.EventID) && len(l.ids) < winlogMaxListed {
		l.ids = append(l.ids, h.EventID)
	}
	if name := reportName(h.Account); name != "" && !slices.Contains(l.accounts, name) && len(l.accounts) < winlogMaxListed {
		l.accounts = append(l.accounts, name)
	}
	if winlogSeverityRank(h.Severity) > winlogSeverityRank(l.severity) {
		l.severity = h.Severity
	}
	return false
}

// take returns what was dropped, once a second of the agent's clock has
// passed since the first refusal (at once, when final), and starts
// counting afresh.
func (l *winlogLimiter) take(now time.Time, final bool) (winlogDropped, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dropped == 0 {
		return winlogDropped{}, false
	}
	if d := now.Sub(l.dropStart); !final && d < time.Second && d >= 0 {
		return winlogDropped{}, false
	}
	d := winlogDropped{Count: l.dropped, IDs: l.ids, Accounts: l.accounts, Severity: l.severity}
	sort.Ints(d.IDs)
	if d.Accounts == nil {
		d.Accounts = []string{}
	}
	l.dropped, l.ids, l.accounts, l.severity = 0, nil, nil, ""
	return d, true
}
