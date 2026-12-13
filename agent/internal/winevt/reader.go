// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The reading loop of a subscription, kept here (no build tag) over the
// eventLog interface so that it is tested on every platform; the Windows
// binding (winevt_windows.go) implements eventLog with wevtapi.dll.

const (
	// batchSize is how many events one EvtNext takes.
	batchSize = 16
	// saveEvery is the least time between two calls to Save.
	saveEvery = time.Second
	// prologSlack is room for what trimProlog removes (Windows writes
	// none of it).
	prologSlack = 256
	// eventUnits is the size of the buffer an event is rendered into, in
	// UTF-16 code units with the closing NUL. Every code unit is at least
	// one byte of UTF-8, so an event that does not fit is over MaxEventXML
	// and is skipped unread: nothing larger is ever allocated, whatever
	// size the API asks for.
	eventUnits = MaxEventXML + prologSlack + 1
	// bookmarkUnits is the most a bookmark is rendered into: 64 KiB, what
	// the agent's key store holds (a bookmark of one channel is a few
	// hundred bytes).
	bookmarkUnits = 64 << 10
	// maxRenderFailures is how many events in a row may fail to render
	// (for a reason other than size) before the subscription ends: each
	// is skipped, as one event Windows cannot render must not stop the
	// sensor for good, but a run of them means the reading is broken.
	maxRenderFailures = 16
)

// evtHandle is an EVT_HANDLE.
type evtHandle uintptr

// errDrained says the subscription has nothing more for now.
var errDrained = errors.New("no more events")

// errShort says a render buffer was too small; the size needed, in bytes,
// comes with it.
var errShort = errors.New("buffer too small")

// errStale says the subscription's position is gone from the log
// (ERROR_EVT_QUERY_RESULT_STALE, ERROR_EVT_QUERY_RESULT_INVALID_POSITION:
// the log was cleared or wrapped).
var errStale = errors.New("the log no longer holds the subscription's position")

// opener opens subscriptions to one channel and query.
type opener interface {
	// after subscribes with the first event after the one bookmark (a
	// stored rendering) names, and fails when the bookmark does not parse
	// or the log no longer holds that event (EvtSubscribeStrict).
	after(bookmark string) (eventLog, error)
	// fromNow subscribes with the events written from now on.
	fromNow() (eventLog, error)
}

// subscribeWith is Subscribe over op.
//
// A stored bookmark is used while the log holds its event. The position
// is lost when the subscription after the bookmark cannot be opened, or
// when a read answers that the log no longer holds the subscription's
// position (it was cleared, or wrapped past it), at its first read or
// later: then what was handled is saved, the subscription is closed, one
// to the events written from now on is opened, and Lost is called once it
// is open, before anything is read from it. A subscription from now on
// whose position is gone before it has given one event ends Subscribe
// with the error rather than loop; so does any other failure.
func subscribeWith(ctx context.Context, op opener, o Options, handle func([]byte)) error {
	var (
		log   eventLog
		err   error
		lost  bool      // the position was lost: say so once the next subscription is open
		fresh bool      // log reads from now on
		saved time.Time // when Save was last called, across subscriptions
	)
	if o.Bookmark != "" {
		if log, err = op.after(o.Bookmark); err != nil {
			log, lost = nil, true
		}
	}
	for {
		if log == nil {
			if ctx.Err() != nil {
				// What was handled is saved; the next start finds the
				// position gone and says so.
				return nil
			}
			if log, err = op.fromNow(); err != nil {
				return err
			}
			fresh = true
			if lost && o.Lost != nil {
				o.Lost()
			}
			lost = false
		}
		r := newReader(log, o, handle)
		r.saved = saved
		err = func() error {
			defer log.end()
			return r.run(ctx)
		}()
		saved = r.saved
		if !errors.Is(err, errStale) || (fresh && r.taken == 0) {
			return err
		}
		log, lost = nil, true
	}
}

// eventLog is one open subscription and its bookmark.
type eventLog interface {
	// wait returns when the subscription signals new events or after at
	// most a second, whichever comes first.
	wait() error
	// next fills events with the next ones in log order and says how
	// many; errDrained when there are no more now (with the last ones,
	// if any); an error wrapping errStale when the position is gone from
	// the log.
	next(events []evtHandle) (int, error)
	// reset clears the signal, once next has said errDrained.
	reset() error
	// render renders an event's XML into buf (UTF-16, NUL-terminated) and
	// returns the bytes used; errShort, with the bytes needed, if buf is
	// too small.
	render(event evtHandle, buf []uint16) (uint32, error)
	// renderBookmark does the same for the bookmark.
	renderBookmark(buf []uint16) (uint32, error)
	// update moves the bookmark to event.
	update(event evtHandle) error
	// close closes an event handle.
	close(event evtHandle)
	// end closes the subscription and its bookmark.
	end()
}

// reader reads one subscription. All of it runs on Subscribe's goroutine.
type reader struct {
	log    eventLog
	o      Options
	handle func([]byte)
	now    func() time.Time

	events      [batchSize]evtHandle
	buf         []uint16 // an event's XML as rendered, eventUnits long
	out         []byte   // the same as UTF-8, reused
	bookmarkBuf []uint16

	moved    bool      // the bookmark has moved since Save was last called
	skipped  int       // events skipped, not yet counted through Skipped
	saved    time.Time // when Save was last called
	failures int       // events in a row that failed to render
	taken    int       // events next has given
}

func newReader(log eventLog, o Options, handle func([]byte)) *reader {
	return &reader{
		log: log, o: o, handle: handle, now: time.Now,
		buf: make([]uint16, eventUnits), bookmarkBuf: make([]uint16, 512),
	}
}

// run reads until ctx is done (nil) or a call fails (its error). What has
// moved is given to Save before it returns, either way.
func (r *reader) run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			// A bookmark that cannot be rendered now means a replay of
			// what came since the last Save, which the API recognises.
			_ = r.progress(true)
			return nil
		}
		if err := r.log.wait(); err != nil {
			return r.fail(err)
		}
		// Read after a timeout too: an event written between the last
		// next and reset sets no new signal, and is read within a second.
		if err := r.drain(ctx); err != nil {
			return r.fail(err)
		}
		if err := r.progress(false); err != nil {
			return r.fail(err)
		}
	}
}

// fail reports what moved before the error, and returns the error.
func (r *reader) fail(err error) error {
	_ = r.progress(true)
	return err
}

// drain reads the subscription until it has nothing more (then the signal
// is reset, as the API asks) or ctx is done.
func (r *reader) drain(ctx context.Context) error {
	for ctx.Err() == nil {
		n, err := r.log.next(r.events[:])
		events := r.events[:max(0, min(n, len(r.events)))]
		drained := errors.Is(err, errDrained)
		if err != nil && !drained {
			for i, h := range events {
				r.log.close(h)
				events[i] = 0
			}
			return err
		}
		// The last events can come with the answer that there are no more:
		// they are handed on before the drain ends.
		r.taken += len(events)
		if len(events) > 0 {
			if err := r.batch(ctx, events); err != nil {
				return err
			}
			if err := r.progress(false); err != nil {
				return err
			}
		}
		if drained {
			return r.log.reset()
		}
	}
	return nil
}

// batch hands on each event, in order, and closes every handle, read or
// not (a panic in handle included). An event left unread by a cancelled
// ctx is read again on the next run: the bookmark is not past it.
func (r *reader) batch(ctx context.Context, events []evtHandle) error {
	defer func() {
		for i, h := range events {
			if h != 0 {
				r.log.close(h)
				events[i] = 0
			}
		}
	}()
	for i, h := range events {
		if ctx.Err() != nil {
			return nil
		}
		if err := r.one(h); err != nil {
			return err
		}
		r.log.close(h)
		events[i] = 0
	}
	return nil
}

// one hands on one event, or counts it as skipped when it is over the cap
// or cannot be rendered, and only then moves the bookmark past it. The
// maxRenderFailures-th render failure in a row ends the subscription
// instead, the bookmark before that event.
func (r *reader) one(h evtHandle) error {
	xml, ok, err := r.render(h)
	if err != nil {
		if r.failures++; r.failures >= maxRenderFailures {
			return fmt.Errorf("%d events in a row could not be rendered: %w", r.failures, err)
		}
		ok = false
	} else {
		r.failures = 0
	}
	if !ok {
		r.skipped++
	} else if r.handle != nil {
		r.handle(xml)
	}
	if err := r.log.update(h); err != nil {
		return err
	}
	r.moved = true
	return nil
}

// render returns the event's XML as UTF-8 without prolog, or ok false when
// it is larger than MaxEventXML.
func (r *reader) render(h evtHandle) (xml []byte, ok bool, err error) {
	used, err := r.log.render(h, r.buf)
	if errors.Is(err, errShort) {
		return nil, false, nil // over eventUnits, so over the cap
	}
	if err != nil {
		return nil, false, err
	}
	r.out = appendUTF8(r.out[:0], r.buf[:min(int(used/2), len(r.buf))])
	xml = trimProlog(r.out)
	if len(xml) > MaxEventXML {
		return nil, false, nil
	}
	return xml, true, nil
}

// progress counts the skipped events through Skipped, and gives Save the
// bookmark when it has moved: at most once every saveEvery, unless final.
func (r *reader) progress(final bool) error {
	if r.skipped > 0 {
		if r.o.Skipped != nil {
			r.o.Skipped(r.skipped)
		}
		r.skipped = 0
	}
	if !r.moved || (!final && !r.saved.IsZero() && r.now().Sub(r.saved) < saveEvery) {
		return nil
	}
	b, err := r.bookmark()
	if err != nil {
		return err
	}
	r.moved = false
	r.saved = r.now()
	if r.o.Save != nil {
		r.o.Save(b)
	}
	return nil
}

// bookmark renders the bookmark as UTF-8, growing its buffer up to
// bookmarkUnits.
func (r *reader) bookmark() (string, error) {
	for {
		used, err := r.log.renderBookmark(r.bookmarkBuf)
		if errors.Is(err, errShort) {
			need := int(used/2) + 1
			if need > bookmarkUnits || need <= len(r.bookmarkBuf) {
				return "", fmt.Errorf("EvtRender: a bookmark of %d bytes", used)
			}
			r.bookmarkBuf = make([]uint16, need)
			continue
		}
		if err != nil {
			return "", err
		}
		return string(appendUTF8(nil, r.bookmarkBuf[:min(int(used/2), len(r.bookmarkBuf))])), nil
	}
}
