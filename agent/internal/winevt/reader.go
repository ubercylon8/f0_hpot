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
)

// evtHandle is an EVT_HANDLE.
type evtHandle uintptr

// errDrained says the subscription has nothing more for now.
var errDrained = errors.New("no more events")

// errShort says a render buffer was too small; the size needed, in bytes,
// comes with it.
var errShort = errors.New("buffer too small")

// eventLog is one open subscription and its bookmark.
type eventLog interface {
	// wait returns when the subscription signals new events or after at
	// most a second, whichever comes first.
	wait() error
	// next fills events with the next ones in log order and says how
	// many; errDrained when there are none now.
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

	moved   bool      // the bookmark has moved since Save was last called
	skipped int       // events over the cap not yet counted through Skipped
	saved   time.Time // when Save was last called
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
		if errors.Is(err, errDrained) {
			return r.log.reset()
		}
		if err != nil {
			return err
		}
		if err := r.batch(ctx, r.events[:min(n, len(r.events))]); err != nil {
			return err
		}
		if err := r.progress(false); err != nil {
			return err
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

// one hands on one event, or counts it as skipped when it is over the cap,
// and only then moves the bookmark past it.
func (r *reader) one(h evtHandle) error {
	xml, ok, err := r.render(h)
	if err != nil {
		return err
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
