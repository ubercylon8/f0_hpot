// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winevt

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows Event Log API (winevt.h), from wevtapi.dll in System32 and
// nothing else: a pull subscription (EvtSubscribe with a signal event,
// EvtNext), the XML of each event (EvtRender), a bookmark (EvtCreateBookmark,
// EvtUpdateBookmark, EvtRender) and EvtClose. golang.org/x/sys/windows has
// no wrappers for them. Every call goes through LazyProc.Call; the pointers
// handed over are converted in the call's own argument list (Call is
// go:uintptrescapes) and kept alive past it; the API is given no Go pointer
// it keeps (no context, no callback: the push model's callback would run
// on a Windows thread, not the goroutine the contract promises).
// guard_test.go and Semgrep's winevt-* rules hold this file to that list.
var (
	wevtapi               = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe      = wevtapi.NewProc("EvtSubscribe")
	procEvtNext           = wevtapi.NewProc("EvtNext")
	procEvtRender         = wevtapi.NewProc("EvtRender")
	procEvtClose          = wevtapi.NewProc("EvtClose")
	procEvtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")
	procEvtUpdateBookmark = wevtapi.NewProc("EvtUpdateBookmark")
)

const (
	// EVT_SUBSCRIBE_FLAGS. With EvtSubscribeStrict, a subscription after
	// a bookmark whose event the log no longer holds fails (ERROR_NOT_FOUND)
	// rather than starting, silently, after the event closest to it.
	evtSubscribeToFutureEvents     = 1
	evtSubscribeStartAfterBookmark = 3
	evtSubscribeStrict             = 0x10000
	// EVT_RENDER_FLAGS.
	evtRenderEventXML = 1
	evtRenderBookmark = 2

	// waitMillis is how long one wait on the signal lasts: how soon a
	// cancelled ctx is seen, and how often the log is read with no signal.
	waitMillis = 1000
)

// Open returns the event log source of this platform.
func Open() Subscribe { return subscribe }

func subscribe(ctx context.Context, o Options, handle func(xml []byte)) error {
	if ctx.Err() != nil {
		return nil
	}
	for _, p := range []*windows.LazyProc{procEvtSubscribe, procEvtNext, procEvtRender, procEvtClose, procEvtCreateBookmark, procEvtUpdateBookmark} {
		if err := p.Find(); err != nil {
			return err
		}
	}
	channel, err := windows.UTF16PtrFromString(o.Channel)
	if err != nil {
		return fmt.Errorf("event log channel: %w", err)
	}
	var query *uint16 // nil: every event
	if o.Query != "" {
		if query, err = windows.UTF16PtrFromString(o.Query); err != nil {
			return fmt.Errorf("event log query: %w", err)
		}
	}
	// Manual reset, signalled at first so that the first wait reads at
	// once.
	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return fmt.Errorf("CreateEvent: %w", err)
	}
	// Run after every subscription is closed (subscribeWith closes each
	// before it returns, panics included): the signal they set is closed
	// last, and the strings they were given stay alive until then.
	defer windows.CloseHandle(signal)
	defer runtime.KeepAlive(channel)
	defer runtime.KeepAlive(query)
	return subscribeWith(ctx, &winOpener{signal: signal, channel: channel, query: query}, o, handle)
}

// winOpener opens subscriptions to one channel and query, all setting one
// signal.
type winOpener struct {
	signal         windows.Handle
	channel, query *uint16
}

func (op *winOpener) after(stored string) (eventLog, error) {
	bookmark, err := createBookmark(stored)
	if err != nil {
		return nil, err
	}
	sub, err := evtSubscribe(op.signal, op.channel, op.query, bookmark, evtSubscribeStartAfterBookmark|evtSubscribeStrict)
	if err != nil {
		evtClose(bookmark)
		return nil, err
	}
	return &winLog{sub: sub, bookmark: bookmark, signal: op.signal}, nil
}

func (op *winOpener) fromNow() (eventLog, error) {
	bookmark, err := evtCreateBookmark(nil)
	if err != nil {
		return nil, err
	}
	sub, err := evtSubscribe(op.signal, op.channel, op.query, 0, evtSubscribeToFutureEvents)
	if err != nil {
		evtClose(bookmark)
		return nil, err
	}
	return &winLog{sub: sub, bookmark: bookmark, signal: op.signal}, nil
}

// winLog is the eventLog of one subscription.
type winLog struct {
	sub, bookmark evtHandle
	signal        windows.Handle
}

func (l *winLog) wait() error {
	w, err := windows.WaitForSingleObject(l.signal, waitMillis)
	if err != nil {
		return fmt.Errorf("WaitForSingleObject: %w", err)
	}
	if w != windows.WAIT_OBJECT_0 && w != uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("WaitForSingleObject: unexpected result %#x", w)
	}
	return nil
}

func (l *winLog) reset() error {
	if err := windows.ResetEvent(l.signal); err != nil {
		return fmt.Errorf("ResetEvent: %w", err)
	}
	return nil
}

func (l *winLog) next(events []evtHandle) (int, error) { return evtNext(l.sub, events) }

func (l *winLog) render(event evtHandle, buf []uint16) (uint32, error) {
	return evtRender(event, evtRenderEventXML, buf)
}

func (l *winLog) renderBookmark(buf []uint16) (uint32, error) {
	return evtRender(l.bookmark, evtRenderBookmark, buf)
}

func (l *winLog) update(event evtHandle) error { return evtUpdateBookmark(l.bookmark, event) }

func (l *winLog) close(event evtHandle) { evtClose(event) }

func (l *winLog) end() {
	evtClose(l.sub)
	evtClose(l.bookmark)
	l.sub, l.bookmark = 0, 0
}

// failed is the error of a call that returned failure: the call's own
// last error (never read again with GetLastError).
func failed(name string, err error) error {
	var e windows.Errno
	if errors.As(err, &e) && e == 0 {
		return fmt.Errorf("%s failed", name)
	}
	return fmt.Errorf("%s: %w", name, err)
}

func evtSubscribe(signal windows.Handle, channel, query *uint16, bookmark evtHandle, flags uint32) (evtHandle, error) {
	r, _, err := procEvtSubscribe.Call(
		0, // the local computer
		uintptr(signal),
		uintptr(unsafe.Pointer(channel)),
		uintptr(unsafe.Pointer(query)),
		uintptr(bookmark),
		0, // no context
		0, // no callback: the pull model
		uintptr(flags))
	runtime.KeepAlive(channel)
	runtime.KeepAlive(query)
	if r == 0 {
		return 0, failed("EvtSubscribe", err)
	}
	return evtHandle(r), nil
}

// evtNext fills events from the subscription without waiting, and says how
// many it set; errDrained when there are none now.
func evtNext(sub evtHandle, events []evtHandle) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	var n uint32
	r, _, err := procEvtNext.Call(
		uintptr(sub),
		uintptr(len(events)),
		uintptr(unsafe.Pointer(&events[0])),
		0, // no timeout
		0, // reserved
		uintptr(unsafe.Pointer(&n)))
	runtime.KeepAlive(events)
	if r == 0 {
		// ERROR_NO_MORE_ITEMS is the documented end; some systems answer
		// an empty poll with ERROR_INVALID_OPERATION, and a zero timeout
		// could end in ERROR_TIMEOUT: with nothing returned, both are the
		// same "nothing now".
		var e windows.Errno
		if errors.As(err, &e) && e == windows.ERROR_NO_MORE_ITEMS {
			// Any handles set with it are the last ones: handed on.
			return min(int(n), len(events)), errDrained
		}
		if errors.As(err, &e) && n == 0 && (e == windows.ERROR_INVALID_OPERATION || e == windows.ERROR_TIMEOUT) {
			return 0, errDrained
		}
		if errors.As(err, &e) && (e == windows.ERROR_EVT_QUERY_RESULT_STALE || e == windows.ERROR_EVT_QUERY_RESULT_INVALID_POSITION) {
			return min(int(n), len(events)), fmt.Errorf("%w: %w", errStale, failed("EvtNext", err))
		}
		// Handles set with a failure, if any, are closed unread.
		return min(int(n), len(events)), failed("EvtNext", err)
	}
	return min(int(n), len(events)), nil
}

// evtRender renders h as XML (an event or a bookmark, by flags) into buf,
// and returns the bytes used, with the closing NUL; errShort when buf is
// too small, with the bytes it needs.
func evtRender(h evtHandle, flags uint32, buf []uint16) (uint32, error) {
	var used, properties uint32
	r, _, err := procEvtRender.Call(
		0, // no render context: XML
		uintptr(h),
		uintptr(flags),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(unsafe.SliceData(buf))),
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&properties)))
	runtime.KeepAlive(buf)
	if r == 0 {
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return used, errShort
		}
		return 0, failed("EvtRender", err)
	}
	return used, nil
}

// createBookmark makes a bookmark from a stored rendering.
func createBookmark(stored string) (evtHandle, error) {
	x, err := windows.UTF16PtrFromString(stored)
	if err != nil {
		return 0, err
	}
	return evtCreateBookmark(x)
}

// evtCreateBookmark makes a bookmark from xml, or an empty one for nil.
func evtCreateBookmark(xml *uint16) (evtHandle, error) {
	r, _, err := procEvtCreateBookmark.Call(uintptr(unsafe.Pointer(xml)))
	runtime.KeepAlive(xml)
	if r == 0 {
		return 0, failed("EvtCreateBookmark", err)
	}
	return evtHandle(r), nil
}

func evtUpdateBookmark(bookmark, event evtHandle) error {
	r, _, err := procEvtUpdateBookmark.Call(uintptr(bookmark), uintptr(event))
	if r == 0 {
		return failed("EvtUpdateBookmark", err)
	}
	return nil
}

func evtClose(h evtHandle) {
	if h != 0 {
		_, _, _ = procEvtClose.Call(uintptr(h))
	}
}
