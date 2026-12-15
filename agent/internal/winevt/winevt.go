// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// Package winevt reads the Windows event log: a subscription to one
// channel, delivering each event as the XML Windows renders for it, and a
// bookmark so a restart picks up where the last run stopped. This file is
// the contract, the same on every platform; the Windows binding is the
// only code of the agent that calls wevtapi.dll, and on other platforms
// Open returns a Subscribe that fails with ErrUnsupported.
package winevt

import (
	"context"
	"errors"
)

// MaxEventXML is the largest rendered event delivered to a handler, in
// bytes of UTF-8. A larger event is not delivered: it is counted through
// Options.Skipped, and the bookmark moves past it.
const MaxEventXML = 64 << 10

// ErrUnsupported is what Subscribe returns where there is no Windows event
// log.
var ErrUnsupported = errors.New("the Windows event log is not available on this platform")

// Options says what to subscribe to and where to report progress. Every
// callback may be nil.
type Options struct {
	// Channel is the log to read ("Security").
	Channel string
	// Query is an XPath query over the channel's events. The caller builds
	// it from event ids only: nothing an event carries is ever put in it.
	Query string
	// Bookmark is where to start: "" means with the events written from
	// now on; otherwise the subscription starts with the first event after
	// the one the bookmark names. It is a value an earlier Save was given,
	// and is opaque to the caller.
	Bookmark string
	// Save is given the bookmark of the last event handled (or skipped),
	// once handle has returned for it and for every event before it. It is
	// called at most once a second while events arrive, and once more
	// before Subscribe returns if anything was handled or skipped since
	// the last call; never when nothing has moved.
	Save func(bookmark string)
	// Lost says the position was lost and reading continued with the
	// events written from now on: the stored bookmark could not be used
	// (it is malformed, or names an event the log no longer holds: the log
	// was cleared or has wrapped past it), or the log lost the running
	// subscription's position later (cleared, or wrapped past a reader
	// that fell behind). It is called each time the position was lost,
	// once for each loss, after the subscription from now on is open and
	// before anything is read from it; on the caller's goroutine, never
	// while handle is running. What was handled before a loss has been
	// given to Save first. If that subscription from now on cannot be
	// opened, Subscribe returns its error and Lost is not called.
	Lost func()
	// Skipped counts events that were not delivered (n >= 1), the bookmark
	// moving past them: their rendering is larger than MaxEventXML, or
	// Windows could not render them. A run of 16 events in a row that
	// cannot be rendered ends Subscribe with the error instead.
	Skipped func(n int)
}

// Subscribe reads o.Channel's events that match o.Query, in the order the
// log holds them, and calls handle once per event with its rendered XML:
// UTF-8 (an unpaired UTF-16 surrogate becomes U+FFFD), no byte order mark,
// at most MaxEventXML bytes. The slice is valid only during the call.
//
// handle, Save, Lost and Skipped are all called from the goroutine that
// called Subscribe, one at a time and never after it returns, so they need
// no lock among themselves. handle should return quickly: events wait in
// the log while it runs.
//
// Subscribe blocks until ctx is done (it returns nil) or the subscription
// fails (it returns the error, and the caller may start again from the
// last bookmark it saved).
type Subscribe func(ctx context.Context, o Options, handle func(xml []byte)) error
