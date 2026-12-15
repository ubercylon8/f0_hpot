// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"io"
	"sync/atomic"
)

// What the shell may spend. Lines of all a sensor's sessions run a few at
// a time (shellGate): a line that waits looks slow, as on a loaded host.
// Each session may move shellMaxWork bytes through its pipes and command
// substitutions and run shellMaxWorkLines lines; past either it is closed
// as a dropped connection.

const (
	shellMaxWork      = 32 << 20
	shellMaxWorkLines = 4096
)

// shellGate is a sensor's limit on shell lines running at once. A line
// holds it while it runs, and lets it go while it waits: for input, or in
// a pause.
type shellGate struct {
	slots   chan struct{}
	running atomic.Int64 // lines running now
	peak    atomic.Int64 // the most that ever ran at once
}

// newShellGate lets n lines run at once (at least one). The caller works
// n out: the shell does not look at the host.
func newShellGate(n int) *shellGate {
	return &shellGate{slots: make(chan struct{}, max(1, n))}
}

// acquire waits for a slot, or for ctx to end (false).
func (g *shellGate) acquire(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case g.slots <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	n := g.running.Add(1)
	for {
		p := g.peak.Load()
		if n <= p || g.peak.CompareAndSwap(p, n) {
			break
		}
	}
	return true
}

func (g *shellGate) release() {
	g.running.Add(-1)
	<-g.slots
}

// hold takes the session's slot for a line (with no gate, at once); false
// when the session ended while it waited.
func (e *shellEnv) hold() bool {
	if e.Gate == nil || e.holding {
		return true
	}
	if !e.Gate.acquire(e.Ctx) {
		return false
	}
	e.holding = true
	return true
}

// letGo gives the slot back.
func (e *shellEnv) letGo() {
	if e.holding {
		e.holding = false
		e.Gate.release()
	}
}

// idle runs f, which waits, without the slot, and takes it again after.
func (e *shellEnv) idle(f func()) {
	if !e.holding {
		f()
		return
	}
	e.letGo()
	defer e.hold()
	f()
}

// gateReader is a session's input: a read that waits lets the slot go.
type gateReader struct {
	r io.Reader
	e *shellEnv
}

func (g gateReader) Read(p []byte) (n int, err error) {
	g.e.idle(func() { n, err = g.r.Read(p) })
	return n, err
}

// spend counts n bytes moved through a pipe or a substitution; past the
// session's budget the session is dropped.
func (e *shellEnv) spend(n int) {
	e.work += int64(n)
	if e.work > shellMaxWork {
		e.dropped = true
	}
}

// spendLine counts one line run, or read into a here-document.
func (e *shellEnv) spendLine() {
	e.workLines++
	if e.workLines > shellMaxWorkLines {
		e.dropped = true
	}
}
