// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Sensors parse attacker-controlled bytes. A panic in one connection
// handler must not take down the agent and every other honeypot on the
// host, so every handler and every sensor's start goroutine runs under
// recover(), and what was recovered is counted against the sensor so the
// console can see it.

// SensorState is how one running sensor is doing.
type SensorState struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	State  string `json:"state"`           // "running" | "failed"
	Error  string `json:"error,omitempty"` // at most 500 bytes
	Panics int    `json:"panics"`
}

const (
	stateRunning = "running"
	stateFailed  = "failed"

	maxStateError = 500
)

// runRecord is the state of one run of an enabled spec: from its start to
// its stop. The sensor's goroutines reach it through the context Apply
// hands to Start.
type runRecord struct {
	mu    sync.Mutex
	state SensorState
}

func newRunRecord(id, kind string) *runRecord {
	return &runRecord{state: SensorState{ID: id, Kind: kind, State: stateRunning}}
}

func (r *runRecord) fail(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.State = stateFailed
	r.state.Error = truncateUTF8(msg, maxStateError)
}

// resume marks the sensor running again after a failure it got over
// while it kept going (a planted file that was in use, say).
func (r *runRecord) resume() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.State = stateRunning
	r.state.Error = ""
}

func (r *runRecord) countPanic() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Panics++
}

func (r *runRecord) snapshot() SensorState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// The running sensors' records, in the order of the enabled specs last
// applied. Kept apart from runMu so States does not wait for a slow
// shutdown.
var (
	orderMu sync.Mutex
	order   []*runRecord
)

func setOrder(records []*runRecord) {
	orderMu.Lock()
	defer orderMu.Unlock()
	order = records
}

// States returns one entry per enabled spec last applied, in its order.
func States() []SensorState {
	orderMu.Lock()
	defer orderMu.Unlock()
	out := make([]SensorState, 0, len(order))
	for _, r := range order {
		out = append(out, r.snapshot())
	}
	return out
}

type runRecordKey struct{}

func withRecord(ctx context.Context, r *runRecord) context.Context {
	return context.WithValue(ctx, runRecordKey{}, r)
}

func recordFrom(ctx context.Context) *runRecord {
	r, _ := ctx.Value(runRecordKey{}).(*runRecord)
	return r
}

// guardConn runs fn, one connection's handler. A panic is logged with its
// stack and counted against the sensor in ctx; it goes no further. The
// caller closes the connection.
func guardConn(ctx context.Context, kind string, fn func()) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("[%s] recovered panic in connection handler: %v\n%s", kind, v, debug.Stack())
			if r := recordFrom(ctx); r != nil {
				r.countPanic()
			}
		}
	}()
	fn()
}

// stoppedUnexpectedly is the state error of a sensor whose Start returned
// nil while it was not being stopped, without saying why.
const stoppedUnexpectedly = "the sensor stopped unexpectedly"

// runStart runs a sensor's Start under recover() and records how it ended:
// a panic, an error, or a return while it was not being stopped marks it
// failed, and crashed says so. A sensor that returned nil after marking
// itself failed (a deleted bait) stopped on purpose, having said why: that
// is not a crash. crashes decides which crashes are logged.
func runStart(ctx context.Context, rec *runRecord, sensor Sensor, cfg map[string]interface{}, report Reporter, crashes *crashLog) (crashed bool) {
	defer func() {
		if v := recover(); v != nil {
			msg := fmt.Sprintf("panic: %v", v)
			if crashes.say(msg) {
				if crashes.firstStack(msg) {
					log.Printf("sensor %s panicked: %v\n%s", sensor.Name(), v, debug.Stack())
				} else {
					log.Printf("sensor %s panicked: %v (its stack was logged before)", sensor.Name(), v)
				}
			}
			rec.countPanic()
			rec.fail(msg)
			crashed = true
		}
	}()
	err := sensor.Start(withRecord(ctx, rec), cfg, report)
	if err == nil {
		if ctx.Err() != nil || rec.snapshot().State == stateFailed {
			return false
		}
		if crashes.say(stoppedUnexpectedly) {
			log.Printf("sensor %s stopped unexpectedly", sensor.Name())
		}
		rec.fail(stoppedUnexpectedly)
		return true
	}
	if ctx.Err() != nil {
		log.Printf("sensor %s stopped: %v", sensor.Name(), err)
		return false
	}
	if crashes.say(err.Error()) {
		log.Printf("sensor %s failed: %v", sensor.Name(), err)
	}
	rec.fail(err.Error())
	return true
}

// guardHTTP runs each request under guardConn. net/http would recover a
// panic itself, but neither count it nor tell anyone; after counting, the
// request is aborted so net/http closes that connection only.
func guardHTTP(ctx context.Context, kind string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		completed := false
		guardConn(ctx, kind, func() {
			h.ServeHTTP(w, r)
			completed = true
		})
		if !completed {
			panic(http.ErrAbortHandler)
		}
	})
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// maxReportName is the most bytes of a name a client sent (a user, a
// domain, a host, a client version) that a report or a log line carries.
const maxReportName = 64

// reportName is a name a client sent as reports and log lines carry it:
// reportText at most maxReportName bytes.
func reportName(s string) string {
	return reportText(s, maxReportName)
}

// reportText is text a client sent, cleaned for a report or a log line:
// control characters (C0, DEL, C1), Unicode format characters (category
// Cf: bidirectional overrides, zero-width spaces, the byte order mark) and
// each byte that is not part of a UTF-8 character shown as one '?', at
// most n bytes, cut on a character boundary. The cleaned text is never
// longer than s: what fits in n bytes before is not cut after.
func reportText(s string, n int) string {
	var b strings.Builder
	b.Grow(min(len(s), n))
	for i := 0; i < len(s) && b.Len() < n; {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size <= 1 || r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			b.WriteByte('?')
			continue
		}
		if b.Len()+size > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
