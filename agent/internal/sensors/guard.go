// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"sync"
	"unicode/utf8"
)

// Sensors parse attacker-controlled bytes. A panic in one connection
// handler must not take down the agent and every other honeypot on the
// host, so every handler and every sensor's start goroutine runs under
// recover(), and what was recovered is counted against the sensor so the
// console can see it.

// SensorState is how one sensor of the running generation is doing.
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

// runRecord is the state of one enabled spec in one generation. The
// sensor's goroutines reach it through the context StartAll hands to Start.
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

func (r *runRecord) setID(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.ID = id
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

// The running generation's records, in the order of its enabled specs.
// Kept apart from runMu so States does not wait for a slow shutdown.
var (
	genMu      sync.Mutex
	genRecords []*runRecord
)

func setGeneration(records []*runRecord) {
	genMu.Lock()
	defer genMu.Unlock()
	genRecords = records
}

// States returns one entry per enabled spec of the running generation.
func States() []SensorState {
	genMu.Lock()
	defer genMu.Unlock()
	out := make([]SensorState, 0, len(genRecords))
	for _, r := range genRecords {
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

// runStart runs a sensor's Start under recover() and records how it ended:
// a panic, or an error while its generation is still live, marks it failed.
func runStart(ctx context.Context, rec *runRecord, sensor Sensor, cfg map[string]interface{}, report Reporter) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("sensor %s panicked: %v\n%s", sensor.Name(), v, debug.Stack())
			rec.countPanic()
			rec.fail(fmt.Sprintf("panic: %v", v))
		}
	}()
	err := sensor.Start(withRecord(ctx, rec), cfg, report)
	if err == nil {
		return
	}
	if ctx.Err() != nil {
		log.Printf("sensor %s stopped: %v", sensor.Name(), err)
		return
	}
	log.Printf("sensor %s failed: %v", sensor.Name(), err)
	rec.fail(err.Error())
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
