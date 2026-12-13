// Package sensors implements honeypot services and local canary sensors.
// Each sensor reports trigger events through a shared callback.
package sensors

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"
)

// Trigger is what a sensor emits when someone touches the honeypot.
type Trigger struct {
	Sensor   string
	TokenID  string
	Severity string // low | medium | high
	Detail   map[string]interface{}
	SeenAt   time.Time
	// EventID is the incident's eventId. "" lets the spool draw one; a
	// sensor that can name its event (a log record) sets it, so the same
	// event reported again is a duplicate at the API.
	EventID string
}

// Reporter delivers triggers to the console pipeline.
type Reporter func(Trigger)

// Sensor is one runnable deception component.
type Sensor interface {
	Name() string
	// Start runs the sensor and blocks until it fails or ctx is cancelled.
	// It must release its listeners/tickers before returning, so a sensor
	// started after it can bind the same ports.
	Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error
}

var (
	mu       sync.Mutex
	registry = map[string]Sensor{}
)

func Register(s Sensor) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[s.Name()]; dup {
		panic(fmt.Sprintf("sensor %q registered twice", s.Name()))
	}
	registry[s.Name()] = s
}

func Lookup(name string) (Sensor, bool) {
	mu.Lock()
	defer mu.Unlock()
	s, ok := registry[name]
	return s, ok
}

// SensorSpec mirrors the server-delivered sensor configuration.
type SensorSpec struct {
	ID      string                 `json:"id"`
	Kind    string                 `json:"kind"`
	Enabled bool                   `json:"enabled"`
	Config  map[string]interface{} `json:"config"`
}

// A running sensor: one enabled spec, started once and stopped once. Each
// run has its own context, so stopping one leaves the others, and their
// sessions, as they are.
type running struct {
	spec   SensorSpec
	key    string // SpecKey(spec)
	rec    *runRecord
	cancel context.CancelFunc
	done   chan struct{} // closed when its Start has returned
	// crashed is set before done is closed: its Start returned an error
	// or panicked while it was not being stopped.
	crashed bool
}

// The running sensors, by the id of their spec (or its place, see Apply):
// Apply and StopAll change them, one at a time.
var (
	runMu sync.Mutex
	runs  map[string]*running
)

// shutdownGrace bounds how long Apply and StopAll wait for the sensors
// they stop to release their ports. A wedged sensor must not stall the
// heartbeat loop forever.
const shutdownGrace = 10 * time.Second

// Apply brings the running sensors in line with specs and says how many it
// kept, stopped and started. Only enabled specs run. A running sensor whose
// spec is delivered again (the same id) with the same SpecKey is kept, its
// record, panic count and sessions untouched, unless it crashed (its Start
// returned an error, a port in use say, or panicked): that one gets
// another start. Every other running sensor (one changed, disabled or no
// longer delivered) is stopped, all of them at once, and waited for up to
// shutdownGrace, so a port one frees is free before any sensor starts;
// then the new and changed ones start. A start
// that fails, or panics, is logged and recorded in States, not fatal: each
// runs under recover(), and the context Start is handed carries its
// record. States then lists the enabled specs in their delivered order.
//
// A spec is matched by its id. One without an id (a console that assigns
// none), or whose id an earlier spec of the delivery has, is matched by
// its place among the enabled specs instead.
func Apply(specs []SensorSpec, report Reporter) (kept, stopped, started int) {
	runMu.Lock()
	defer runMu.Unlock()

	type wanted struct {
		slot string
		spec SensorSpec
		key  string
	}
	var want []wanted
	seen := map[string]bool{}
	for _, spec := range specs {
		if !spec.Enabled {
			continue
		}
		slot := spec.ID
		if slot == "" || seen[slot] {
			// Not a console id (they have no NUL), so never one's slot.
			slot = fmt.Sprintf("\x00#%d", len(want))
		}
		seen[slot] = true
		want = append(want, wanted{slot: slot, spec: spec, key: SpecKey(spec)})
	}

	next := make(map[string]*running, len(want))
	for _, w := range want {
		if r := runs[w.slot]; r != nil && w.key != "" && r.key == w.key && !r.hasCrashed() {
			next[w.slot] = r
		}
	}
	var stopping []*running
	for slot, r := range runs {
		if next[slot] != r {
			stopping = append(stopping, r)
		}
	}
	stopRuns(stopping)

	records := make([]*runRecord, 0, len(want))
	for _, w := range want {
		r := next[w.slot]
		if r != nil {
			kept++
		} else {
			r = startRun(w.spec, w.key, report)
			next[w.slot] = r
			started++
		}
		records = append(records, r.rec)
	}
	runs = next
	setOrder(records)
	return kept, len(stopping), started
}

// hasCrashed says whether r's run has ended in a crash. A sensor that
// shows failed while its run goes on (a planted file in use, a log
// subscription retried) gets over it by itself, and is kept; so is one
// that stopped itself after saying why (a deleted bait, which the agent
// does not plant again by itself), and one whose kind is not in this
// build, which another start would not change.
func (r *running) hasCrashed() bool {
	select {
	case <-r.done:
		return r.crashed
	default:
		return false
	}
}

// startRun starts spec's sensor under a context of its own.
func startRun(spec SensorSpec, key string, report Reporter) *running {
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{spec: spec, key: key, rec: newRunRecord(spec.ID, spec.Kind), cancel: cancel, done: make(chan struct{})}
	sensor, ok := Lookup(spec.Kind)
	if !ok {
		msg := fmt.Sprintf("sensor %q not available in this build", spec.Kind)
		log.Print(msg)
		r.rec.fail(msg)
		close(r.done)
		return r
	}
	go func() {
		defer close(r.done)
		r.crashed = runStart(ctx, r.rec, sensor, spec.Config, report)
	}()
	return r
}

// stopRuns cancels every run of rs, then waits for them all, up to
// shutdownGrace in all.
func stopRuns(rs []*running) {
	if len(rs) == 0 {
		return
	}
	for _, r := range rs {
		r.cancel()
	}
	grace := time.NewTimer(shutdownGrace)
	defer grace.Stop()
	for _, r := range rs {
		select {
		case <-r.done:
		case <-grace.C:
			log.Printf("sensors: shutdown timed out after %s; ports may still be held", shutdownGrace)
			return
		}
	}
}

// StopAll shuts the running sensors down and waits for them.
func StopAll() {
	runMu.Lock()
	defer runMu.Unlock()
	stopping := make([]*running, 0, len(runs))
	for _, r := range runs {
		stopping = append(stopping, r)
	}
	stopRuns(stopping)
	runs = nil
	setOrder(nil)
}

// SpecKey is what decides whether a delivered spec is the one running: its
// kind, enabled flag and config, JSON-encoded (encoding/json sorts map
// keys, so equal configs encode the same), with each token file that
// carries its sha256 compared without its data. The id is not part of it.
// "" when the spec cannot be encoded: equal to nothing.
func SpecKey(s SensorSpec) string {
	b, err := json.Marshal(struct {
		Kind    string                 `json:"kind"`
		Enabled bool                   `json:"enabled"`
		Config  map[string]interface{} `json:"config"`
	}{s.Kind, s.Enabled, comparableConfig(s.Config)})
	if err != nil {
		return ""
	}
	return string(b)
}

// comparableConfig is cfg as SpecKey compares it: a token file that
// carries its sha256 without its data. The hash names the bytes, and the
// bytes may or may not have come with the heartbeat, so they are not
// compared (nor encoded on every beat). cfg is not changed.
func comparableConfig(cfg map[string]interface{}) map[string]interface{} {
	entries, ok := cfg["files"].([]interface{})
	if !ok {
		return cfg
	}
	files := make([]interface{}, len(entries))
	for i, e := range entries {
		files[i] = e
		m, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		if _, hashed := m["sha256"]; !hashed {
			continue
		}
		f := make(map[string]interface{}, len(m))
		for k, v := range m {
			if k != "data" {
				f[k] = v
			}
		}
		files[i] = f
	}
	out := make(map[string]interface{}, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	out["files"] = files
	return out
}
