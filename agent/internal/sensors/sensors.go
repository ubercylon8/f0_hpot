// Package sensors implements honeypot services and local canary sensors.
// Each sensor reports trigger events through a shared callback.
package sensors

import (
	"context"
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
	// It must release its listeners/tickers before returning, so the next
	// generation can bind the same ports.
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

// Generation bookkeeping: StartAll replaces the running set wholesale, so the
// previous generation must be stopped and *waited for* before the new one
// binds. Without the wait, the old listeners keep their ports and every
// re-deploy leaves the new sensors dying with "address already in use".
var (
	runMu     sync.Mutex
	runCancel context.CancelFunc
	runWG     *sync.WaitGroup
)

// shutdownGrace bounds how long we wait for a generation to release its
// ports. A wedged sensor must not stall the heartbeat loop forever.
const shutdownGrace = 10 * time.Second

// StartAll stops the currently running sensors, waits for them to release
// their resources, then launches every enabled spec. Failures are logged and
// recorded in States, not fatal: each start goroutine runs under recover(),
// and the context it hands to Start carries the spec's run record.
func StartAll(specs []SensorSpec, report Reporter) {
	runMu.Lock()
	defer runMu.Unlock()

	stopCurrentLocked()

	ctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	runCancel, runWG = cancel, wg

	records := make([]*runRecord, 0, len(specs))
	for _, spec := range specs {
		if !spec.Enabled {
			continue
		}
		rec := newRunRecord(spec.ID, spec.Kind)
		records = append(records, rec)
		sensor, ok := Lookup(spec.Kind)
		if !ok {
			log.Printf("sensor %q not available in this build", spec.Kind)
			rec.fail(fmt.Sprintf("sensor %q not available in this build", spec.Kind))
			continue
		}
		wg.Add(1)
		go func(rec *runRecord, sensor Sensor, cfg map[string]interface{}) {
			defer wg.Done()
			runStart(ctx, rec, sensor, cfg, report)
		}(rec, sensor, spec.Config)
	}
	setGeneration(records)
}

// StopAll shuts the running sensors down and waits for them.
func StopAll() {
	runMu.Lock()
	defer runMu.Unlock()
	stopCurrentLocked()
}

func stopCurrentLocked() {
	if runCancel == nil {
		return
	}
	runCancel()
	done := make(chan struct{})
	go func() {
		runWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		log.Printf("sensors: shutdown timed out after %s; ports may still be held", shutdownGrace)
	}
	runCancel, runWG = nil, nil
	setGeneration(nil)
}

// UpdateIDs gives the running generation's records the ids of specs, which
// must be the running set again (same kinds, enabled flags and config)
// with only the console's ids changed. Records and enabled specs are
// matched by position. If the enabled specs do not line up with the
// records, in number or kind, nothing changes: a wrong id would report
// one sensor's state as another's.
func UpdateIDs(specs []SensorSpec) {
	enabled := make([]SensorSpec, 0, len(specs))
	for _, s := range specs {
		if s.Enabled {
			enabled = append(enabled, s)
		}
	}
	genMu.Lock()
	defer genMu.Unlock()
	if len(enabled) != len(genRecords) {
		return
	}
	for i, r := range genRecords {
		if r.snapshot().Kind != enabled[i].Kind {
			return
		}
	}
	for i, r := range genRecords {
		r.setID(enabled[i].ID)
	}
}
