package main

import (
	"context"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/sensors"
)

// The Windows manifest key carries a .exe suffix. Omitting it meant the
// Windows entry was never requested and self-update was a silent no-op.
func TestReleaseArtifactNameMatchesTheManifestKey(t *testing.T) {
	name := releaseArtifactName()
	if !strings.HasPrefix(name, "f0-deception-agent-"+runtime.GOOS+"-"+runtime.GOARCH) {
		t.Fatalf("unexpected artifact name: %s", name)
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		t.Fatalf("windows artifact name lacks .exe: %s", name)
	}
	if runtime.GOOS != "windows" && strings.HasSuffix(name, ".exe") {
		t.Fatalf("non-windows artifact name has .exe: %s", name)
	}
}

// countingSensor counts its starts and runs until stopped.
type countingSensor struct{ starts *atomic.Int32 }

func (countingSensor) Name() string { return "test_counting" }

func (s countingSensor) Start(ctx context.Context, _ map[string]interface{}, _ sensors.Reporter) error {
	s.starts.Add(1)
	<-ctx.Done()
	return nil
}

var testStarts atomic.Int32

// An id the console assigns or changes is bookkeeping: restarting would
// drop every open honeypot session for nothing. The running sensors keep
// running and the next heartbeat reports them under the new ids.
func TestAnIDChangeAloneDoesNotRestartSensors(t *testing.T) {
	if _, ok := sensors.Lookup("test_counting"); !ok {
		sensors.Register(countingSensor{starts: &testStarts})
	}
	t.Cleanup(sensors.StopAll)
	before := testStarts.Load()
	noop := func(sensors.Trigger) {}

	first := []api.SensorSpec{
		{ID: "sns_1", Kind: "test_counting", Enabled: true, Config: map[string]interface{}{"port": float64(2222)}},
		{ID: "sns_2", Kind: "test_counting", Enabled: false, Config: map[string]interface{}{}},
	}
	current := syncSensors(nil, first, "agt_x", noop)
	waitStarts(t, before+1)
	if got := sensors.States(); len(got) != 1 || got[0].ID != "sns_1" {
		t.Fatalf("States() = %+v, want one entry with id sns_1", got)
	}

	renamed := []api.SensorSpec{
		{ID: "sns_9", Kind: "test_counting", Enabled: true, Config: map[string]interface{}{"port": float64(2222)}},
		{ID: "sns_8", Kind: "test_counting", Enabled: false, Config: map[string]interface{}{}},
	}
	if !specsEqual(first, renamed) {
		t.Fatal("specsEqual must ignore ids")
	}
	current = syncSensors(current, renamed, "agt_x", noop)
	time.Sleep(20 * time.Millisecond)
	if n := testStarts.Load() - before; n != 1 {
		t.Fatalf("sensors started %d times; an id change alone must not restart them", n)
	}
	if got := sensors.States(); len(got) != 1 || got[0].ID != "sns_9" {
		t.Fatalf("States() = %+v, want the new id sns_9", got)
	}

	// A config change still restarts.
	changed := []api.SensorSpec{
		{ID: "sns_9", Kind: "test_counting", Enabled: true, Config: map[string]interface{}{"port": float64(2223)}},
	}
	syncSensors(current, changed, "agt_x", noop)
	waitStarts(t, before+2)
}

func waitStarts(t *testing.T, n int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for testStarts.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("sensor started %d times, want %d", testStarts.Load(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestToSensorsCopiesTheID(t *testing.T) {
	out := toSensors([]api.SensorSpec{{ID: "sns_1", Kind: "ssh", Enabled: true}}, "agt_x", "host")
	if len(out) != 1 || out[0].ID != "sns_1" {
		t.Fatalf("toSensors = %+v", out)
	}
}

func TestToAPIStatesCopiesEveryField(t *testing.T) {
	in := []sensors.SensorState{{ID: "sns_1", Kind: "ssh", State: "failed", Error: "boom", Panics: 2}}
	want := []api.SensorState{{ID: "sns_1", Kind: "ssh", State: "failed", Error: "boom", Panics: 2}}
	if got := toAPIStates(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("toAPIStates = %+v, want %+v", got, want)
	}
}
