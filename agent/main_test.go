package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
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

// fakeDecoyAPI stands in for the console's heartbeat: one SMB sensor
// serving files, each with its sha256, and its bytes unless the heartbeat
// lists that hash in decoy_have (or withhold says to leave them out once).
type fakeDecoyAPI struct {
	mu       sync.Mutex
	files    map[string][]byte // by name
	withhold map[string]bool   // send this file's hash without its bytes, once
	perBeat  int               // if > 0, the most files sent with their bytes in one answer
	dataSent int               // files sent with their bytes
}

func (f *fakeDecoyAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DecoyHave *[]string `json:"decoy_have"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	defer f.mu.Unlock()
	held := map[string]bool{}
	if body.DecoyHave != nil {
		for _, h := range *body.DecoyHave {
			held[h] = true
		}
	}
	names := make([]string, 0, len(f.files))
	for name := range f.files {
		names = append(names, name)
	}
	sort.Strings(names)
	files := []interface{}{map[string]interface{}{"name": "notes.txt", "modified": "2025-03-04T05:06:07Z", "text": "hi"}}
	sentNow := 0
	for _, name := range names {
		sum := sha256.Sum256(f.files[name])
		h := hex.EncodeToString(sum[:])
		entry := map[string]interface{}{"name": name, "modified": "2025-03-04T05:06:07Z", "artifact_of": "abc23456", "sha256": h}
		if f.withhold[name] {
			delete(f.withhold, name)
		} else if !held[h] && (f.perBeat == 0 || sentNow < f.perBeat) {
			entry["data"] = base64.StdEncoding.EncodeToString(f.files[name])
			f.dataSent++
			sentNow++
		}
		files = append(files, entry)
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"poll_interval_seconds": 60,
		"sensors": []interface{}{map[string]interface{}{
			"id": "sns_1", "kind": "smb", "enabled": true,
			"config": map[string]interface{}{"share": "Finance", "port": 4450, "files": files},
		}},
	})
}

func (f *fakeDecoyAPI) sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dataSent
}

func newFakeDecoyAPI(t *testing.T) (*fakeDecoyAPI, *httptest.Server) {
	t.Helper()
	f := &fakeDecoyAPI{files: map[string][]byte{}, withhold: map[string]bool{}}
	for i := 0; i < 4; i++ {
		f.files[fmt.Sprintf("report-%d.docx", i)] = bytes.Repeat([]byte{byte('a' + i)}, 1000*(i+1))
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// beats runs n heartbeats as the main loop does (with a fresh decoyHold
// when hold is nil) and counts the restarts syncSensors would make. After
// each, complete says whether the files the running sensor serves are
// exactly the API's; whatever it serves is the API's bytes.
func beats(t *testing.T, c *api.Client, f *fakeDecoyAPI, current *[]api.SensorSpec, n int) (restarts int, complete []bool) {
	t.Helper()
	var hold decoyHold
	for i := 0; i < n; i++ {
		_, specs, _, err := c.Heartbeat(nil, nil)
		if err != nil {
			t.Fatalf("beat %d: %v", i+1, err)
		}
		applied := hold.set(*current, specs, c.DecoysAwaited(), nil)
		if !specsEqual(*current, applied) {
			restarts++
		}
		*current = applied
		fs := sensors.ParseDecoyFiles(toSensors(*current, "agt_x", "host")[0].Config)
		f.mu.Lock()
		all := fs.Len() == len(f.files)+1
		for name, b := range f.files {
			if got, ok := fs.Lookup(name); ok && !bytes.Equal(got.Data, b) {
				t.Fatalf("beat %d: %s serves other bytes", i+1, name)
			} else if !ok {
				all = false
			}
		}
		f.mu.Unlock()
		complete = append(complete, all)
	}
	return restarts, complete
}

// Once the agent holds the files, the console stops sending their bytes
// and nothing restarts: ten steady beats, one start.
func TestTenSteadyHeartbeatsRestartNoSensor(t *testing.T) {
	f, srv := newFakeDecoyAPI(t)
	c := api.New(srv.URL, "agt_x", "k")
	var current []api.SensorSpec
	restarts, complete := beats(t, c, f, &current, 1)
	if restarts != 1 || !complete[0] || f.sent() != 4 {
		t.Fatalf("first beat: %d restarts, complete %v, %d files sent", restarts, complete, f.sent())
	}
	restarts, complete = beats(t, c, f, &current, 10)
	if restarts != 0 {
		t.Fatalf("ten steady beats restarted the sensors %d times", restarts)
	}
	for i, ok := range complete {
		if !ok {
			t.Fatalf("steady beat %d: a file is missing", i+1)
		}
	}
	if f.sent() != 4 {
		t.Fatalf("the console sent %d files' bytes; want 4, all on the first beat", f.sent())
	}

	// A changed file is sent again and restarts the sensor once.
	f.mu.Lock()
	f.files["report-0.docx"] = []byte("revised")
	f.mu.Unlock()
	restarts, complete = beats(t, c, f, &current, 5)
	if restarts != 1 || !complete[0] || f.sent() != 5 {
		t.Fatalf("after a change: %d restarts, complete %v, %d files sent", restarts, complete, f.sent())
	}
}

// A restarted agent holds nothing: the first beat after it carries every
// file's bytes, and from the second on it is steady.
func TestARestartedAgentRecoversInTwoBeats(t *testing.T) {
	f, srv := newFakeDecoyAPI(t)
	var current []api.SensorSpec
	beats(t, api.New(srv.URL, "agt_x", "k"), f, &current, 3)

	var after []api.SensorSpec
	restarts, complete := beats(t, api.New(srv.URL, "agt_x", "k"), f, &after, 10)
	if !complete[1] || restarts != 1 {
		t.Fatalf("after a restart: complete %v, %d restarts", complete, restarts)
	}
	if f.sent() != 8 {
		t.Fatalf("the console sent %d files' bytes; want 8", f.sent())
	}
}

// A hash delivered without bytes the agent does not hold (evicted, say):
// the file is left out, the next heartbeat does not list it, the answer
// carries it, and the sensor restarts once with the full set.
func TestAFileWhoseBytesAreMissingIsAskedForAgain(t *testing.T) {
	f, srv := newFakeDecoyAPI(t)
	f.withhold["report-2.docx"] = true
	var current []api.SensorSpec
	restarts, complete := beats(t, api.New(srv.URL, "agt_x", "k"), f, &current, 10)
	if complete[0] || !complete[1] {
		t.Fatalf("complete = %v; want the file missing on the first beat only", complete)
	}
	if restarts != 2 {
		t.Fatalf("%d restarts; want 2 (the first set, then the full one)", restarts)
	}
}

// A token file is the same file when its hash is: whether its bytes came
// with it does not matter. Without a hash, the bytes are compared.
func TestSpecsEqualComparesATokenFileByItsHash(t *testing.T) {
	spec := func(files ...interface{}) []api.SensorSpec {
		return []api.SensorSpec{{Kind: "smb", Enabled: true, Config: map[string]interface{}{"files": files}}}
	}
	file := func(h, data string) map[string]interface{} {
		m := map[string]interface{}{"name": "a.bin", "modified": "2025-03-04T05:06:07Z", "artifact_of": "abc23456"}
		if h != "" {
			m["sha256"] = h
		}
		if data != "" {
			m["data"] = data
		}
		return m
	}
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	if !specsEqual(spec(file(h1, "eA==")), spec(file(h1, ""))) {
		t.Error("the same hash with and without data differs")
	}
	if specsEqual(spec(file(h1, "eA==")), spec(file(h2, "eA=="))) {
		t.Error("two hashes are equal")
	}
	if specsEqual(spec(file("", "eA==")), spec(file("", "eQ=="))) {
		t.Error("two files without a hash and with other bytes are equal")
	}
	moved := file(h1, "")
	moved["modified"] = "2025-03-05T05:06:07Z"
	if specsEqual(spec(file(h1, "")), spec(moved)) {
		t.Error("a new time is not a change")
	}
}

// Files that arrive over several beats: the sensors start with what came
// first, keep running while the rest arrive, and restart once when the set
// is complete, or after five beats with what has arrived.
func TestFilesArrivingOverSeveralBeatsRestartTheSensorOnce(t *testing.T) {
	f, srv := newFakeDecoyAPI(t)
	f.perBeat = 1
	var current []api.SensorSpec
	restarts, complete := beats(t, api.New(srv.URL, "agt_x", "k"), f, &current, 10)
	if want := []bool{false, false, false, true}; !reflect.DeepEqual(complete[:4], want) {
		t.Fatalf("complete = %v; want the set complete from beat 4", complete)
	}
	if restarts != 2 {
		t.Fatalf("%d restarts; want 2 (the first files, then the complete set)", restarts)
	}

	// Eight files, one a beat: held for five beats, then started with
	// seven, then restarted once more with all eight.
	f2, srv2 := newFakeDecoyAPI(t)
	f2.perBeat = 1
	for i := 4; i < 8; i++ {
		f2.files[fmt.Sprintf("report-%d.docx", i)] = bytes.Repeat([]byte{byte('a' + i)}, 100)
	}
	current = nil
	restarts, complete = beats(t, api.New(srv2.URL, "agt_x", "k"), f2, &current, 10)
	if restarts != 3 || complete[6] || !complete[7] {
		t.Fatalf("%d restarts, complete %v; want 3, complete from beat 8", restarts, complete)
	}
	if n := len(current[0].Config["files"].([]interface{})); n != 9 {
		t.Fatalf("the running set has %d files; want 9", n)
	}
}

// Only a sensor whose files are awaited is held, for at most five beats;
// a change to any other sensor, or a first start, applies at once.
func TestDecoyHoldHoldsOnlyTheSensorAwaitingFiles(t *testing.T) {
	smb := func(files ...string) api.SensorSpec {
		var list []interface{}
		for _, f := range files {
			list = append(list, map[string]interface{}{"name": f, "text": "x"})
		}
		return api.SensorSpec{ID: "sns_smb", Kind: "smb", Enabled: true, Config: map[string]interface{}{"files": list}}
	}
	ssh := func(port float64, enabled bool) api.SensorSpec {
		return api.SensorSpec{ID: "sns_ssh", Kind: "ssh", Enabled: enabled, Config: map[string]interface{}{"port": port}}
	}
	rdp := api.SensorSpec{ID: "sns_rdp", Kind: "rdp_banner", Enabled: true, Config: map[string]interface{}{}}
	awaiting := map[string]int{"sns_smb": 1}
	var h decoyHold

	if got := h.set(nil, []api.SensorSpec{smb("a"), ssh(22, true)}, awaiting, nil); !reflect.DeepEqual(got, []api.SensorSpec{smb("a"), ssh(22, true)}) {
		t.Fatalf("a first start was held: %+v", got)
	}
	current := []api.SensorSpec{smb("a"), ssh(22, true), rdp}

	// The SMB sensor's new set awaits a file: it keeps its running one.
	// The SSH sensor's new port, and the RDP sensor's removal, apply now.
	delivered := []api.SensorSpec{smb("a", "c"), ssh(2222, true)}
	want := []api.SensorSpec{smb("a"), ssh(2222, true)}
	for beat := 1; beat <= maxDecoyHold; beat++ {
		if got := h.set(current, delivered, awaiting, nil); !reflect.DeepEqual(got, want) {
			t.Fatalf("beat %d: %+v; want %+v", beat, got, want)
		}
		current = want
	}
	// Five beats held: it takes what has arrived.
	if got := h.set(current, delivered, awaiting, nil); !reflect.DeepEqual(got, delivered) {
		t.Fatalf("held past %d beats: %+v", maxDecoyHold, got)
	}
	current = delivered

	// Disabling the other sensor while the SMB one awaits again: applied.
	delivered = []api.SensorSpec{smb("a", "c", "d"), ssh(2222, false)}
	if got := h.set(current, delivered, awaiting, nil); !reflect.DeepEqual(got, []api.SensorSpec{smb("a", "c"), ssh(2222, false)}) {
		t.Fatalf("got %+v", got)
	}
	// Disabling or removing the sensor that awaits files: at once.
	current = []api.SensorSpec{smb("a", "c"), ssh(2222, false)}
	off := smb("a", "c", "d")
	off.Enabled = false
	if got := h.set(current, []api.SensorSpec{off, ssh(2222, false)}, awaiting, nil); !reflect.DeepEqual(got, []api.SensorSpec{off, ssh(2222, false)}) {
		t.Fatalf("a disabled sensor was held: %+v", got)
	}
	if got := h.set(current, []api.SensorSpec{ssh(2222, false)}, awaiting, nil); !reflect.DeepEqual(got, []api.SensorSpec{ssh(2222, false)}) {
		t.Fatalf("a removed sensor was held: %+v", got)
	}
	// Nothing awaited: all of it at once.
	if got := h.set(current, delivered, nil, nil); !reflect.DeepEqual(got, delivered) {
		t.Fatalf("got %+v", got)
	}
}

// A save in the console stores every sensor again under new ids, so the
// hold matches a delivered sensor with the running one by kind and port
// (as its key files are named), whatever their ids: the running sensor
// keeps its configuration, under the delivered id, until its files are
// complete. One whose port changed, or that failed, is not held.
func TestDecoyHoldMatchesByKindAndPort(t *testing.T) {
	spec := func(id, kind string, port float64, files ...string) api.SensorSpec {
		var list []interface{}
		for _, f := range files {
			list = append(list, map[string]interface{}{"name": f, "text": "x"})
		}
		return api.SensorSpec{ID: id, Kind: kind, Enabled: true, Config: map[string]interface{}{"port": port, "files": list}}
	}
	var h decoyHold
	current := []api.SensorSpec{spec("sns_1", "smb", 445, "a"), spec("sns_2", "ssh", 2222, "a")}
	for beat, ids := range [][2]string{{"sns_3", "sns_4"}, {"sns_5", "sns_6"}, {"sns_7", "sns_8"}} {
		delivered := []api.SensorSpec{spec(ids[0], "smb", 445, "a", "b"), spec(ids[1], "ssh", 2222, "a")}
		awaiting := map[string]int{ids[0]: 1}
		held := spec(ids[0], "smb", 445, "a")
		want := []api.SensorSpec{held, delivered[1]}
		got := h.set(current, delivered, awaiting, nil)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("beat %d: %+v; want %+v", beat+1, got, want)
		}
		if !specsEqual(current, got) {
			t.Fatalf("beat %d: the held set restarts the sensors", beat+1)
		}
		current = got
	}
	// Its files complete: the delivered configuration.
	done := []api.SensorSpec{spec("sns_9", "smb", 445, "a", "b"), spec("sns_10", "ssh", 2222, "a")}
	if got := h.set(current, done, nil, nil); !reflect.DeepEqual(got, done) {
		t.Fatalf("complete: %+v", got)
	}

	// A new port is a new sensor: not held.
	current = []api.SensorSpec{spec("sns_1", "smb", 445, "a")}
	moved := []api.SensorSpec{spec("sns_2", "smb", 1445, "a", "b")}
	if got := h.set(current, moved, map[string]int{"sns_2": 1}, nil); !reflect.DeepEqual(got, moved) {
		t.Fatalf("a moved sensor was held: %+v", got)
	}
	// A failed sensor is not held: what has arrived beats nothing running.
	next := []api.SensorSpec{spec("sns_3", "smb", 445, "a", "b")}
	if got := h.set(current, next, map[string]int{"sns_3": 1}, map[string]bool{"sns_1": true}); !reflect.DeepEqual(got, next) {
		t.Fatalf("a failed sensor was held: %+v", got)
	}
}

// The steady beat's comparison does not encode the files' bytes: a file
// with a sha256 is compared without its data. (The restart count cannot
// show it: the cache puts the same bytes back on every beat, so the
// configurations are equal either way; what comparableConfig saves is
// encoding megabytes of base64 every minute.)
func TestASteadyBeatComparesWithoutEncodingTheBytes(t *testing.T) {
	f, srv := newFakeDecoyAPI(t)
	f.files = map[string][]byte{}
	for i := 0; i < 16; i++ {
		b := make([]byte, 256<<10)
		b[0] = byte(i)
		f.files[fmt.Sprintf("p%d.png", i)] = b
	}
	c := api.New(srv.URL, "agt_x", "k")
	var current []api.SensorSpec
	beats(t, c, f, &current, 2)
	_, specs, _, err := c.Heartbeat(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	equal := specsEqual(current, specs)
	runtime.ReadMemStats(&after)
	if !equal {
		t.Fatal("a steady beat differs")
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Fatalf("comparing a steady beat allocated %d bytes; the files hold 4 MiB", n)
	}
}

func TestAgentProcsIsHalfTheHostAtLeastTwo(t *testing.T) {
	for _, c := range []struct {
		cpus, current int
		env           string
		want          int
	}{
		{2, 2, "", 2}, {3, 3, "", 2}, {4, 4, "", 2}, {6, 6, "", 3}, {24, 24, "", 12}, {128, 128, "", 64},
		// Never more than the runtime's own: a one-processor host, a
		// container limited to fewer processors than the host has.
		{1, 1, "", 1}, {24, 1, "", 1}, {24, 4, "", 4}, {24, 16, "", 12},
		{24, 24, "4", 0}, {1, 1, "1", 0},
	} {
		if got, why := agentProcs(c.cpus, c.current, c.env); got != c.want || why == "" {
			t.Errorf("%d processors, runtime %d, GOMAXPROCS=%q: %d (%s), want %d", c.cpus, c.current, c.env, got, why, c.want)
		}
	}
}
