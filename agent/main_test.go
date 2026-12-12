package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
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
		specs, err := sensorsOf(c.Heartbeat(api.HeartbeatReport{}))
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
	specs, err := sensorsOf(c.Heartbeat(api.HeartbeatReport{}))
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

// sensorsOf is the sensor configuration of a heartbeat's answer.
func sensorsOf(a api.HeartbeatAnswer, err error) ([]api.SensorSpec, error) { return a.Sensors, err }

// fakeConsole answers each heartbeat with the next of answers (an error
// fails that heartbeat) and keeps every report.
type fakeConsole struct {
	answers []interface{} // api.HeartbeatAnswer or error
	reports []api.HeartbeatReport
}

func (f *fakeConsole) Heartbeat(r api.HeartbeatReport) (api.HeartbeatAnswer, error) {
	f.reports = append(f.reports, r)
	if len(f.answers) == 0 {
		return api.HeartbeatAnswer{}, nil
	}
	next := f.answers[0]
	f.answers = f.answers[1:]
	if err, ok := next.(error); ok {
		return api.HeartbeatAnswer{}, err
	}
	return next.(api.HeartbeatAnswer), nil
}

// hostFixture is a host writer over a temporary state directory and an
// existing directory beside it for files. Paths are resolved, as the
// writer records them.
type hostFixture struct {
	keys, dir string
	w         *hostwrite.Writer
}

func newHostFixture(t *testing.T) *hostFixture {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &hostFixture{keys: filepath.Join(tmp, "state", "keys"), dir: filepath.Join(tmp, "files")}
	for _, d := range []string{f.keys, f.dir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.w = openHostWriter(f.keys, nil)
	return f
}

// beatN runs n heartbeats against c as the main loop does.
func beatN(t *testing.T, h *hostWork, c heartbeater, n int, apply func(api.HeartbeatAnswer) []api.SensorSpec) {
	t.Helper()
	for i := 0; i < n; i++ {
		_, _ = h.beat(c, nil, apply)
	}
}

// A removal is done once and its result sent with the next heartbeat, and
// again only while no heartbeat is accepted; then never again. The
// answer's sensors are applied before the file goes, so a sensor that
// watched it has stopped. The writer's state goes with every heartbeat.
func TestRemovalsAreAppliedAndReportedOnce(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "creds.txt")
	if out, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_1"); err != nil || out != hostwrite.Created {
		t.Fatalf("Create = %q, %v", out, err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte("doc"))
	c := &fakeConsole{answers: []interface{}{
		api.HeartbeatAnswer{
			Removals:    []api.Removal{{ID: "brc_1", Path: p}},
			Deployments: []api.Deployment{{ID: "dep_1", Kind: "file", TargetDir: f.dir, Filename: "plan.docx", Payload: &payload}},
		},
		errors.New("the console is down"),
	}}
	h := &hostWork{hw: f.w}
	applied := 0
	beatN(t, h, c, 4, func(api.HeartbeatAnswer) []api.SensorSpec {
		applied++
		if applied == 1 {
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("the file was removed before the sensors were applied: %v", err)
			}
		}
		return nil
	})
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
	want := []api.RemovalResult{{ID: "brc_1", Outcome: "removed"}}
	wantDep := []api.DeploymentResult{{ID: "dep_1", OK: true}}
	for i, r := range c.reports {
		var wr []api.RemovalResult
		var wd []api.DeploymentResult
		if i == 1 || i == 2 { // sent with beat 2, which failed, and again with beat 3
			wr, wd = want, wantDep
		}
		if !reflect.DeepEqual(r.Removals, wr) || !reflect.DeepEqual(r.Results, wd) {
			t.Fatalf("beat %d carried removals %+v, results %+v; want %+v, %+v", i+1, r.Removals, r.Results, wr, wd)
		}
		if r.HostWrites == nil || r.HostWrites.State != "ok" {
			t.Fatalf("beat %d: host writes %+v", i+1, r.HostWrites)
		}
	}
	// One file recorded at beat 1 (creds.txt); at beat 2 the deployment's.
	if n := c.reports[0].HostWrites.Entries; n != 1 {
		t.Fatalf("beat 1 reported %d entries; want 1", n)
	}
	if n := c.reports[3].HostWrites.Entries; n != 1 || !f.w.Owns(filepath.Join(f.dir, "plan.docx")) {
		t.Fatalf("beat 4 reported %d entries; want the deployment's alone", n)
	}
}

// A file found present (exactly the requested bytes, not created by the
// agent) is never removed: the result is not_ours, with the writer's
// refusal saying it was left in place.
func TestARemovalOfAPresentFileIsLeftInPlace(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "notes.txt")
	if err := os.WriteFile(p, []byte("same"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := f.w.Create(p, []byte("same"), "breadcrumb:brc_2"); err != nil || out != hostwrite.AlreadyPresent {
		t.Fatalf("Create = %q, %v", out, err)
	}
	got := removeFiles([]api.Removal{{ID: "brc_2", Path: p}}, nil, f.w)
	if len(got) != 1 || got[0].ID != "brc_2" || got[0].Outcome != "not_ours" ||
		!strings.Contains(got[0].Error, "exists_not_ours") || !strings.Contains(got[0].Error, "left in place") {
		t.Fatalf("results = %+v", got)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "same" {
		t.Fatalf("the file: %q, %v", b, err)
	}
}

// dirStamp is what a write to a directory would move: its modification
// time and what it holds.
func dirStamp(t *testing.T, dir string) string {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := fi.ModTime().String()
	for _, e := range ents {
		s += " " + e.Name()
	}
	return s
}

// A removal asked for a second time, for a file the agent never wrote, or
// for a path where nothing is, answers without touching the disk beyond
// one look: where nothing is, missing (the file went already: a result
// lost in a crash or the restart after a self-update is answered again as
// it would have been); where a file is that the agent did not write,
// not_ours.
func TestARemovalAskedTwiceOrNeverWrittenTouchesNothing(t *testing.T) {
	f := newHostFixture(t)
	ours := filepath.Join(f.dir, "ours.txt")
	if _, err := f.w.Create(ours, []byte("bait"), "breadcrumb:brc_3"); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(f.dir, "theirs.txt")
	if err := os.WriteFile(theirs, []byte("bait"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(theirs, old, old); err != nil {
		t.Fatal(err)
	}
	first := removeFiles([]api.Removal{{ID: "brc_3", Path: ours}}, nil, f.w)
	if len(first) != 1 || first[0].Outcome != "removed" {
		t.Fatalf("first = %+v", first)
	}
	before := dirStamp(t, f.dir)
	nowhere := filepath.Join(f.dir, "missing-dir", "x.txt")
	got := removeFiles([]api.Removal{
		{ID: "brc_3", Path: ours},
		{ID: "brc_4", Path: theirs},
		{ID: "brc_5", Path: nowhere},
	}, nil, f.w)
	want := []string{"missing", "not_ours", "missing"}
	for i, r := range got {
		if r.Outcome != want[i] || r.Error == "" {
			t.Fatalf("result %d = %+v; want %s with a reason", i, r, want[i])
		}
	}
	if after := dirStamp(t, f.dir); after != before {
		t.Fatalf("the directory changed: %q -> %q", before, after)
	}
	fi, err := os.Lstat(theirs)
	if err != nil || !fi.ModTime().Equal(old) {
		t.Fatalf("their file: %v, %v", fi, err)
	}
	if f.w.Status().Entries != 0 {
		t.Fatalf("status %+v", f.w.Status())
	}
}

// A file the agent wrote that has changed since is left, and the result
// says why.
func TestARemovalOfAChangedFileSaysItWasLeft(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "creds.txt")
	if _, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_7"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("edited on the host"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := removeFiles([]api.Removal{{ID: "brc_7", Path: p}}, nil, f.w)
	if len(got) != 1 || got[0].Outcome != "changed" || got[0].Error != p+" has changed since this agent wrote it; it is left as it is" {
		t.Fatalf("results = %+v", got)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "edited on the host" {
		t.Fatalf("the file: %q, %v", b, err)
	}
}

// A removal of a file an enabled sensor of the answer (or one still
// running) plants or watches is refused, and nothing is removed: removing
// it would have the sensor plant it again, or report its deletion as an
// intruder's. The path is compared in its normal form and with its
// parent's links resolved, not as written.
func TestARemovalOfAFileASensorStillUsesIsRefused(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "creds.txt")
	link := filepath.Join(filepath.Dir(f.dir), "via-link")
	if err := os.Symlink(f.dir, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	spec := func(kind, path string, enabled bool) []api.SensorSpec {
		return []api.SensorSpec{{ID: "sns_1", Kind: kind, Enabled: enabled, Config: map[string]interface{}{"path": path}}}
	}
	doubled := filepath.Dir(p) + string(filepath.Separator) + string(filepath.Separator) + "creds.txt"
	for _, tc := range []struct {
		name    string
		sensors []api.SensorSpec
		refused bool
		absent  bool // the file is gone: the paths alone must match
	}{
		{"absent, doubled separators", spec("planted_credential", doubled, true), true, true},
		{"absent, through a linked parent", spec("planted_credential", filepath.Join(link, "creds.txt"), true), true, true},
		// Removing a file changes its directory's mtime, which a file_watch
		// on the directory would report as an access.
		{"file_watch on its directory", spec("file_watch", f.dir, true), true, false},
		{"file_watch on its directory, through a link", spec("file_watch", link, true), true, false},
		{"absent, file_watch on its directory", spec("file_watch", f.dir+string(filepath.Separator)+string(filepath.Separator), true), true, true},
		{"planted_credential at its directory", spec("planted_credential", f.dir, true), false, false},
		{"file_watch on the directory above", spec("file_watch", filepath.Dir(f.dir), true), false, false},
		{"planted, as written", spec("planted_credential", p, true), true, false},
		{"planted, doubled separators", spec("planted_credential", doubled, true), true, false},
		{"planted, through a linked parent", spec("planted_credential", filepath.Join(link, "creds.txt"), true), true, false},
		{"file_watch", spec("file_watch", p, true), true, false},
		{"disabled", spec("planted_credential", p, false), false, false},
		{"another path", spec("planted_credential", filepath.Join(f.dir, "other.txt"), true), false, false},
		{"another kind", spec("ssh", p, true), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_8"); err != nil {
				t.Fatal(err)
			}
			if tc.absent {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			got := removeFiles([]api.Removal{{ID: "brc_8", Path: p}}, tc.sensors, f.w)
			_, err := os.Lstat(p)
			if tc.absent {
				if len(got) != 1 || got[0].Outcome != "refused" || !strings.Contains(got[0].Error, "a configured sensor still plants or watches it") {
					t.Fatalf("results = %+v", got)
				}
				return
			}
			if tc.refused {
				if len(got) != 1 || got[0].Outcome != "refused" || !strings.Contains(got[0].Error, "a configured sensor still plants or watches it") {
					t.Fatalf("results = %+v", got)
				}
				if err != nil || !f.w.Owns(p) {
					t.Fatalf("the file or its record went: %v", err)
				}
			} else if len(got) != 1 || got[0].Outcome != "removed" || !os.IsNotExist(err) {
				t.Fatalf("results = %+v, file %v", got, err)
			}
		})
	}
}

// With the file and its directory gone, nothing can be resolved: the path
// rule's normal form alone still tells that two spellings are one path.
func TestARemovalIsComparedInTheNormalFormWhenNothingIsLeft(t *testing.T) {
	f := newHostFixture(t)
	sub := filepath.Join(f.dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sub, "creds.txt")
	if _, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_10"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	doubled := sub + sep + sep + "creds.txt"
	got := removeFiles([]api.Removal{{ID: "brc_10", Path: p}}, []api.SensorSpec{{ID: "sns_1", Kind: "planted_credential", Enabled: true, Config: map[string]interface{}{"path": doubled}}}, f.w)
	if len(got) != 1 || got[0].Outcome != "refused" {
		t.Fatalf("results = %+v", got)
	}
}

// beat refuses a removal against the answer's sensors and against those
// apply says are running (a sensor held on its old configuration).
func TestBeatChecksRemovalsAgainstTheAnswerAndTheRunningSensors(t *testing.T) {
	f := newHostFixture(t)
	a, b := filepath.Join(f.dir, "a.txt"), filepath.Join(f.dir, "b.txt")
	for _, p := range []string{a, b} {
		if _, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_9"); err != nil {
			t.Fatal(err)
		}
	}
	planted := func(p string) api.SensorSpec {
		return api.SensorSpec{ID: "sns_" + filepath.Base(p), Kind: "planted_credential", Enabled: true, Config: map[string]interface{}{"path": p}}
	}
	c := &fakeConsole{answers: []interface{}{api.HeartbeatAnswer{
		Sensors:  []api.SensorSpec{planted(a)},
		Removals: []api.Removal{{ID: "brc_a", Path: a}, {ID: "brc_b", Path: b}},
	}}}
	h := &hostWork{hw: f.w}
	beatN(t, h, c, 1, func(api.HeartbeatAnswer) []api.SensorSpec { return []api.SensorSpec{planted(b)} })
	if len(h.removals) != 2 || h.removals[0].Outcome != "refused" || h.removals[1].Outcome != "refused" {
		t.Fatalf("results = %+v", h.removals)
	}
}

// The console takes at most 100 deployment results in one heartbeat and
// refuses the whole heartbeat over that: more are carried to the next.
func TestAtMost100DeploymentResultsGoInOneBeat(t *testing.T) {
	f := newHostFixture(t)
	h := &hostWork{hw: f.w}
	for i := 0; i < 130; i++ {
		h.results = append(h.results, api.DeploymentResult{ID: fmt.Sprintf("dep_%d", i), OK: true})
	}
	for i := 0; i < 70; i++ {
		h.removals = append(h.removals, api.RemovalResult{ID: fmt.Sprintf("brc_%d", i), Outcome: "removed"})
	}
	c := &fakeConsole{answers: []interface{}{errors.New("down")}}
	beatN(t, h, c, 4, nil)
	counts := func(r api.HeartbeatReport) [2]int { return [2]int{len(r.Results), len(r.Removals)} }
	want := [][2]int{{100, 64}, {100, 64}, {30, 6}, {0, 0}}
	for i, r := range c.reports {
		if got := counts(r); got != want[i] {
			t.Fatalf("beat %d carried %v; want %v", i+1, got, want[i])
		}
	}
	if c.reports[2].Results[0].ID != "dep_100" || c.reports[2].Removals[0].ID != "brc_64" {
		t.Fatalf("beat 3 carried %s and %s; want the ones left out before", c.reports[2].Results[0].ID, c.reports[2].Removals[0].ID)
	}
}

// An older console sends no removals: nothing is removed.
func TestAnAnswerWithoutRemovalsRemovesNothing(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "creds.txt")
	if _, err := f.w.Create(p, []byte("bait"), "sensor:planted_credential"); err != nil {
		t.Fatal(err)
	}
	c := &fakeConsole{answers: []interface{}{api.HeartbeatAnswer{Interval: 60}}}
	h := &hostWork{hw: f.w}
	beatN(t, h, c, 2, nil)
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("the file went: %v", err)
	}
	for i, r := range c.reports {
		if r.Removals != nil || r.Results != nil {
			t.Fatalf("beat %d carried %+v", i+1, r)
		}
	}
}

// A removal the writer refuses (here: its manifest cannot be read) is
// reported refused with the refusal's text, and the file stays; the state
// says unreadable.
func TestARemovalTheWriterRefusesIsReportedRefused(t *testing.T) {
	f := newHostFixture(t)
	p := filepath.Join(f.dir, "creds.txt")
	if _, err := f.w.Create(p, []byte("bait"), "breadcrumb:brc_6"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.keys, hostwrite.ManifestName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := openHostWriter(f.keys, nil)
	for _, w := range []*hostwrite.Writer{broken, openHostWriter("", errors.New("no such directory"))} {
		got := removeFiles([]api.Removal{{ID: "brc_6", Path: p}}, nil, w)
		if len(got) != 1 || got[0].Outcome != "refused" || !strings.Contains(got[0].Error, "path refused (") {
			t.Fatalf("results = %+v", got)
		}
	}
	if st := broken.Status(); st.State != "unreadable" {
		t.Fatalf("status %+v", st)
	}
	if st := openHostWriter("", errors.New("no such directory")).Status(); st.State != "unavailable" ||
		!strings.Contains(st.Error, "the state directory is unusable: no such directory") {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("the file went: %v", err)
	}
}

// A removal the path rule refuses for its form (relative, a . or ..
// component, a bad character; on Windows a network share or a device
// path) is answered with that refusal and nothing is looked up by it: on
// Windows a lookup of \\host\share\x would make the agent connect to the
// host. A path the rule denies is compared with the sensors' paths as
// written only, and the writer answers it not_ours without looking.
func TestARemovalThePathRuleRefusesIsAnsweredWithoutTouchingIt(t *testing.T) {
	f := newHostFixture(t)
	var looked []string
	record := func(p string) { looked = append(looked, p) }
	prevEval, prevStat := hostEvalSymlinks, hostStat
	hostEvalSymlinks = func(p string) (string, error) { record(p); return prevEval(p) }
	hostStat = func(p string) (os.FileInfo, error) { record(p); return prevStat(p) }
	t.Cleanup(func() { hostEvalSymlinks, hostStat = prevEval, prevStat })
	watched := filepath.Join(f.dir, "watched.txt")
	inUse := []api.SensorSpec{
		{ID: "s1", Kind: "file_watch", Enabled: true, Config: map[string]interface{}{"path": watched}},
		{ID: "s2", Kind: "planted_credential", Enabled: true, Config: map[string]interface{}{"path": filepath.Join(f.dir, "creds.txt")}},
	}
	for _, c := range []struct{ path, reason, mark string }{
		{"zq7rel/x", "not_absolute", "zq7rel"},
		{"/zq7dots/../x", "bad_segment", "zq7dots"},
		{"/zq7bad/x\x01", "bad_character", "zq7bad"},
		{"/etc/zq7denied/x", "denied", "zq7denied"},
		// Cleaned, it is the watched file: still the rule's answer.
		{f.dir + "/zq7up/../watched.txt", "bad_segment", "zq7up"},
	} {
		looked = nil
		got := removeFiles([]api.Removal{{ID: "brc_9", Path: c.path}}, inUse, f.w)
		if c.reason == "denied" {
			// Never the agent's: the writer records no denied path.
			if len(got) != 1 || got[0].Outcome != "not_ours" {
				t.Errorf("%q: %+v; want not_ours", c.path, got)
			}
		} else if len(got) != 1 || got[0].Outcome != "refused" || !strings.Contains(got[0].Error, "path refused ("+c.reason+")") {
			t.Errorf("%q: %+v; want refused (%s)", c.path, got, c.reason)
		}
		for _, p := range looked {
			if strings.Contains(p, c.mark) {
				t.Errorf("%q: looked up %q", c.path, p)
			}
		}
	}
	// An acceptable path is still compared through its links.
	looked = nil
	removeFiles([]api.Removal{{ID: "brc_10", Path: filepath.Join(f.dir, "other.txt")}}, inUse, f.w)
	if !slices.ContainsFunc(looked, func(p string) bool { return strings.Contains(p, f.dir) }) {
		t.Errorf("an acceptable path was not resolved: %q", looked)
	}
}
