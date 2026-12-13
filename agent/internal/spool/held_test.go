// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package spool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
)

// The value used throughout: 13 bytes of UTF-8, 11 UTF-16 code units
// (the API's text.length).
const heldPassword = "pässwörd-zz"

func sshTrigger(id, password string) api.Incident {
	return api.Incident{
		TokenID:  "sshtok23",
		Severity: "high",
		EventID:  id,
		Event: map[string]interface{}{
			"kind":      "agent",
			"tokenHint": "sshtok23",
			"timestamp": "2026-12-10T00:00:00Z",
			"sourceIp":  "192.0.2.7",
			"detail": map[string]interface{}{
				"sensor": "ssh", "event": "login_attempt", "username": "root", "password": password,
			},
		},
	}
}

// readSpoolFiles returns every spool file's bytes, oldest first.
func readSpoolFiles(t *testing.T, dir string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, name := range spoolFiles(t, dir) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

// noValueOnDisk fails when any file in dir (spool, temp or other) holds
// value, raw or as JSON would escape it.
func noValueOnDisk(t *testing.T, dir, value string) {
	t.Helper()
	escaped, _ := json.Marshal(value)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, escaped[1:len(escaped)-1]) {
			t.Fatalf("%s holds the captured value:\n%s", e.Name(), raw)
		}
	}
}

func eventOf(t *testing.T, body map[string]interface{}) (event, detail map[string]interface{}) {
	t.Helper()
	event, _ = body["event"].(map[string]interface{})
	detail, _ = event["detail"].(map[string]interface{})
	if event == nil || detail == nil {
		t.Fatalf("no event detail in %v", body)
	}
	return event, detail
}

func capturedJSON(t *testing.T, event map[string]interface{}) string {
	t.Helper()
	raw, err := json.Marshal(event["captured"])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func heldCount(s *Spool) (entries, size int) {
	s.held.mu.Lock()
	defer s.held.mu.Unlock()
	return len(s.held.byID), s.held.bytes
}

func TestHeldValueNeverReachesTheSpoolFile(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(sshTrigger("", heldPassword))

	files := readSpoolFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("want one spool file, got %d", len(files))
	}
	noValueOnDisk(t, dir, heldPassword)
	var body map[string]interface{}
	if err := json.Unmarshal(files[0], &body); err != nil {
		t.Fatal(err)
	}
	event, detail := eventOf(t, body)
	if _, has := detail["password"]; has {
		t.Fatalf("the file's detail still has password: %v", detail)
	}
	if got := capturedJSON(t, event); got != `[{"length":11,"name":"password"}]` {
		t.Fatalf("captured = %s, want the name and its UTF-16 length", got)
	}
	if n, _ := heldCount(s); n != 1 {
		t.Fatalf("%d held entries, want 1", n)
	}

	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the trigger sent and the spool empty", func() bool { return len(rec.snapshot()) == 1 && s.Len() == 0 })
	got := rec.snapshot()[0]
	event, detail = eventOf(t, got.body)
	if detail["password"] != heldPassword {
		t.Fatalf("sent password %v, want the held value", detail["password"])
	}
	if _, has := event["captured"]; has {
		t.Fatalf("sent event has captured %v; the value went with it", event["captured"])
	}
	if got.inc.EventID == "" {
		t.Fatal("no event id")
	}
	waitFor(t, "the held value forgotten", func() bool { n, size := heldCount(s); return n == 0 && size == 0 })
}

func TestHeldValueIsSentWithEveryRetryUntilDone(t *testing.T) {
	s := openT(t, t.TempDir())
	s.Put(sshTrigger("retried", heldPassword))
	rec := &recorder{reply: func(n int, _ api.Incident) (api.ReportResult, error) {
		switch n {
		case 1:
			return api.ReportResult{}, fmt.Errorf("connection refused")
		case 2:
			return api.ReportResult{Status: 403}, nil // agent_pending: kept
		}
		return api.ReportResult{Done: true, Status: 201}, nil
	}}
	startRun(t, s, rec.send)
	waitFor(t, "three sends and an empty spool", func() bool { return len(rec.snapshot()) == 3 && s.Len() == 0 })
	for i, c := range rec.snapshot() {
		if _, detail := eventOf(t, c.body); detail["password"] != heldPassword {
			t.Fatalf("send %d carried password %v", i+1, detail["password"])
		}
	}
	waitFor(t, "the held value forgotten", func() bool { n, _ := heldCount(s); return n == 0 })
}

func TestAfterARestartTheEventIsSentWithItsValueLost(t *testing.T) {
	dir := t.TempDir()
	first := openT(t, dir)
	first.Put(sshTrigger("before-restart", heldPassword))

	again := openT(t, dir)
	if n, _ := heldCount(again); n != 0 {
		t.Fatalf("a new spool holds %d values", n)
	}
	rec := &recorder{}
	startRun(t, again, rec.send)
	waitFor(t, "the trigger sent", func() bool { return len(rec.snapshot()) == 1 && again.Len() == 0 })
	event, detail := eventOf(t, rec.snapshot()[0].body)
	if _, has := detail["password"]; has {
		t.Fatalf("a value was sent after a restart: %v", detail)
	}
	if got := capturedJSON(t, event); got != `[{"length":11,"lost":true,"name":"password"}]` {
		t.Fatalf("captured = %s, want the entry marked lost", got)
	}
	if detail["username"] != "root" {
		t.Fatalf("the rest of the detail changed: %v", detail)
	}
}

func TestAnEmptyCapturedValueIsNotReportedLost(t *testing.T) {
	dir := t.TempDir()
	openT(t, dir).Put(sshTrigger("empty", ""))
	again := openT(t, dir)
	rec := &recorder{}
	startRun(t, again, rec.send)
	waitFor(t, "the trigger sent", func() bool { return len(rec.snapshot()) == 1 })
	event, detail := eventOf(t, rec.snapshot()[0].body)
	if detail["password"] != "" {
		t.Fatalf("password %v, want the empty string it was", detail["password"])
	}
	if _, has := event["captured"]; has {
		t.Fatalf("captured %v: nothing was lost", event["captured"])
	}
}

func TestTheMemoryFallbackHoldsTheValueAndSendsIt(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user for directory permissions to bite")
	}
	dir := t.TempDir()
	s := openT(t, dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	captureLog(t)
	s.Put(sshTrigger("in-memory", heldPassword))
	if s.Len() != 0 || len(spoolFiles(t, dir)) != 0 {
		t.Fatal("something was written")
	}
	// What the memory queue holds is the stripped event.
	queued := <-s.mem
	if raw, _ := json.Marshal(queued); bytes.Contains(raw, []byte(heldPassword)) {
		t.Fatalf("the memory queue holds the value in its event: %s", raw)
	}
	s.mem <- queued

	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the trigger sent", func() bool { return len(rec.snapshot()) == 1 })
	if _, detail := eventOf(t, rec.snapshot()[0].body); detail["password"] != heldPassword {
		t.Fatalf("sent password %v, want the held value", detail["password"])
	}
	waitFor(t, "the held value forgotten", func() bool { n, _ := heldCount(s); return n == 0 })
	noValueOnDisk(t, dir, heldPassword)
}

func TestAMemorySpoolHoldsTheValueAndForgetsItWhenDone(t *testing.T) {
	s := Memory(testFields, WithBackoff(fastBackoff))
	s.Put(sshTrigger("m1", heldPassword))
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the trigger sent", func() bool { return len(rec.snapshot()) == 1 })
	if _, detail := eventOf(t, rec.snapshot()[0].body); detail["password"] != heldPassword {
		t.Fatalf("sent password %v", detail["password"])
	}
	waitFor(t, "the held value forgotten", func() bool { n, _ := heldCount(s); return n == 0 })
}

func TestAHeldStoreAtItsLimitMarksTheNextEntryLost(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries int
		bytes   int
	}{
		{"entries", 1, 1 << 20},
		{"bytes", 10, len("first") + len("password") + len(heldPassword)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logs := captureLog(t)
			s := openT(t, dir, WithHeldLimits(tc.entries, tc.bytes))
			s.Put(sshTrigger("first", heldPassword))
			s.Put(sshTrigger("second", "another-one"))
			s.Put(sshTrigger("third", "and-a-third"))
			noValueOnDisk(t, dir, heldPassword)
			noValueOnDisk(t, dir, "another-one")
			files := readSpoolFiles(t, dir)
			if len(files) != 3 {
				t.Fatalf("%d files, want 3", len(files))
			}
			var body map[string]interface{}
			if err := json.Unmarshal(files[1], &body); err != nil {
				t.Fatal(err)
			}
			if event, _ := eventOf(t, body); capturedJSON(t, event) != `[{"length":11,"lost":true,"name":"password"}]` {
				t.Fatalf("the entry past the limit is %s on disk, want it lost", capturedJSON(t, event))
			}
			if n := strings.Count(logs.String(), "captured values held in memory are at their limit"); n != 1 {
				t.Fatalf("the limit was logged %d times, want once a minute:\n%s", n, logs.String())
			}

			rec := &recorder{}
			startRun(t, s, rec.send)
			waitFor(t, "three sent", func() bool { return len(rec.snapshot()) == 3 })
			calls := rec.snapshot()
			if _, detail := eventOf(t, calls[0].body); detail["password"] != heldPassword {
				t.Fatalf("the first, held, was sent with %v", detail["password"])
			}
			for _, c := range calls[1:] {
				event, detail := eventOf(t, c.body)
				if _, has := detail["password"]; has {
					t.Fatalf("%s was sent with a value", c.inc.EventID)
				}
				if !strings.Contains(capturedJSON(t, event), `"lost":true`) {
					t.Fatalf("%s: captured %s, want lost", c.inc.EventID, capturedJSON(t, event))
				}
			}
		})
	}
}

// earlierReleaseFile writes a spool file as a release before held values
// wrote it: the captured value in clear in the event's detail.
func earlierReleaseFile(t *testing.T, dir string, at time.Time, id, field, value string) string {
	t.Helper()
	name := spoolName(at)
	inc := sshTrigger(id, "")
	detail := inc.Event.(map[string]interface{})["detail"].(map[string]interface{})
	delete(detail, "password")
	detail[field] = value
	raw, err := json.Marshal(inc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(value)) {
		t.Fatal("the fixture does not hold the value in clear")
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestOpenRewritesAnEarlierReleasesFileAndHoldsItsValue(t *testing.T) {
	dir := t.TempDir()
	const line = "alice::EXAMPLE:1122334455667788:00112233445566778899aabbccddeeff:0101000000000000"
	name := earlierReleaseFile(t, dir, time.Now().Add(-time.Hour), "earlier", "hashcat", line)
	// A second earlier file: incident() carries password "hunter2" in clear.
	writeSpoolFile(t, dir, time.Now().Add(-time.Minute))

	s := openT(t, dir)
	noValueOnDisk(t, dir, line)
	noValueOnDisk(t, dir, "hunter2")
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("the rewritten file is not under its name: %v", err)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if event, _ := eventOf(t, body); capturedJSON(t, event) != fmt.Sprintf(`[{"length":%d,"name":"hashcat"}]`, len(line)) {
		t.Fatalf("captured on disk = %s", capturedJSON(t, event))
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("rewritten file mode %v (%v), want 0600", fi.Mode().Perm(), err)
		}
	}
	for _, e := range mustReadDir(t, dir) {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	var onDisk int64
	for _, f := range readSpoolFiles(t, dir) {
		onDisk += int64(len(f))
	}
	s.mu.Lock()
	files, size := s.files, s.bytes
	s.mu.Unlock()
	if files != 2 || size != onDisk {
		t.Fatalf("counts %d files, %d bytes; on disk 2 files, %d bytes", files, size, onDisk)
	}

	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "both sent", func() bool { return len(rec.snapshot()) == 2 && s.Len() == 0 })
	event, detail := eventOf(t, rec.snapshot()[0].body)
	if detail["hashcat"] != line {
		t.Fatalf("the earlier file was sent with hashcat %v, want its value", detail["hashcat"])
	}
	if _, has := event["captured"]; has {
		t.Fatalf("captured %v went with the value", event["captured"])
	}
	if _, detail := eventOf(t, rec.snapshot()[1].body); detail["password"] != "hunter2" {
		t.Fatalf("the second earlier file was sent with password %v", detail["password"])
	}
	waitFor(t, "nothing held", func() bool { n, _ := heldCount(s); return n == 0 })
}

func mustReadDir(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestOpenLeavesAnEarlierFileItCannotRewriteAndSaysSoOnce(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user for directory permissions to bite")
	}
	dir := t.TempDir()
	a := earlierReleaseFile(t, dir, time.Now().Add(-2*time.Hour), "a", "password", "first-value")
	b := earlierReleaseFile(t, dir, time.Now().Add(-time.Hour), "b", "password", "second-value")
	before := map[string][]byte{}
	for _, name := range []string{a, b} {
		before[name], _ = os.ReadFile(filepath.Join(dir, name))
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	logs := captureLog(t)
	s := openT(t, dir)
	for name, raw := range before {
		if now, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(now, raw) {
			t.Fatalf("%s changed", name)
		}
	}
	if n := strings.Count(logs.String(), "2 trigger(s) written by an earlier release still hold a captured value on disk"); n != 1 {
		t.Fatalf("want the count said once:\n%s", logs.String())
	}
	if n, _ := heldCount(s); n != 0 {
		t.Fatalf("%d values held for files left as they were", n)
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "both sent", func() bool { return len(rec.snapshot()) >= 2 })
	if _, detail := eventOf(t, rec.snapshot()[0].body); detail["password"] != "first-value" {
		t.Fatalf("a file left as it was is sent as written: %v", detail)
	}
}

func TestATooOldFileForgetsItsValue(t *testing.T) {
	clock := &movableClock{}
	clock.nanos.Store(time.Now().UnixNano())
	s := openT(t, t.TempDir(), WithClock(clock.now))
	s.Put(sshTrigger("aged", heldPassword))
	if n, _ := heldCount(s); n != 1 {
		t.Fatalf("%d held, want 1", n)
	}
	clock.nanos.Add(int64(MaxAge + time.Hour))
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the old file dropped", func() bool { return s.Len() == 0 })
	waitFor(t, "its value forgotten", func() bool { n, size := heldCount(s); return n == 0 && size == 0 })
	if len(rec.snapshot()) != 0 {
		t.Fatal("a file older than MaxAge was sent")
	}
}

func TestPruneForgetsTheValuesOfTheFilesItDrops(t *testing.T) {
	clock := &movableClock{}
	clock.nanos.Store(time.Now().UnixNano())
	s := openT(t, t.TempDir(), WithClock(clock.now))
	s.Put(sshTrigger("old", heldPassword))
	clock.nanos.Add(int64(2 * time.Hour))
	s.Put(sshTrigger("young", "young-value"))
	clock.nanos.Add(int64(MaxAge - time.Hour))
	if n := s.Prune(); n != 1 {
		t.Fatalf("Prune dropped %d, want 1", n)
	}
	s.held.mu.Lock()
	_, old := s.held.byID["old"]
	_, young := s.held.byID["young"]
	s.held.mu.Unlock()
	if old || !young {
		t.Fatalf("held after Prune: old %v, young %v; want only young", old, young)
	}
}

func TestADroppedTriggerForgetsItsValue(t *testing.T) {
	s := openT(t, t.TempDir(), WithLimits(0, 1<<20))
	s.Put(sshTrigger("dropped", heldPassword))
	if n, _ := heldCount(s); n != 0 {
		t.Fatalf("a trigger the spool dropped left %d held value(s)", n)
	}
	m := Memory(testFields, WithBackoff(fastBackoff))
	for i := 0; i < memQueueSize+2; i++ {
		m.Put(sshTrigger(fmt.Sprintf("m%03d", i), heldPassword))
	}
	if n, _ := heldCount(m); n != memQueueSize {
		t.Fatalf("%d held with %d queued, want one per queued trigger", n, memQueueSize)
	}
}

func TestPutStripsAnEventOfAnyShape(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(api.Incident{TokenID: "tok1", Severity: "high", EventID: "raw",
		Event: json.RawMessage(`{"kind":"agent","detail":{"sensor":"smb","hashcat":"bob::EXAMPLE:aa:bb:cc","n":12345678901234567890}}`)})
	noValueOnDisk(t, dir, "bob::EXAMPLE")
	files := readSpoolFiles(t, dir)
	if len(files) != 1 || !bytes.Contains(files[0], []byte(`12345678901234567890`)) {
		t.Fatalf("the rest of the event changed: %s", files)
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "sent", func() bool { return len(rec.snapshot()) == 1 })
	if _, detail := eventOf(t, rec.snapshot()[0].body); detail["hashcat"] != "bob::EXAMPLE:aa:bb:cc" {
		t.Fatalf("hashcat %v", detail["hashcat"])
	}
}

func TestStrip(t *testing.T) {
	event := map[string]interface{}{
		"kind": "agent",
		"detail": map[string]interface{}{
			"sensor": "ssh", "password": "a😀b", "hashcat": float64(1234), "other": "x",
		},
	}
	out, values := strip(event, testFields)
	if want := map[string]string{"password": "a😀b", "hashcat": "1234"}; !reflect.DeepEqual(values, want) {
		t.Fatalf("values %v, want %v", values, want)
	}
	raw, _ := json.Marshal(out)
	if string(raw) != `{"captured":[{"length":4,"name":"password"},{"length":4,"name":"hashcat"}],"detail":{"other":"x","sensor":"ssh"},"kind":"agent"}` {
		t.Fatalf("stripped event %s", raw)
	}
	if d := event["detail"].(map[string]interface{}); d["password"] != "a😀b" {
		t.Fatal("strip changed its input")
	}

	nul := map[string]interface{}{"detail": map[string]interface{}{"password": nil}}
	out, values = strip(nul, testFields)
	if raw, _ := json.Marshal(out); string(raw) != `{"captured":[{"length":0,"name":"password"}],"detail":{}}` || values["password"] != "" {
		t.Fatalf("a null value: %s %v", raw, values)
	}

	for _, plain := range []map[string]interface{}{
		{"detail": map[string]interface{}{"Password": "x", "username": "root"}},
		{"detail": "password"},
		{"password": "top-level, not in detail"},
	} {
		out, values := strip(plain, testFields)
		if values != nil || !reflect.DeepEqual(out, plain) {
			t.Fatalf("strip(%v) = %v, %v; want it unchanged", plain, out, values)
		}
	}
}

// A file that does not decode as a whole but still names its event (a
// field of the wrong type) is discarded, and the values held for that
// event are forgotten with it.
func TestAnUndecodableFileForgetsTheValueItsEventIDNames(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	if !s.held.hold("broken", map[string]string{"password": heldPassword}) {
		t.Fatal("hold refused")
	}
	name := spoolName(time.Now())
	raw := `{"tokenId":"tok1","severity":5,"eventId":"broken","event":{"captured":[{"name":"password","length":11}]}}`
	if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.files, s.bytes = 1, int64(len(raw))
	s.mu.Unlock()
	captureLog(t)
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the undecodable file discarded", func() bool { return len(spoolFiles(t, dir)) == 0 })
	waitFor(t, "its value forgotten", func() bool { n, size := heldCount(s); return n == 0 && size == 0 })
	if len(rec.snapshot()) != 0 {
		t.Fatal("an undecodable file was sent")
	}
}

// An earlier release's file whose value the held values have no room for
// is left as it was, its value on disk, and sent with it: the upgrade never
// destroys a value that was safe on disk. The files left are counted and
// said once.
func TestAnEarlierFileTheHeldValuesHaveNoRoomForIsLeftAndSentWithItsValue(t *testing.T) {
	dir := t.TempDir()
	earlierReleaseFile(t, dir, time.Now().Add(-3*time.Hour), "first", "password", "the-first-value")
	second := earlierReleaseFile(t, dir, time.Now().Add(-2*time.Hour), "second", "password", "the-second-value")
	third := earlierReleaseFile(t, dir, time.Now().Add(-time.Hour), "third", "hashcat", "the-third-value")
	before := map[string][]byte{}
	for _, name := range []string{second, third} {
		before[name], _ = os.ReadFile(filepath.Join(dir, name))
	}
	logs := captureLog(t)
	s := openT(t, dir, WithHeldLimits(1, 1<<20))
	// The first is rewritten and its value held; the others have no room.
	noValueOnDisk(t, dir, "the-first-value")
	for name, raw := range before {
		if now, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(now, raw) {
			t.Fatalf("%s was rewritten with the held values full", name)
		}
	}
	if n := strings.Count(logs.String(), "2 trigger(s) written by an earlier release keep their captured value on disk"); n != 1 {
		t.Fatalf("want the count said once:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "marked lost") {
		t.Fatalf("a value left on disk is not lost:\n%s", logs.String())
	}
	if n, _ := heldCount(s); n != 1 {
		t.Fatalf("%d values held, want the first file's", n)
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "all sent", func() bool { return len(rec.snapshot()) == 3 && s.Len() == 0 })
	for i, want := range []struct{ field, value string }{
		{"password", "the-first-value"},
		{"password", "the-second-value"},
		{"hashcat", "the-third-value"},
	} {
		event, detail := eventOf(t, rec.snapshot()[i].body)
		if detail[want.field] != want.value {
			t.Fatalf("trigger %d was sent with %s %v, want its value", i, want.field, detail[want.field])
		}
		if _, has := event["captured"]; has {
			t.Fatalf("trigger %d: captured %v went with the value", i, event["captured"])
		}
	}
	waitFor(t, "nothing held", func() bool { n, _ := heldCount(s); return n == 0 })
}
