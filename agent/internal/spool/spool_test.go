// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package spool

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
)

const waitLimit = 5 * time.Second

// testFields are the captured fields the agent holds (sensors.CapturedFields).
var testFields = []string{"password", "hashcat"}

// TestMain keeps the spool's log lines out of a non-verbose run.
func TestMain(m *testing.M) {
	flag.Parse()
	if !testing.Verbose() {
		log.SetOutput(io.Discard)
	}
	os.Exit(m.Run())
}

func fastBackoff(int) time.Duration { return time.Millisecond }

// stepClock starts at start and moves 1µs per call, so consecutive Puts get
// distinct, increasing names even where the wall clock is coarse.
func stepClock(start time.Time) func() time.Time {
	var n atomic.Int64
	return func() time.Time { return start.Add(time.Duration(n.Add(1)) * time.Microsecond) }
}

// sent is one call to the fake sender, as the API would have received it.
type sent struct {
	at   time.Time
	inc  api.Incident
	body map[string]interface{}
}

// recorder is a fake Sender. reply decides each call's outcome; nil means Done.
type recorder struct {
	mu    sync.Mutex
	calls []sent
	reply func(n int, inc api.Incident) (api.ReportResult, error)
}

func (r *recorder) send(inc api.Incident) (api.ReportResult, error) {
	raw, err := json.Marshal(inc)
	if err != nil {
		panic(err)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(raw, &body); err != nil {
		panic(err)
	}
	r.mu.Lock()
	r.calls = append(r.calls, sent{at: time.Now(), inc: inc, body: body})
	n := len(r.calls)
	reply := r.reply
	r.mu.Unlock()
	if reply != nil {
		return reply(n, inc)
	}
	return api.ReportResult{Done: true, Status: 201}, nil
}

func (r *recorder) snapshot() []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sent(nil), r.calls...)
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// startRun runs s.Run in the background and stops it when the test ends.
func startRun(t *testing.T, s *Spool, send Sender) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, send)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(waitLimit):
			t.Error("Run did not return after cancel")
		}
	})
}

func incident(token, id string) api.Incident {
	return api.Incident{
		TokenID:  token,
		Severity: "high",
		EventID:  id,
		Event: map[string]interface{}{
			"kind":      "agent",
			"tokenHint": token,
			"timestamp": "2026-12-10T00:00:00Z",
			"sourceIp":  "192.0.2.7",
			"detail":    map[string]interface{}{"sensor": "ssh", "username": "root", "password": "hunter2"},
		},
	}
}

func spoolFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if namePattern.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

func eventIDs(calls []sent) []string {
	out := make([]string, len(calls))
	for i, c := range calls {
		out[i] = c.inc.EventID
	}
	return out
}

func openT(t *testing.T, dir string, opts ...Option) *Spool {
	t.Helper()
	s, err := Open(dir, testFields, append([]Option{WithBackoff(fastBackoff), WithClock(stepClock(time.Now()))}, opts...)...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPutWritesOnePrivateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openT(t, dir)
	inc := incident("tok1", "")
	s.Put(inc)

	files := spoolFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("want one spool file, got %v", files)
	}
	if s.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", s.Len())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	var got api.Incident
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("spool file is not an incident: %v", err)
	}
	if len(got.EventID) != 32 {
		t.Fatalf("EventID not set: %q", got.EventID)
	}
	if got.TokenID != "tok1" {
		t.Fatalf("TokenID = %q", got.TokenID)
	}
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on windows")
	}
	fi, err := os.Stat(filepath.Join(dir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", di.Mode().Perm())
	}
}

func TestRunSendsOldestFirstAndDeletes(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	for _, id := range []string{"a", "b", "c"} {
		s.Put(incident("tok1", id))
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "three sends and an empty spool", func() bool { return len(rec.snapshot()) == 3 && s.Len() == 0 })
	if got := strings.Join(eventIDs(rec.snapshot()), ","); got != "a,b,c" {
		t.Fatalf("send order %s, want a,b,c", got)
	}
	waitFor(t, "files deleted", func() bool { return len(spoolFiles(t, dir)) == 0 })
}

func TestRunKeepsAndRetriesOnFailure(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(incident("tok1", ""))
	rec := &recorder{reply: func(n int, _ api.Incident) (api.ReportResult, error) {
		switch n {
		case 1:
			return api.ReportResult{}, fmt.Errorf("connection refused")
		case 2:
			return api.ReportResult{Status: 503}, nil
		}
		return api.ReportResult{Done: true, Status: 201}, nil
	}}
	startRun(t, s, rec.send)
	waitFor(t, "spool drained", func() bool { return s.Len() == 0 })
	calls := rec.snapshot()
	if len(calls) != 3 {
		t.Fatalf("want 3 calls, got %d", len(calls))
	}
	if calls[0].inc.EventID == "" || calls[0].inc.EventID != calls[1].inc.EventID || calls[1].inc.EventID != calls[2].inc.EventID {
		t.Fatalf("retries must reuse the event id: %v", eventIDs(calls))
	}
	if len(spoolFiles(t, dir)) != 0 {
		t.Fatal("file not deleted after Done")
	}
}

func TestRunHonoursRetryAfter(t *testing.T) {
	s := openT(t, t.TempDir())
	s.Put(incident("tok1", "x"))
	rec := &recorder{reply: func(n int, _ api.Incident) (api.ReportResult, error) {
		if n == 1 {
			return api.ReportResult{Status: 429, RetryAfter: 50 * time.Millisecond}, nil
		}
		return api.ReportResult{Done: true, Status: 201}, nil
	}}
	startRun(t, s, rec.send)
	waitFor(t, "two calls", func() bool { return len(rec.snapshot()) == 2 })
	calls := rec.snapshot()
	if gap := calls[1].at.Sub(calls[0].at); gap < 50*time.Millisecond {
		t.Fatalf("retried after %v, want at least the 50ms Retry-After", gap)
	}
}

func TestSpoolSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	for i := 0; i < 3; i++ {
		s.Put(incident("tok1", ""))
	}
	var want []string
	for _, name := range spoolFiles(t, dir) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var inc api.Incident
		if err := json.Unmarshal(raw, &inc); err != nil {
			t.Fatal(err)
		}
		want = append(want, inc.EventID)
	}

	again := openT(t, dir)
	if again.Len() != 3 {
		t.Fatalf("Len() after reopen = %d, want 3", again.Len())
	}
	rec := &recorder{}
	startRun(t, again, rec.send)
	waitFor(t, "three sends", func() bool { return len(rec.snapshot()) == 3 })
	if got := strings.Join(eventIDs(rec.snapshot()), ","); got != strings.Join(want, ",") {
		t.Fatalf("after restart sent %s, want %s", got, strings.Join(want, ","))
	}
}

func TestPutDoesNotBlockOnAStuckSender(t *testing.T) {
	s := openT(t, t.TempDir())
	release := make(chan struct{})
	called := make(chan struct{}, 1)
	stuck := func(api.Incident) (api.ReportResult, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		<-release
		return api.ReportResult{Done: true}, nil
	}
	startRun(t, s, stuck)
	t.Cleanup(func() { close(release) }) // runs before startRun's cleanup
	s.Put(incident("tok1", ""))
	select {
	case <-called:
	case <-time.After(waitLimit):
		t.Fatal("sender never called")
	}
	// A Put that waited for the sender would never return: the sender is
	// released only at cleanup. So the bound is generous, not a budget: each
	// Put syncs a file, and a loaded machine takes over a second for a
	// hundred of them.
	const stuckLimit = 30 * time.Second
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			s.Put(incident("tok1", ""))
		}
	}()
	select {
	case <-done:
	case <-time.After(stuckLimit):
		t.Fatalf("100 Puts did not finish within %v with a stuck sender", stuckLimit)
	}
	if s.Len() != 101 {
		t.Fatalf("Len() = %d, want 101", s.Len())
	}
}

func TestOverflowKeepsOldestAndReportsTheRest(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir, WithLimits(5, 1<<20))
	var ids []string
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("ev%d", i)
		ids = append(ids, id)
		s.Put(incident("tok1", id))
	}
	if s.Len() != 5 {
		t.Fatalf("Len() = %d, want 5", s.Len())
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "six sends", func() bool { return len(rec.snapshot()) >= 6 })
	calls := rec.snapshot()
	if got := strings.Join(eventIDs(calls[:5]), ","); got != strings.Join(ids[:5], ",") {
		t.Fatalf("kept %s, want the oldest five %s", got, strings.Join(ids[:5], ","))
	}
	summary := calls[5]
	if summary.inc.TokenID != "tok1" || summary.inc.Severity != "high" || summary.inc.EventID == "" {
		t.Fatalf("summary incident: %+v", summary.inc)
	}
	event, _ := summary.body["event"].(map[string]interface{})
	detail, _ := event["detail"].(map[string]interface{})
	if event["kind"] != "agent" || event["tokenHint"] != "tok1" {
		t.Fatalf("summary event: %v", event)
	}
	if detail["event"] != "spool_overflow" || detail["sensor"] != "agent" || detail["dropped"] != float64(3) {
		t.Fatalf("summary detail: %v", detail)
	}
	if detail["first"] == "" || detail["last"] == "" {
		t.Fatalf("summary detail lacks first/last: %v", detail)
	}
	waitFor(t, "overflow.json removed", func() bool {
		_, err := os.Stat(filepath.Join(dir, overflowName))
		return os.IsNotExist(err)
	})
	time.Sleep(20 * time.Millisecond)
	if n := len(rec.snapshot()); n != 6 {
		t.Fatalf("want exactly 6 sends, got %d", n)
	}
}

func TestOverflowIsCountedPerToken(t *testing.T) {
	s := openT(t, t.TempDir(), WithLimits(1, 1<<20))
	s.Put(incident("keep", "k"))
	for i := 0; i < 2; i++ {
		s.Put(incident("tokA", ""))
	}
	for i := 0; i < 4; i++ {
		s.Put(incident("tokB", ""))
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "three sends", func() bool { return len(rec.snapshot()) >= 3 })
	got := map[string]float64{}
	for _, c := range rec.snapshot()[1:] {
		event, _ := c.body["event"].(map[string]interface{})
		detail, _ := event["detail"].(map[string]interface{})
		if detail["event"] != "spool_overflow" {
			t.Fatalf("unexpected send: %v", c.body)
		}
		got[c.inc.TokenID], _ = detail["dropped"].(float64)
	}
	if len(got) != 2 || got["tokA"] != 2 || got["tokB"] != 4 {
		t.Fatalf("per-token counts %v, want tokA=2 tokB=4", got)
	}
}

// paddedIncident marshals to exactly size bytes.
func paddedIncident(t *testing.T, size int) api.Incident {
	t.Helper()
	inc := incident("tok1", "0123456789abcdef0123456789abcdef")
	detail := inc.Event.(map[string]interface{})["detail"].(map[string]interface{})
	detail["pad"] = ""
	raw, _ := json.Marshal(inc)
	detail["pad"] = strings.Repeat("x", size-len(raw))
	raw, _ = json.Marshal(inc)
	if len(raw) != size {
		t.Fatalf("padded incident is %d bytes, want %d", len(raw), size)
	}
	return inc
}

func TestByteLimit(t *testing.T) {
	s := openT(t, t.TempDir(), WithLimits(1000, 2048))
	for i := 0; i < 3; i++ {
		s.Put(paddedIncident(t, 1000))
	}
	if s.Len() != 2 {
		t.Fatalf("Len() = %d, want 2: the third 1000-byte event exceeds 2048 bytes", s.Len())
	}
}

func TestOversizedEventIsRefused(t *testing.T) {
	s := openT(t, t.TempDir())
	s.Put(paddedIncident(t, maxEventBytes+1))
	if s.Len() != 0 {
		t.Fatalf("an event over %d bytes was spooled", maxEventBytes)
	}
	s.mu.Lock()
	rec, ok := s.overflow["tok1"]
	s.mu.Unlock()
	if !ok || rec.Count != 1 {
		t.Fatalf("oversized event not counted as overflow: %+v", s.overflow)
	}
}

func TestCorruptFileIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	// The clock sits just after the corrupt files' timestamps so they are
	// recent, sort first, and are rejected for their content, not their age.
	s := openT(t, dir, WithClock(stepClock(time.Unix(0, 1000))))
	bad1 := "0000000000000000001-deadbeef.json"
	bad2 := "0000000000000000002-deadbeef.json"
	if err := os.WriteFile(filepath.Join(dir, bad1), []byte(`{"tokenId":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bad2), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Put(incident("tok1", "good1"))
	s.Put(incident("tok1", "good2"))
	logs := captureLog(t)
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "two sends", func() bool { return len(rec.snapshot()) == 2 })
	if got := strings.Join(eventIDs(rec.snapshot()), ","); got != "good1,good2" {
		t.Fatalf("sent %s, want good1,good2", got)
	}
	waitFor(t, "spool empty", func() bool { return len(spoolFiles(t, dir)) == 0 })
	for _, name := range []string{bad1, bad2} {
		if !strings.Contains(logs.String(), name) {
			t.Fatalf("discarded file %s not named in the log:\n%s", name, logs.String())
		}
	}
}

func spoolName(at time.Time) string {
	return fmt.Sprintf("%019d-0badc0de.json", at.UnixNano())
}

func TestOpenPrunesOldFiles(t *testing.T) {
	dir := t.TempDir()
	old := spoolName(time.Now().Add(-8 * 24 * time.Hour))
	recent := spoolName(time.Now().Add(-6 * 24 * time.Hour))
	for _, name := range []string{old, recent} {
		raw, _ := json.Marshal(incident("tok1", name))
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := openT(t, dir)
	if s.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", s.Len())
	}
	if _, err := os.Stat(filepath.Join(dir, old)); !os.IsNotExist(err) {
		t.Fatal("8-day-old file not pruned")
	}
	if _, err := os.Stat(filepath.Join(dir, recent)); err != nil {
		t.Fatal("6-day-old file pruned")
	}
}

func TestOpenRemovesLeftoverTempFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "put-123.tmp"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openT(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "put-123.tmp")); !os.IsNotExist(err) {
		t.Fatal("leftover temp file not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "unrelated.txt")); err != nil {
		t.Fatal("a file outside the name pattern was touched")
	}
	if s.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", s.Len())
	}
}

func TestUnwritableDirFallsBackToMemory(t *testing.T) {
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
	s.Put(incident("tok1", "mem1"))
	if s.Len() != 0 {
		t.Fatalf("Len() = %d; nothing should be on disk", s.Len())
	}
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the in-memory event is sent", func() bool { return len(rec.snapshot()) == 1 })
	if got := rec.snapshot()[0].inc.EventID; got != "mem1" {
		t.Fatalf("sent %q, want mem1", got)
	}
}

// --- behaviour beyond the brief's list (controller resolutions) ---

func TestOverflowSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir, WithLimits(0, 1<<20))
	s.Put(incident("tok1", ""))
	s.Put(incident("tok1", ""))
	s.persistOverflow() // what Run would do within a second

	again := openT(t, dir)
	rec := &recorder{}
	startRun(t, again, rec.send)
	waitFor(t, "summary sent", func() bool { return len(rec.snapshot()) == 1 })
	event, _ := rec.snapshot()[0].body["event"].(map[string]interface{})
	detail, _ := event["detail"].(map[string]interface{})
	if detail["dropped"] != float64(2) {
		t.Fatalf("summary after restart: %v", detail)
	}
}

func TestOverflowSummaryIsRetriedWithTheSameEventID(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir, WithLimits(0, 1<<20))
	s.Put(incident("tok1", ""))
	rec := &recorder{reply: func(n int, _ api.Incident) (api.ReportResult, error) {
		if n == 1 {
			return api.ReportResult{Status: 502}, nil
		}
		return api.ReportResult{Done: true, Status: 201}, nil
	}}
	startRun(t, s, rec.send)
	waitFor(t, "two calls", func() bool { return len(rec.snapshot()) == 2 })
	calls := rec.snapshot()
	if calls[0].inc.EventID != calls[1].inc.EventID {
		t.Fatalf("summary retry changed its event id: %v", eventIDs(calls))
	}
	waitFor(t, "overflow.json removed", func() bool {
		_, err := os.Stat(filepath.Join(dir, overflowName))
		return os.IsNotExist(err)
	})
}

func TestOverflowTokensAreCapped(t *testing.T) {
	s := openT(t, t.TempDir(), WithLimits(0, 1<<20))
	for i := 0; i < maxOverflowTokens+5; i++ {
		s.Put(incident(fmt.Sprintf("tok%d", i), ""))
	}
	s.mu.Lock()
	n := len(s.overflow)
	star := s.overflow[overflowOther]
	s.mu.Unlock()
	if n != maxOverflowTokens+1 || star == nil || star.Count != 5 {
		t.Fatalf("want %d tokens plus a %q bucket of 5; got %d entries, bucket %+v", maxOverflowTokens, overflowOther, n, star)
	}
	logs := captureLog(t)
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "every real token summarised", func() bool { return len(rec.snapshot()) == maxOverflowTokens })
	for _, c := range rec.snapshot() {
		if c.inc.TokenID == overflowOther {
			t.Fatal("the catch-all bucket was sent as a token")
		}
	}
	waitFor(t, "catch-all count logged", func() bool { return strings.Contains(logs.String(), "5 event(s)") })
}

func TestSymlinkIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	raw, _ := json.Marshal(incident("tok1", "outside"))
	if err := os.WriteFile(outside, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	link := spoolName(time.Now().Add(-time.Minute))
	if err := os.Symlink(outside, filepath.Join(dir, link)); err != nil {
		t.Fatal(err)
	}
	s := openT(t, dir)
	if s.Len() != 0 {
		t.Fatalf("a symlink was counted: Len() = %d", s.Len())
	}
	s.Put(incident("tok1", "inside"))
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "one send", func() bool { return len(rec.snapshot()) == 1 })
	time.Sleep(20 * time.Millisecond)
	if got := eventIDs(rec.snapshot()); len(got) != 1 || got[0] != "inside" {
		t.Fatalf("sent %v; the symlink's target must not be read", got)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("symlink target was touched")
	}
}

func TestUnreadableFileIsSkippedNotDeleted(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user for file permissions to bite")
	}
	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(incident("tok1", "locked"))
	s.Put(incident("tok1", "open"))
	locked := spoolFiles(t, dir)[0]
	if err := os.Chmod(filepath.Join(dir, locked), 0); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "the readable file is sent", func() bool { return len(rec.snapshot()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if got := eventIDs(rec.snapshot()); len(got) != 1 || got[0] != "open" {
		t.Fatalf("sent %v, want only the readable file", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, locked)); err != nil {
		t.Fatal("unreadable file was deleted")
	}
	if n := strings.Count(logs.String(), "skipping unreadable "+locked); n != 1 {
		t.Fatalf("unreadable file logged %d times, want once:\n%s", n, logs.String())
	}
}

func TestRunReturnsPromptlyDuringBackoff(t *testing.T) {
	s, err := Open(t.TempDir(), testFields, WithBackoff(func(int) time.Duration { return time.Hour }))
	if err != nil {
		t.Fatal(err)
	}
	s.Put(incident("tok1", ""))
	rec := &recorder{reply: func(int, api.Incident) (api.ReportResult, error) {
		return api.ReportResult{}, fmt.Errorf("unreachable")
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, rec.send)
	}()
	waitFor(t, "first attempt", func() bool { return len(rec.snapshot()) == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return within 1s of cancel while backing off")
	}
	if s.Len() != 1 {
		t.Fatal("the undelivered file must stay on disk")
	}
}

func TestSenderPanicIsRecovered(t *testing.T) {
	s := openT(t, t.TempDir())
	s.Put(incident("tok1", "p"))
	captureLog(t)
	rec := &recorder{reply: func(n int, _ api.Incident) (api.ReportResult, error) {
		if n == 1 {
			panic("boom")
		}
		return api.ReportResult{Done: true, Status: 201}, nil
	}}
	startRun(t, s, rec.send)
	waitFor(t, "retry after panic", func() bool { return len(rec.snapshot()) == 2 && s.Len() == 0 })
}

func TestDefaultBackoff(t *testing.T) {
	for attempt, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		for i := 0; i < 50; i++ {
			d := defaultBackoff(attempt)
			if d < base*8/10 || d > base*12/10 {
				t.Fatalf("attempt %d: %v outside %v ±20%%", attempt, d, base)
			}
		}
	}
	for _, attempt := range []int{6, 7, 30, 1000} {
		if d := defaultBackoff(attempt); d < 48*time.Second || d > 72*time.Second {
			t.Fatalf("attempt %d: %v, want 60s ±20%%", attempt, d)
		}
	}
}

func TestMemorySpoolStillSends(t *testing.T) {
	s := Memory(testFields, WithBackoff(fastBackoff))
	s.Put(incident("tok1", "m1"))
	s.Put(incident("tok1", "m2"))
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "both sent", func() bool { return len(rec.snapshot()) == 2 })
	if got := strings.Join(eventIDs(rec.snapshot()), ","); got != "m1,m2" {
		t.Fatalf("sent %s, want m1,m2", got)
	}
}

func TestFullMemoryQueueCountsAsOverflow(t *testing.T) {
	s := Memory(testFields, WithBackoff(fastBackoff))
	for i := 0; i < memQueueSize+3; i++ {
		s.Put(incident("tok1", ""))
	}
	s.mu.Lock()
	rec := s.overflow["tok1"]
	s.mu.Unlock()
	if rec == nil || rec.Count != 3 {
		t.Fatalf("want 3 counted as overflow once the memory queue is full, got %+v", rec)
	}
}

func TestUndeletableFileIsNotResentInALoop(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user for directory permissions to bite")
	}
	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(incident("tok1", "once"))
	if err := os.WriteFile(filepath.Join(dir, spoolName(time.Now())), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	captureLog(t)
	rec := &recorder{}
	startRun(t, s, rec.send)
	waitFor(t, "first send", func() bool { return len(rec.snapshot()) >= 1 })
	time.Sleep(100 * time.Millisecond)
	if n := len(rec.snapshot()); n != 1 {
		t.Fatalf("a Done file that could not be deleted was sent %d times", n)
	}
}

// movableClock steps 1µs per call from a base the test can move forward.
type movableClock struct{ nanos atomic.Int64 }

func (c *movableClock) now() time.Time { return time.Unix(0, c.nanos.Add(int64(time.Microsecond))) }

func writeSpoolFile(t *testing.T, dir string, at time.Time) string {
	t.Helper()
	name := spoolName(at)
	raw, _ := json.Marshal(incident("tok1", name))
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// A retired agent stops Run but must still age its spool out.
func TestPruneWithoutRunDropsOnlyExpiredFiles(t *testing.T) {
	dir := t.TempDir()
	clock := &movableClock{}
	start := time.Now()
	clock.nanos.Store(start.UnixNano())
	soon := writeSpoolFile(t, dir, start.Add(-MaxAge+time.Hour)) // expires in an hour
	later := writeSpoolFile(t, dir, start.Add(-MaxAge+3*time.Hour))
	s := openT(t, dir, WithClock(clock.now))
	if s.Len() != 2 {
		t.Fatalf("Len() after Open = %d, want 2", s.Len())
	}

	clock.nanos.Add(int64(2 * time.Hour))
	if n := s.Prune(); n != 1 {
		t.Fatalf("Prune() dropped %d, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(dir, soon)); !os.IsNotExist(err) {
		t.Fatal("file older than MaxAge not pruned")
	}
	if _, err := os.Stat(filepath.Join(dir, later)); err != nil {
		t.Fatal("file younger than MaxAge pruned")
	}
	if s.Len() != 1 {
		t.Fatalf("Len() after Prune = %d, want 1", s.Len())
	}
	if n := s.Prune(); n != 0 || s.Len() != 1 {
		t.Fatalf("second Prune dropped %d, Len() = %d; want 0 and 1", n, s.Len())
	}

	// The remaining file still counts toward the limits correctly.
	s.Put(incident("tok1", "fresh"))
	if s.Len() != 2 || len(spoolFiles(t, dir)) != 2 {
		t.Fatalf("Len() = %d with %d files on disk, want 2", s.Len(), len(spoolFiles(t, dir)))
	}
}

func TestPruneIsSafeAlongsidePut(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		writeSpoolFile(t, dir, time.Now().Add(-MaxAge+time.Hour).Add(time.Duration(i)*time.Millisecond))
	}
	clock := &movableClock{}
	clock.nanos.Store(time.Now().UnixNano())
	s := openT(t, dir, WithClock(clock.now))
	clock.nanos.Add(int64(2 * time.Hour)) // all 20 now expired
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			s.Put(incident("tok1", ""))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			s.Prune()
		}
	}()
	wg.Wait()
	if got, onDisk := s.Len(), len(spoolFiles(t, dir)); got != 50 || onDisk != 50 {
		t.Fatalf("Len() = %d with %d files on disk, want 50 and 50", got, onDisk)
	}
}

// A 422 from the console (the token is not assigned to this agent) is
// final: the trigger leaves the spool after one try, with one log line.
func TestA422ReportIsDropped(t *testing.T) {
	logs := captureLog(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"token_not_assigned"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := openT(t, dir)
	s.Put(incident("tok1", "a"))
	startRun(t, s, api.New(srv.URL, "agt_x", "fdk_x").ReportIncident)
	waitFor(t, "an empty spool", func() bool { return s.Len() == 0 && len(spoolFiles(t, dir)) == 0 })

	// The backoff is 1 ms here: a retry, had there been one, would be in.
	time.Sleep(50 * time.Millisecond)
	if n := hits.Load(); n != 1 {
		t.Fatalf("the console was sent the trigger %d time(s); want 1", n)
	}
	const line = "report refused by the console (token not assigned to this agent); dropped"
	if n := strings.Count(logs.String(), line); n != 1 {
		t.Fatalf("log holds the refusal line %d time(s); want 1:\n%s", n, logs.String())
	}
}
