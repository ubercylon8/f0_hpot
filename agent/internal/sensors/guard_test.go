// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func stateOf(t *testing.T, i int) SensorState {
	t.Helper()
	states := States()
	if len(states) <= i {
		t.Fatalf("States() has %d entries, want more than %d", len(states), i)
	}
	return states[i]
}

func TestPanickingHandlerClosesOneConnectionAndTheSensorKeepsAccepting(t *testing.T) {
	addr := make(chan string, 1)
	registerFunc(t, "test_panic_echo", func(ctx context.Context, _ map[string]interface{}, report Reporter) error {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr <- ln.Addr().String()
		handle := func(conn net.Conn, _ string, _ Reporter) {
			defer conn.Close()
			b := make([]byte, 1)
			if _, err := io.ReadFull(conn, b); err != nil {
				return
			}
			if b[0] == 'P' {
				panic("hostile byte")
			}
			_, _ = conn.Write(b)
		}
		return serveListener(ctx, "test_panic_echo", ln, "", handle, report)
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_panic_echo", Enabled: true}}, func(Trigger) {})

	var a string
	select {
	case a = <-addr:
	case <-time.After(2 * time.Second):
		t.Fatal("test sensor did not start")
	}

	bad := dial(t, a)
	_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = bad.Write([]byte("P"))
	if n, err := bad.Read(make([]byte, 1)); err == nil {
		t.Fatalf("the panicking connection stayed open (read %d bytes)", n)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("the panicking connection was not closed: %v", err)
	}

	good := dial(t, a)
	_ = good.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = good.Write([]byte("x"))
	echo := make([]byte, 1)
	if _, err := io.ReadFull(good, echo); err != nil || echo[0] != 'x' {
		t.Fatalf("the sensor stopped serving after a panic: %q, %v", echo, err)
	}

	// The handler's own deferred Close runs before guardConn recovers, so
	// the client can see EOF a moment before the panic is counted.
	waitFor(t, 2*time.Second, "the panic to be counted", func() bool { return stateOf(t, 0).Panics >= 1 })
	st := stateOf(t, 0)
	if st.Panics != 1 || st.State != "running" {
		t.Fatalf("state after one handler panic = %+v, want running with 1 panic", st)
	}
}

func TestStartPanicMarksTheSensorFailed(t *testing.T) {
	registerFunc(t, "test_start_panic", func(context.Context, map[string]interface{}, Reporter) error {
		panic("boom")
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_start_panic", Enabled: true}}, func(Trigger) {})
	waitFor(t, 2*time.Second, "failed state", func() bool { return stateOf(t, 0).State == "failed" })
	st := stateOf(t, 0)
	if !strings.Contains(st.Error, "panic") || !strings.Contains(st.Error, "boom") {
		t.Fatalf("error %q does not name the panic", st.Error)
	}
	if st.Panics != 1 {
		t.Fatalf("panics = %d, want 1", st.Panics)
	}
}

func TestStartErrorMarksTheSensorFailed(t *testing.T) {
	registerFunc(t, "test_start_error", func(context.Context, map[string]interface{}, Reporter) error {
		return errors.New("listen: address already in use")
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_start_error", Enabled: true}}, func(Trigger) {})
	waitFor(t, 2*time.Second, "failed state", func() bool { return stateOf(t, 0).State == "failed" })
	if st := stateOf(t, 0); st.Error != "listen: address already in use" || st.Panics != 0 {
		t.Fatalf("state = %+v", st)
	}
}

func TestAnOverlongErrorIsCutTo500Bytes(t *testing.T) {
	registerFunc(t, "test_start_long_error", func(context.Context, map[string]interface{}, Reporter) error {
		return errors.New(strings.Repeat("é", 400)) // 800 bytes
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_start_long_error", Enabled: true}}, func(Trigger) {})
	waitFor(t, 2*time.Second, "failed state", func() bool { return stateOf(t, 0).State == "failed" })
	e := stateOf(t, 0).Error
	if len(e) > 500 || len(e) < 498 || !strings.HasPrefix(strings.Repeat("é", 400), e) {
		t.Fatalf("error cut to %d bytes, want at most 500 on a character boundary", len(e))
	}
}

// Stopping a generation is not a failure, even though Start returns.
func TestRunningSensorReportsRunning(t *testing.T) {
	started := make(chan struct{})
	registerFunc(t, "test_running", func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		close(started)
		<-ctx.Done()
		return errors.New("listener closed")
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_running", Enabled: true}}, func(Trigger) {})
	<-started
	if st := stateOf(t, 0); st.State != "running" || st.Error != "" || st.Panics != 0 {
		t.Fatalf("state = %+v, want running", st)
	}
	StopAll()
	if got := States(); len(got) != 0 {
		t.Fatalf("States() after StopAll = %+v, want none", got)
	}
}

func TestStatesCarryTheSpecIDAndSkipDisabledSpecs(t *testing.T) {
	block := func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		<-ctx.Done()
		return nil
	}
	registerFunc(t, "test_state_a", block)
	registerFunc(t, "test_state_b", block)
	StartAll([]SensorSpec{
		{ID: "a1", Kind: "test_state_a", Enabled: true},
		{ID: "off", Kind: "test_state_a", Enabled: false},
		{ID: "b1", Kind: "test_state_b", Enabled: true},
		{ID: "x1", Kind: "test_not_in_this_build", Enabled: true},
	}, func(Trigger) {})

	got := States()
	if len(got) != 3 {
		t.Fatalf("States() = %+v, want three entries", got)
	}
	want := []SensorState{
		{ID: "a1", Kind: "test_state_a", State: "running"},
		{ID: "b1", Kind: "test_state_b", State: "running"},
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("States()[%d] = %+v, want %+v", i, got[i], w)
		}
	}
	if x := got[2]; x.ID != "x1" || x.State != "failed" || !strings.Contains(x.Error, "not available") {
		t.Errorf("an unavailable kind = %+v, want failed", x)
	}
}

// Counts belong to a generation: the next StartAll starts them again.
func TestPanicCountsStartAgainWithEachGeneration(t *testing.T) {
	registerFunc(t, "test_generation", func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		guardConn(ctx, "test_generation", func() { panic("once") })
		<-ctx.Done()
		return nil
	})
	spec := []SensorSpec{{ID: "s1", Kind: "test_generation", Enabled: true}}
	StartAll(spec, func(Trigger) {})
	waitFor(t, 2*time.Second, "one panic", func() bool { return stateOf(t, 0).Panics == 1 })
	StartAll(spec, func(Trigger) {})
	waitFor(t, 2*time.Second, "one panic in the new generation", func() bool { return stateOf(t, 0).Panics == 1 })
	time.Sleep(50 * time.Millisecond)
	if st := stateOf(t, 0); st.Panics != 1 {
		t.Fatalf("panics carried over between generations: %+v", st)
	}
}

// guardConn without a sensor record in its context still recovers.
func TestGuardConnRecoversWithoutASensor(t *testing.T) {
	ran := false
	guardConn(context.Background(), "test", func() { ran = true; panic("x") })
	if !ran {
		t.Fatal("fn did not run")
	}
}

func TestHTTPLoginPanicClosesTheConnectionAndCounts(t *testing.T) {
	registerFunc(t, "test_http_guard", func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		<-ctx.Done()
		return nil
	})
	StartAll([]SensorSpec{{ID: "s1", Kind: "test_http_guard", Enabled: true}}, func(Trigger) {})
	// Borrow the running record's context the way Start would hand it on.
	ctx := withRecord(context.Background(), currentRecord(t, 0))

	h := guardHTTP(ctx, "http_login", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("hostile request")
	}))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("a panicking handler answered %s", resp.Status)
	}
	if st := stateOf(t, 0); st.Panics != 1 {
		t.Fatalf("panics = %d, want 1", st.Panics)
	}
}

func currentRecord(t *testing.T, i int) *runRecord {
	t.Helper()
	genMu.Lock()
	defer genMu.Unlock()
	if len(genRecords) <= i {
		t.Fatalf("no record %d in the running generation", i)
	}
	return genRecords[i]
}

// UpdateIDs renames the running records without restarting anything:
// position among the enabled specs decides which record gets which id.
func TestUpdateIDsRenamesTheRunningRecordsInPlace(t *testing.T) {
	var starts atomic.Int32
	block := func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		starts.Add(1)
		<-ctx.Done()
		return nil
	}
	registerFunc(t, "test_ids_a", block)
	registerFunc(t, "test_ids_b", block)
	StartAll([]SensorSpec{
		{ID: "a1", Kind: "test_ids_a", Enabled: true},
		{ID: "off", Kind: "test_ids_a", Enabled: false},
		{ID: "b1", Kind: "test_ids_b", Enabled: true},
	}, func(Trigger) {})
	waitFor(t, 2*time.Second, "both sensors started", func() bool { return starts.Load() == 2 })

	UpdateIDs([]SensorSpec{
		{ID: "a2", Kind: "test_ids_a", Enabled: true},
		{ID: "off2", Kind: "test_ids_a", Enabled: false},
		{ID: "b2", Kind: "test_ids_b", Enabled: true},
	})
	if got := States(); len(got) != 2 || got[0].ID != "a2" || got[1].ID != "b2" {
		t.Fatalf("States() = %+v, want ids a2, b2", got)
	}

	// A list that does not line up with the running one changes nothing:
	// a wrong id would put one sensor's state on another.
	UpdateIDs([]SensorSpec{{ID: "a3", Kind: "test_ids_a", Enabled: true}})
	UpdateIDs([]SensorSpec{
		{ID: "b3", Kind: "test_ids_b", Enabled: true},
		{ID: "a3", Kind: "test_ids_a", Enabled: true},
	})
	if got := States(); len(got) != 2 || got[0].ID != "a2" || got[1].ID != "b2" {
		t.Fatalf("States() = %+v after mismatched lists, want ids a2, b2 kept", got)
	}

	time.Sleep(20 * time.Millisecond)
	if n := starts.Load(); n != 2 {
		t.Fatalf("sensors started %d times; UpdateIDs must not restart them", n)
	}
}
