// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// echoSensors is a test sensor kind: each run listens on 127.0.0.1 at its
// config's port (0: any), echoes every byte on each connection it accepts,
// and panics on the byte 'P'. It notes each run's address under its
// config's "tag" and counts the runs started per tag.
type echoSensors struct {
	mu     sync.Mutex
	addrs  map[string]string
	starts map[string]int
}

func newEchoSensors(t *testing.T, kind string) *echoSensors {
	t.Helper()
	e := &echoSensors{addrs: map[string]string{}, starts: map[string]int{}}
	registerFunc(t, kind, e.start)
	return e
}

func (e *echoSensors) start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	tag, _ := cfg["tag"].(string)
	port, _ := cfg["port"].(int)
	if f, ok := cfg["fail"].(string); ok {
		return errors.New(f)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.addrs[tag] = ln.Addr().String()
	e.starts[tag]++
	e.mu.Unlock()
	return serveListener(ctx, "test_echo", ln, "", func(conn net.Conn, _ string, _ Reporter) {
		b := make([]byte, 1)
		for {
			if _, err := io.ReadFull(conn, b); err != nil {
				return
			}
			if b[0] == 'P' {
				panic("hostile byte")
			}
			if _, err := conn.Write(b); err != nil {
				return
			}
		}
	}, report)
}

func (e *echoSensors) addr(tag string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addrs[tag]
}

func (e *echoSensors) startsOf(tag string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.starts[tag]
}

// waitStarts waits until the run tagged tag has started n times, and
// answers its address.
func (e *echoSensors) waitStarts(t *testing.T, tag string, n int) string {
	t.Helper()
	waitFor(t, 5*time.Second, fmt.Sprintf("%s started %d time(s)", tag, n), func() bool { return e.startsOf(tag) >= n })
	return e.addr(tag)
}

func echoSpec(id, kind, tag string, port int, more ...string) SensorSpec {
	cfg := map[string]interface{}{"tag": tag, "port": port}
	for i := 0; i+1 < len(more); i += 2 {
		cfg[more[i]] = more[i+1]
	}
	return SensorSpec{ID: id, Kind: kind, Enabled: true, Config: cfg}
}

// echoes says whether c answers one byte with the same byte.
func echoes(c net.Conn, b byte) bool {
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{b}); err != nil {
		return false
	}
	got := make([]byte, 1)
	_, err := io.ReadFull(c, got)
	return err == nil && got[0] == b
}

// closed says whether c was closed by the other side (EOF or a reset
// within 2 s; a timeout means it is still open).
func closed(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// waitEnded waits until the run of the sensor id has returned from Start.
func waitEnded(t *testing.T, id string) {
	t.Helper()
	runMu.Lock()
	r := runs[id]
	runMu.Unlock()
	if r == nil {
		t.Fatalf("no run of %s", id)
	}
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
		t.Fatalf("the run of %s did not end", id)
	}
}

func applyOK(t *testing.T, specs []SensorSpec, kept, stopped, started int) {
	t.Helper()
	k, s, st := Apply(specs, discardTriggers)
	if k != kept || s != stopped || st != started {
		t.Fatalf("Apply = %d kept, %d stopped, %d started; want %d, %d, %d", k, s, st, kept, stopped, started)
	}
}

// A sensor delivered again with the same id and configuration keeps
// running: its connections, its record and its panic count. Only the
// changed one stops and starts again.
func TestApplyRestartsOnlyTheChangedSensor(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("b", "test_echo", "B", 0)}, 0, 0, 2)
	a := dial(t, e.waitStarts(t, "A", 1))
	b := dial(t, e.waitStarts(t, "B", 1))
	if !echoes(a, 'x') || !echoes(b, 'y') {
		t.Fatal("the sensors do not echo")
	}
	// A panic in A's handler closes that connection and is counted.
	p := dial(t, e.addr("A"))
	_, _ = p.Write([]byte("P"))
	if !closed(p) {
		t.Fatal("the panicking connection stayed open")
	}
	waitFor(t, 2*time.Second, "A's panic counted", func() bool { return stateOf(t, 0).Panics == 1 })

	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("b", "test_echo", "B", 0, "banner", "changed")}, 1, 1, 1)
	if !echoes(a, 'z') {
		t.Fatal("A's connection did not survive a change to B")
	}
	if !closed(b) {
		t.Fatal("B's old connection is still served after B changed")
	}
	if !echoes(dial(t, e.waitStarts(t, "B", 2)), 'w') {
		t.Fatal("the new B does not echo")
	}
	if n := e.startsOf("A"); n != 1 {
		t.Fatalf("A started %d times; want 1", n)
	}
	st := States()
	if len(st) != 2 || st[0].ID != "a" || st[0].Panics != 1 || st[1].ID != "b" || st[1].Panics != 0 {
		t.Fatalf("States() = %+v; want a with its panic, then b", st)
	}

	// The same delivery again moves nothing.
	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("b", "test_echo", "B", 0, "banner", "changed")}, 2, 0, 0)
}

// Two sensors that swap ports both restart, and both bind: every stop is
// done before any start.
func TestApplySwapsTwoSensorsPorts(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	p1, p2 := freePort(t), freePort(t)
	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", p1), echoSpec("b", "test_echo", "B", p2)}, 0, 0, 2)
	e.waitStarts(t, "A", 1)
	e.waitStarts(t, "B", 1)

	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", p2), echoSpec("b", "test_echo", "B", p1)}, 0, 2, 2)
	if a := e.waitStarts(t, "A", 2); a != fmt.Sprintf("127.0.0.1:%d", p2) {
		t.Fatalf("A listens on %s; want port %d", a, p2)
	}
	if b := e.waitStarts(t, "B", 2); b != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("B listens on %s; want port %d", b, p1)
	}
	for i, s := range States() {
		if s.State != "running" {
			t.Fatalf("States()[%d] = %+v after the swap", i, s)
		}
	}
}

// A sensor removed and a new one on its port in one delivery: the removed
// one stops first, and the new one binds.
func TestApplyStartsANewSensorOnThePortARemovedOneFrees(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	p := freePort(t)
	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("c", "test_echo", "C", p)}, 0, 0, 2)
	e.waitStarts(t, "A", 1)
	c := dial(t, e.waitStarts(t, "C", 1))

	applyOK(t, []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("d", "test_echo", "D", p)}, 1, 1, 1)
	if d := e.waitStarts(t, "D", 1); d != fmt.Sprintf("127.0.0.1:%d", p) {
		t.Fatalf("D listens on %s; want port %d", d, p)
	}
	if !closed(c) {
		t.Fatal("the removed sensor's connection is still served")
	}
	st := States()
	if len(st) != 2 || st[0].ID != "a" || st[1].ID != "d" || st[1].State != "running" {
		t.Fatalf("States() = %+v; want a, then d running", st)
	}
}

// A sensor that failed and is delivered unchanged gets another start; one
// running is left as it is.
func TestApplyRestartsAFailedSensorDeliveredUnchanged(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	p := freePort(t)
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		t.Fatal(err)
	}
	specs := []SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("b", "test_echo", "B", p)}
	applyOK(t, specs, 0, 0, 2)
	e.waitStarts(t, "A", 1)
	waitFor(t, 2*time.Second, "B failed on its busy port", func() bool { return stateOf(t, 1).State == "failed" })
	waitEnded(t, "b")

	_ = blocker.Close()
	applyOK(t, specs, 1, 1, 1)
	e.waitStarts(t, "B", 1)
	if st := stateOf(t, 1); st.State != "running" || st.Error != "" {
		t.Fatalf("B after its restart = %+v", st)
	}
	if n := e.startsOf("A"); n != 1 {
		t.Fatalf("A started %d times; want 1", n)
	}
}

// A sensor that says it failed while its run goes on (a planted file
// that was in use, say) is kept: it gets over it by itself, and a restart
// would cut what it is doing.
func TestApplyKeepsAFailedSensorWhoseRunGoesOn(t *testing.T) {
	var starts int
	var mu sync.Mutex
	registerFunc(t, "test_fail_running", func(ctx context.Context, _ map[string]interface{}, _ Reporter) error {
		mu.Lock()
		starts++
		mu.Unlock()
		recordFrom(ctx).fail("in use; trying again")
		<-ctx.Done()
		return nil
	})
	specs := []SensorSpec{{ID: "a", Kind: "test_fail_running", Enabled: true, Config: map[string]interface{}{}}}
	applyOK(t, specs, 0, 0, 1)
	waitFor(t, 2*time.Second, "the sensor failed", func() bool { return stateOf(t, 0).State == "failed" })
	applyOK(t, specs, 1, 0, 0)
	mu.Lock()
	defer mu.Unlock()
	if starts != 1 {
		t.Fatalf("started %d times; want 1", starts)
	}
}

// A sensor that stopped itself after saying why (a planted bait that was
// deleted: the agent does not plant it again by itself) is not started
// again; one whose Start panicked is.
func TestApplyRestartsACrashNotASensorThatStoppedItself(t *testing.T) {
	var mu sync.Mutex
	starts := map[string]int{}
	registerFunc(t, "test_stops_itself", func(ctx context.Context, cfg map[string]interface{}, _ Reporter) error {
		mu.Lock()
		starts["stops"]++
		mu.Unlock()
		recordFrom(ctx).fail("/tmp/x was deleted; the sensor stopped")
		return nil
	})
	registerFunc(t, "test_panics", func(context.Context, map[string]interface{}, Reporter) error {
		mu.Lock()
		starts["panics"]++
		mu.Unlock()
		panic("boom")
	})
	specs := []SensorSpec{
		{ID: "a", Kind: "test_stops_itself", Enabled: true, Config: map[string]interface{}{}},
		{ID: "b", Kind: "test_panics", Enabled: true, Config: map[string]interface{}{}},
	}
	applyOK(t, specs, 0, 0, 2)
	waitFor(t, 2*time.Second, "both failed", func() bool {
		return stateOf(t, 0).State == "failed" && stateOf(t, 1).State == "failed" && stateOf(t, 1).Panics == 1
	})
	waitEnded(t, "a")
	waitEnded(t, "b")
	applyOK(t, specs, 1, 1, 1)
	waitFor(t, 2*time.Second, "the panicking sensor started again", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return starts["panics"] == 2
	})
	mu.Lock()
	defer mu.Unlock()
	if starts["stops"] != 1 {
		t.Fatalf("the sensor that stopped itself started %d times; want 1", starts["stops"])
	}
}

// A Start that returns nil while it is not being stopped, without saying
// why, is a crash: shown failed, and started again.
func TestApplyRestartsASensorThatEndedWithoutAReason(t *testing.T) {
	var mu sync.Mutex
	starts := 0
	registerFunc(t, "test_ends_quietly", func(context.Context, map[string]interface{}, Reporter) error {
		mu.Lock()
		starts++
		mu.Unlock()
		return nil
	})
	specs := []SensorSpec{{ID: "a", Kind: "test_ends_quietly", Enabled: true, Config: map[string]interface{}{}}}
	applyOK(t, specs, 0, 0, 1)
	waitEnded(t, "a")
	if st := stateOf(t, 0); st.State != stateFailed || st.Error != stoppedUnexpectedly {
		t.Fatalf("state = %+v; want failed, %q", st, stoppedUnexpectedly)
	}
	applyOK(t, specs, 0, 1, 1)
	waitEnded(t, "a")
	mu.Lock()
	defer mu.Unlock()
	if starts != 2 {
		t.Fatalf("started %d times; want 2", starts)
	}
}

// An older API stores every sensor again under new ids on each save: each
// is a new sensor, so all restart, and none is lost.
func TestApplyRestartsEverySensorWhoseIDChanged(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	p1, p2 := freePort(t), freePort(t)
	applyOK(t, []SensorSpec{echoSpec("a1", "test_echo", "A", p1), echoSpec("b1", "test_echo", "B", p2)}, 0, 0, 2)
	e.waitStarts(t, "A", 1)
	e.waitStarts(t, "B", 1)

	applyOK(t, []SensorSpec{echoSpec("a2", "test_echo", "A", p1), echoSpec("b2", "test_echo", "B", p2)}, 0, 2, 2)
	e.waitStarts(t, "A", 2)
	e.waitStarts(t, "B", 2)
	st := States()
	if len(st) != 2 || st[0].ID != "a2" || st[1].ID != "b2" || st[0].State != "running" || st[1].State != "running" {
		t.Fatalf("States() = %+v; want a2 and b2 running", st)
	}
}

// Sensors without an id (a console that assigns none) are matched by
// their place among the enabled ones.
func TestApplyMatchesSensorsWithoutAnIDByPlace(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	specs := []SensorSpec{echoSpec("", "test_echo", "A", 0), echoSpec("", "test_echo", "B", 0)}
	applyOK(t, specs, 0, 0, 2)
	e.waitStarts(t, "A", 1)
	e.waitStarts(t, "B", 1)
	applyOK(t, specs, 2, 0, 0)
	applyOK(t, []SensorSpec{specs[0], echoSpec("", "test_echo", "B", 0, "banner", "x")}, 1, 1, 1)
}

// A disabled sensor does not run; disabling a running one stops it; and a
// kind this build lacks is shown failed once, not started again.
func TestApplyStopsADisabledSensorAndKeepsAnUnavailableOne(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	on := echoSpec("a", "test_echo", "A", 0)
	off := on
	off.Enabled = false
	missing := SensorSpec{ID: "x", Kind: "test_not_in_this_build", Enabled: true}
	applyOK(t, []SensorSpec{on, missing}, 0, 0, 2)
	c := dial(t, e.waitStarts(t, "A", 1))
	applyOK(t, []SensorSpec{off, missing}, 1, 1, 0)
	if !closed(c) {
		t.Fatal("a disabled sensor's connection is still served")
	}
	st := States()
	if len(st) != 1 || st[0].ID != "x" || st[0].State != "failed" || !strings.Contains(st[0].Error, "not available") {
		t.Fatalf("States() = %+v; want only x, failed", st)
	}
}

// Apply and States from several goroutines at once: the race detector's
// test.
func TestApplyAndStatesRunConcurrently(t *testing.T) {
	e := newEchoSensors(t, "test_echo")
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				Apply([]SensorSpec{echoSpec("a", "test_echo", "A", 0), echoSpec("b", "test_echo", "B", 0, "n", fmt.Sprint(i%2))}, discardTriggers)
				_ = States()
			}
		}(g)
	}
	wg.Wait()
	e.waitStarts(t, "A", 1)
	if n := e.startsOf("A"); n != 1 {
		t.Fatalf("A started %d times; want 1", n)
	}
}

// The real SSH honeypot keeps an authenticated session open while the
// HTTP login sensor beside it is reconfigured.
func TestApplyKeepsAnSSHSessionWhenItsNeighbourChanges(t *testing.T) {
	registerFunc(t, "ssh", SSHSensor{}.Start)
	registerFunc(t, "http_login", HTTPLoginSensor{}.Start)
	sshPort, httpPort := freePort(t), freePort(t)
	ssh := SensorSpec{ID: "sns_ssh", Kind: "ssh", Enabled: true, Config: map[string]interface{}{"port": float64(sshPort), "token_id": "tok"}}
	web := func(app string) SensorSpec {
		return SensorSpec{ID: "sns_web", Kind: "http_login", Enabled: true, Config: map[string]interface{}{"port": float64(httpPort), "app_name": app}}
	}
	applyOK(t, []SensorSpec{ssh, web("Router Admin")}, 0, 0, 2)

	addr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	var client *gossh.Client
	waitFor(t, 5*time.Second, "an SSH login", func() bool {
		c, err := gossh.Dial("tcp", addr, sshTestClientConfig(nil, gossh.Password("x")))
		if err != nil {
			return false
		}
		client = c
		return true
	})
	t.Cleanup(func() { _ = client.Close() })
	run := func(cmd string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		out, err := s.Output(cmd)
		return string(out), err
	}
	if out, err := run("echo ok"); err != nil || out != "ok\n" {
		t.Fatalf("before: %q, %v", out, err)
	}

	applyOK(t, []SensorSpec{ssh, web("Camera Login")}, 1, 1, 1)
	if out, err := run("echo ok"); err != nil || out != "ok\n" {
		t.Fatalf("the SSH session did not survive a change to its neighbour: %q, %v", out, err)
	}
	if st := stateOf(t, 0); st.ID != "sns_ssh" || st.State != "running" {
		t.Fatalf("States()[0] = %+v", st)
	}
}

// SpecKey ignores the id and a hashed token file's bytes; it sees the
// kind, the enabled flag and every other configuration value.
func TestSpecKeyComparesKindEnabledAndConfig(t *testing.T) {
	file := func(h, data string) map[string]interface{} {
		m := map[string]interface{}{"name": "a.bin", "artifact_of": "abc23456"}
		if h != "" {
			m["sha256"] = h
		}
		if data != "" {
			m["data"] = data
		}
		return m
	}
	spec := func(id, kind string, enabled bool, f map[string]interface{}) SensorSpec {
		return SensorSpec{ID: id, Kind: kind, Enabled: enabled, Config: map[string]interface{}{"port": float64(445), "files": []interface{}{f}}}
	}
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	base := SpecKey(spec("a", "smb", true, file(h1, "eA==")))
	if base == "" {
		t.Fatal("no key")
	}
	if SpecKey(spec("b", "smb", true, file(h1, ""))) != base {
		t.Error("the id or a hashed file's bytes change the key")
	}
	for name, s := range map[string]SensorSpec{
		"kind":     spec("a", "ssh", true, file(h1, "")),
		"enabled":  spec("a", "smb", false, file(h1, "")),
		"hash":     spec("a", "smb", true, file(h2, "")),
		"unhashed": spec("a", "smb", true, file("", "eA==")),
	} {
		if SpecKey(s) == base {
			t.Errorf("a change of %s keeps the key", name)
		}
	}
}
