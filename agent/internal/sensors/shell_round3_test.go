// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	gossh "golang.org/x/crypto/ssh"
)

// What all of a sensor's sessions may spend: lines run a few at a time,
// and each session has a budget of bytes and lines.

// With a limit of one line at a time, two sessions' lines never run
// together; both still finish.
func TestShellLinesRunOneAtATime(t *testing.T) {
	shortDelays(t, 0, 0, 0)
	gate := newShellGate(1)
	line := "cat /proc/cpuinfo /proc/cpuinfo | sort | uniq -c | sort -n | wc -l; echo $(cat /etc/passwd | wc -l)\n"
	var wg sync.WaitGroup
	outs := make([]string, 4)
	for i := range outs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env := testShellEnv(t, "alice")
			env.Gate = gate
			env.reportCap = 1 << 20
			var out strings.Builder
			runShellIO(env, "", strings.NewReader(strings.Repeat(line, 50)), &out, func(shellEvent) {})
			outs[i] = out.String()
		}()
	}
	wg.Wait()
	if p := gate.peak.Load(); p != 1 {
		t.Errorf("%d lines ran at once, the limit is 1", p)
	}
	for i, o := range outs {
		if strings.Count(o, "\n") != 100 {
			t.Errorf("session %d answered %d lines", i, strings.Count(o, "\n"))
		}
	}
	if r := gate.running.Load(); r != 0 || len(gate.slots) != 0 {
		t.Errorf("after the sessions: %d running, %d slots held", r, len(gate.slots))
	}
}

// A line waiting for the slot looks slow, and a disconnect frees it; a
// line in a pause, or reading a password, does not hold the slot.
func TestShellWaitingLinesLetGo(t *testing.T) {
	gate := newShellGate(1)
	if !gate.acquire(context.Background()) {
		t.Fatal("acquire")
	}
	ctx, cancel := context.WithCancel(context.Background())
	env := testShellEnv(t, "alice")
	env.Gate, env.Ctx = gate, ctx
	done := make(chan struct{})
	go func() {
		runShellIO(env, "", strings.NewReader("id\n"), io.Discard, func(shellEvent) {})
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("the line ran without the slot")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("a waiting line outlived its client")
	}
	gate.release()

	// One session sleeps and another waits at sudo's prompt: a third runs.
	shortDelays(t, 0, 0, 30*time.Second)
	sleeper := testShellEnv(t, "alice")
	sleeper.Gate = gate
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	sleeper.Ctx = sctx
	go runShellIO(sleeper, "sleep 20", nil, io.Discard, func(shellEvent) {})
	pr, pw := io.Pipe()
	defer pw.Close()
	asker := testShellEnv(t, "alice")
	asker.Gate, asker.PTY = gate, true
	go runShellIO(asker, "", pr, io.Discard, func(shellEvent) {})
	_, _ = pw.Write([]byte("sudo -l\r"))
	time.Sleep(50 * time.Millisecond)
	third := testShellEnv(t, "alice")
	third.Gate = gate
	start := time.Now()
	out, _, _, _ := runSplit(third, "whoami", "")
	if out != "alice\n" || time.Since(start) > time.Second {
		t.Errorf("the third session waited %v: %q", time.Since(start), out)
	}
}

// Past 4,096 lines, or 32 MiB through its pipes and substitutions, a
// session ends: closed as a dropped connection, reported once.
func TestShellWorkBudgetEndsTheSession(t *testing.T) {
	shortDelays(t, 0, 0, 0)
	run := func(input string) (string, []shellEvent) {
		env := testShellEnv(t, "alice")
		env.reportCap = 1 << 20 // past the session's 64 reports
		var out strings.Builder
		var events []shellEvent
		runShellIO(env, "", strings.NewReader(input), &out, func(e shellEvent) { events = append(events, e) })
		return out.String(), events
	}
	truncated := func(events []shellEvent) (n int) {
		for _, e := range events {
			if e.Event == "session_truncated" && e.Detail["reason"] == "work" {
				n++
			}
		}
		return n
	}
	out, events := run(strings.Repeat("echo x\n", shellMaxWorkLines+100))
	if out != strings.Repeat("x\n", shellMaxWorkLines) || truncated(events) != 1 {
		t.Errorf("%d lines answered, %d work reports", strings.Count(out, "\n"), truncated(events))
	}
	// A here-document's lines count.
	out, events = run("cat <<EOF\n" + strings.Repeat("x\n", 60) + "EOF\n" + strings.Repeat("echo y\n", shellMaxWorkLines))
	if strings.Count(out, "y\n") != shellMaxWorkLines-61 || truncated(events) != 1 {
		t.Errorf("after a here-document: %d lines answered", strings.Count(out, "y\n"))
	}
	// Bytes: each line moves some hundreds of KiB through its pipes.
	heavy := "cat /proc/cpuinfo /proc/cpuinfo /proc/cpuinfo |" + strings.Repeat(" base64 |", 13) + " wc -c\n"
	out, events = run(strings.Repeat(heavy, 1000))
	lines := strings.Count(out, "\n")
	if lines == 0 || lines >= 1000 || truncated(events) != 1 {
		t.Errorf("heavy lines: %d answered, %d work reports", lines, truncated(events))
	}
	// A substitution's output is charged too.
	env := testShellEnv(t, "alice")
	runSplit(env, "echo $(cat /proc/cpuinfo /proc/cpuinfo) >/dev/null", "")
	if cpu, _ := env.procFile("cpuinfo"); env.work < int64(2*len(cpu)) {
		t.Errorf("a substitution of %d bytes charged %d", 2*len(cpu), env.work)
	}
}

// Over SSH, a session past its budget is a dropped connection: no exit
// status, and the client sees the connection end.
func TestSSHWorkBudgetDropsTheConnection(t *testing.T) {
	shortDelays(t, 0, 0, 0)
	addr, triggers := sshTestServer(t, sshConfig{Host: "fs01", FS: testShellFS(t), Seed: sha256.Sum256([]byte("agent-1ssh"))})
	client := sshLogin(t, addr)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// Its bytes: each line moves about a MiB through its pipes, so the
	// budget ends the session before its 64 reports do.
	heavy := "cat /proc/cpuinfo /proc/cpuinfo /proc/cpuinfo |" + strings.Repeat(" base64 |", 13) + " wc -c\n"
	session.Stdin = strings.NewReader(strings.Repeat(heavy, shellMaxCommands-1))
	err = session.Run("")
	var missing *gossh.ExitMissingError
	if err == nil || !errors.As(err, &missing) && !errors.Is(err, io.EOF) {
		t.Errorf("the session ended with %v, not a dropped connection", err)
	}
	time.Sleep(50 * time.Millisecond)
	work := 0
	for _, tr := range commandEvents(triggers, "session_truncated") {
		if tr.Detail["reason"] == "work" {
			work++
		}
	}
	if work != 1 {
		t.Errorf("%d session_truncated reports for work", work)
	}
	_ = fmt.Sprint
}

// lockCheckStore fails a write made while the counter's lock is held.
type lockCheckStore struct {
	KeyStore
	p      *shellPIDs
	writes int
	locked int
}

func (s *lockCheckStore) Replace(name string, data []byte) error {
	s.writes++
	if s.p.mu.TryLock() {
		s.p.mu.Unlock()
	} else {
		s.locked++
	}
	return s.KeyStore.Replace(name, data)
}

// A flood that moves the ids on by a million writes the reservation a
// handful of times, never with the lock held, and a restart still
// starts above every id given.
func TestShellPIDReservationsAreFew(t *testing.T) {
	store := &lockCheckStore{KeyStore: keystore.Memory()}
	p := newStoredPIDs(store, "ssh-22.pids")
	store.p = p
	clock := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	p.clock = func() time.Time { return clock }
	env := testShellEnv(t, "alice")
	first := p.take(env, 1)
	last := first
	// A million ids in ten seconds.
	for i := 0; i < 250000; i++ {
		last = p.take(env, 4)
		if i%25000 == 0 {
			clock = clock.Add(time.Second)
		}
	}
	if last-first < 1000000 {
		t.Fatalf("ids moved %d", last-first)
	}
	if store.writes > 12 || store.locked != 0 {
		t.Errorf("%d writes, %d with the lock held", store.writes, store.locked)
	}
	again := newStoredPIDs(store, "ssh-22.pids")
	if id := again.take(env, 1); id <= last {
		t.Errorf("after a restart %d, before it %d", id, last)
	}
}

// A command substitution keeps at most 512 bytes of what it printed,
// whatever caps the line it ends up in.
func TestShellSubstitutionIsCapped(t *testing.T) {
	env := testShellEnv(t, "alice")
	runSplit(env, "true", "")
	got := env.substitute("cat /etc/passwd /etc/passwd /proc/cpuinfo")
	if len(got) != shellMaxLine {
		t.Errorf("a substitution kept %d bytes, want %d", len(got), shellMaxLine)
	}
}
