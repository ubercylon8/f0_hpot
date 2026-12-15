// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// The shell's bounds that hold across a session or a sensor: what it
// remembers, how much of a line it reads, and how long it makes a guesser
// wait.

// history keeps the last shellMaxHistory lines, numbered as bash numbers
// them: the first kept line keeps its number.
func TestShellHistoryKeepsTheLast128Lines(t *testing.T) {
	// A session ends at its 64th report, so the 200 lines before are
	// there already, as the session would hold them.
	env := testShellEnv(t, "alice")
	for i := 200 - shellMaxHistory + 1; i <= 200; i++ {
		env.History = append(env.History, fmt.Sprintf("echo %d", i))
	}
	env.historyBase = 200 - shellMaxHistory
	out, _, _, _ := runSplit(env, "", "history\n")
	hist := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(hist) != shellMaxHistory || len(env.History) != shellMaxHistory {
		t.Fatalf("history shows %d lines and holds %d, want %d", len(hist), len(env.History), shellMaxHistory)
	}
	if hist[0] != "   74  echo 74" || hist[len(hist)-1] != "  201  history" {
		t.Errorf("history runs %q .. %q", hist[0], hist[len(hist)-1])
	}
}

// A sensor remembers the last login of at most shellMaxLogins users: a
// user it knows is updated, a new one past the cap is not recorded, so a
// flood of user names does not grow the store.
func TestShellLoginsHoldAtMost64Users(t *testing.T) {
	l := newShellLogins()
	at := testShellNow
	for i := 0; i < shellMaxLogins; i++ {
		l.swap("user"+strconv.Itoa(i), at, "10.0.0.1")
	}
	for i := 0; i < 1000; i++ {
		l.swap("flood"+strconv.Itoa(i), at, "10.0.0.2")
	}
	if len(l.last) != shellMaxLogins {
		t.Fatalf("the store holds %d users, want %d", len(l.last), shellMaxLogins)
	}
	if prev, _ := l.swap("flood0", at, "10.0.0.2"); !prev.IsZero() {
		t.Error("a user past the cap was recorded")
	}
	later := at.Add(time.Hour)
	l.swap("user0", later, "10.0.0.3")
	if prev, from := l.swap("user0", later, "10.0.0.3"); !prev.Equal(later) || from != "10.0.0.3" {
		t.Errorf("a known user's login was not updated past the cap: %v from %s", prev, from)
	}
}

// An exec request's line is cut to shellMaxLine bytes before it is split
// into commands: a command past the cut neither runs nor is reported, and
// the count of commands (which decides whether bash execs the one command
// in its own process) is taken from the cut line.
func TestShellExecCutsALineBeforeSplittingIt(t *testing.T) {
	env := testShellEnv(t, "alice")
	script := "frobnicate;" + strings.Repeat(" ", shellMaxLine) + "id"
	out, errs, status, events := runSplit(env, script, "")
	if strings.Contains(out, "uid=") || errs != "bash: line 1: frobnicate: command not found\n" || status != 127 {
		t.Errorf("output %q, errors %q, status %d", out, errs, status)
	}
	if len(events) != 1 || events[0].Detail["command"] != "frobnicate" {
		t.Errorf("events %+v", events)
	}
	if env.execMany {
		t.Error("the cut line counted as more than one command")
	}
}

// sudo makes a guesser wait shellSudoDelay after each wrong password, as
// pam_unix does.
func TestShellSudoWaitsAfterAWrongPassword(t *testing.T) {
	const delay = 60 * time.Millisecond
	shellSudoDelay = delay
	t.Cleanup(func() { shellSudoDelay = 2 * time.Second })
	env := testShellEnv(t, "alice")
	start := time.Now()
	_, errs, status, _ := runSplit(env, "sudo -S id", "a\nb\nc\n")
	if took := time.Since(start); took < shellMaxSudoTries*delay {
		t.Errorf("three wrong passwords took %v, want at least %v", took, shellMaxSudoTries*delay)
	}
	if status != 1 || !strings.HasSuffix(errs, "sudo: 3 incorrect password attempts\n") {
		t.Errorf("errors %q, status %d", errs, status)
	}
}

// A second login to the same sensor goes through runShell as sshd would
// show it: the banner gives the first login's time and an address on the
// host's own network, and bash's process id is higher.
func TestSSHSecondLoginSeesTheFirst(t *testing.T) {
	addr, _ := sshShellServer(t)
	login := func() (banner string, pid int) {
		t.Helper()
		session, err := sshLogin(t, addr).NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
		stdin, _ := session.StdinPipe()
		stdout, _ := session.StdoutPipe()
		e := newExpecter(stdout)
		if err := session.Shell(); err != nil {
			t.Fatal(err)
		}
		banner = e.expect(t, "alice@fs01:~$ ")
		if _, err := stdin.Write([]byte("echo $$\r")); err != nil {
			t.Fatal(err)
		}
		got := e.expect(t, "alice@fs01:~$ ")
		m := regexp.MustCompile(`\r\n(\d+)\r\n`).FindStringSubmatch(got)
		if m == nil {
			t.Fatalf("echo $$: %q", got)
		}
		pid, _ = strconv.Atoi(m[1])
		_, _ = stdin.Write([]byte("exit\r"))
		_ = session.Wait()
		return banner, pid
	}
	before := time.Now().UTC().Truncate(time.Second)
	_, pid1 := login()
	after := time.Now().UTC()
	banner, pid2 := login()

	m := regexp.MustCompile(`\r\nLast login: (.+) from (\S+)\r\n`).FindStringSubmatch(banner)
	if m == nil {
		t.Fatalf("banner %q", banner)
	}
	at, err := time.Parse("Mon Jan _2 15:04:05 2006", m[1])
	if err != nil {
		t.Fatal(err)
	}
	if at.Before(before) || at.After(after) {
		t.Errorf("the second login shows %v, not the first's time (between %v and %v)", at, before, after)
	}
	if !regexp.MustCompile(`^10\.\d+\.\d+\.\d+$`).MatchString(m[2]) || m[2] == "127.0.0.1" {
		t.Errorf("the second login shows the first from %q, not a private address", m[2])
	}
	if pid2 <= pid1 {
		t.Errorf("bash is %d at the first login and %d at the second", pid1, pid2)
	}
}

// floodReader feeds a session n lines that each set something the session
// keeps (a variable, an alias, an exported name, history) or pipe data
// between commands, all printing nothing, and samples the heap after
// line at and at the end.
type floodReader struct {
	n, i, at int
	buf      []byte
	heap     [2]uint64
}

func heapInuse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

func (f *floodReader) Read(p []byte) (int, error) {
	if len(f.buf) == 0 {
		if f.i == f.at {
			f.heap[0] = heapInuse()
		}
		if f.i == f.n {
			f.heap[1] = heapInuse()
			return 0, io.EOF
		}
		v := strings.Repeat("v", 200)
		f.buf = []byte(fmt.Sprintf("V%d=%s%d; alias a%d='ls %s'; export E%d=%d; cat /etc/passwd | grep -v x%d | sort | uniq >/dev/null # %s\n",
			f.i, v, f.i, f.i, v, f.i, f.i, f.i, strings.Repeat("h", 200)))
		f.i++
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

// A session flooded with lines that each add a variable, an alias, an
// export and a history line, and pipe a file through four commands, holds
// no more at the end of its work budget (shellMaxWorkLines lines) than
// after 400: every per-session store is bounded, and the pipes' buffers
// are not kept.
func TestShellHeapStaysFlatUnderAFlood(t *testing.T) {
	env := testShellEnv(t, "alice")
	env.reportCap = 1 << 20 // past the session's 64 reports, to reach its work budget
	f := &floodReader{n: shellMaxWorkLines - 1, at: 400}
	var events int
	status := runShellIO(env, "", f, io.Discard, func(shellEvent) { events++ })
	if f.heap[1] == 0 {
		t.Fatalf("the session ended before the flood did (status %d)", status)
	}
	if grew := int64(f.heap[1]) - int64(f.heap[0]); grew > 1<<20 {
		t.Errorf("the heap grew %d bytes from line 400 to line %d", grew, f.n)
	}
	if len(env.vars) > shellMaxVars || len(env.aliases) > shellMaxVars || len(env.History) > shellMaxHistory {
		t.Errorf("the session holds %d variables, %d aliases, %d history lines", len(env.vars), len(env.aliases), len(env.History))
	}
	if events != 4*f.n { // four commands a line
		t.Errorf("%d events reported, want %d", events, 4*f.n)
	}
}
