// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sensors

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal and answers its two ends.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	master = os.NewFile(uintptr(fd), "ptmx")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("ptsname: %v", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("open the pty's other end: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatal(err)
	}
	return master, slave
}

// screen collects what the client writes to its terminal.
type screen struct {
	mu  sync.Mutex
	buf []byte
}

func (s *screen) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.buf)
}

// await polls until the screen holds at least n copies of want.
func (s *screen) await(t *testing.T, want string, n int) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if strings.Count(s.text(), want) >= n {
			return
		}
	}
	t.Fatalf("no %dth %q on the terminal:\n%q", n, want, s.text())
}

// sshPTYReported is what the shell reports for the keys typed below. The
// shell swallows the arrow keys (the up arrow recalls nothing, Left and
// Right do not move the cursor) and drops Tab and Ctrl-L, so three lines
// differ from what bash would have run: Up and Enter is an empty line that
// is not reported (bash: "whoami" again), "echo ac", Left, "b", Right is
// "echo acb" (bash: "echo abc"), and "cat note", Tab is "cat note" (bash:
// "cat notes.txt"). The Ctrl-C line is not reported, as in bash.
var sshPTYReported = []string{
	"whoami",
	"ls",
	"whoami",   // the mistyped line, corrected with backspace
	"echo acb", // Left, b, Right: bash would insert in the middle, "echo abc"
	"cat note", // Tab: bash would complete it, "cat notes.txt"
	"id",       // after Ctrl-C (nothing reported) and Ctrl-L (nothing to report)
	"sudo -l",  // one password, Ctrl-C at the second prompt
	"echo done",
}

// TestSSHRealClientOpenSSHOnATerminal types a session on a pseudo-terminal
// as a person would, to OpenSSH, and checks what the shell reported. With
// -update-fixtures it saves what the shell read from the client.
func TestSSHRealClientOpenSSHOnATerminal(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	askpass := filepath.Join(dir, "askpass.sh")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\nprintf 'x\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := &inputRecorder{}
	saved := shellInputTap
	shellInputTap = rec.tap
	t.Cleanup(func() { shellInputTap = saved })

	port, log, _ := sshOnPort(t, "127.0.0.1:0", keystore.Memory())
	master, slave := openPTY(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, opensshArgs(port, "accept-new", filepath.Join(dir, "known_hosts"), "-t")...)
	cmd.Env = opensshEnv(home, askpass)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close() // the master now sees the client's end
	scr := &screen{}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			if n > 0 {
				scr.mu.Lock()
				scr.buf = append(scr.buf, b[:n]...)
				scr.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	t.Cleanup(func() { cancel(); <-waited })

	const prompt = "alice@fs01:~$ "
	prompts := 0
	// typeLine types keys, then waits for the next prompt.
	typeLine := func(keys string) {
		t.Helper()
		if _, err := master.WriteString(keys); err != nil {
			t.Fatal(err)
		}
		prompts++
		scr.await(t, prompt, prompts)
	}
	scr.await(t, prompt, 1)
	prompts = 1

	typeLine("whoami\r")
	typeLine("ls\r")
	typeLine("whoamx\x7fi\r")                             // a typo, Backspace, the rest
	typeLine("\x1b[A\r")                                  // Up, Enter
	typeLine("echo ac\x1b[Db\x1b[C\r")                    // Left, b, Right
	typeLine("cat note\t\r")                              // Tab
	typeLine("rm -rf /tmp/x\x03")                         // Ctrl-C on a half-typed line
	if _, err := master.WriteString("\x0c"); err != nil { // Ctrl-L
		t.Fatal(err)
	}
	// A window resize: the client sends window-change.
	if err := unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}); err != nil {
		t.Fatal(err)
	}
	typeLine("id\r")
	if _, err := master.WriteString("sudo -l\r"); err != nil {
		t.Fatal(err)
	}
	scr.await(t, "[sudo] password for alice:", 1)
	if _, err := master.WriteString("x\r"); err != nil {
		t.Fatal(err)
	}
	scr.await(t, "Sorry, try again.", 1)
	scr.await(t, "[sudo] password for alice:", 2)
	typeLine("\x03") // Ctrl-C at the second prompt
	typeLine("echo done\r")
	if _, err := master.WriteString("\x04"); err != nil { // Ctrl-D on an empty line
		t.Fatal(err)
	}
	select {
	case err := <-waited:
		if err != nil {
			t.Errorf("the client did not exit cleanly: %v\n%q", err, scr.text())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("the client did not exit after Ctrl-D:\n%q", scr.text())
	}
	waited <- nil
	<-readDone
	input := rec.take()

	var got []string
	passwords := 0
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if countEvents(log.all(), "command") >= len(sshPTYReported) {
			break
		}
	}
	for _, tr := range log.all() {
		switch tr.Detail["event"] {
		case "command":
			c, _ := tr.Detail["command"].(string)
			got = append(got, c)
		case "sudo_password":
			passwords++
		}
	}
	if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", sshPTYReported) {
		t.Errorf("commands = %q\nwant      %q\nscreen:\n%q", got, sshPTYReported, scr.text())
	}
	if passwords != 1 {
		t.Errorf("%d sudo passwords, want 1", passwords)
	}
	if *updateFixtures {
		if !strings.Contains(string(input), "\x1b[A") {
			t.Fatalf("no terminal input recorded: %q", input)
		}
		writeFixture(t, sshFixturePTY, input)
	}
}
