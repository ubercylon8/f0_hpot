// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

const (
	sshFixturePiped = "testdata/ssh/openssh-piped-input.bin" // stdin was a pipe
	sshFixturePTY   = "testdata/ssh/openssh-pty-input.bin"   // typed on a terminal (ssh_realclient_pty_linux_test.go)
)

// sshFixtureScript is what the OpenSSH client is given to type: five
// commands, with the three answers to sudo's password prompts between them.
const sshFixtureScript = "whoami\nls\ncat notes.txt\nsudo -l\nx1\nx2\nx3\nexit\n"

// inputRecorder collects what the shell reads from its sessions.
type inputRecorder struct {
	mu  sync.Mutex
	buf []byte
}

func (r *inputRecorder) tap(in io.Reader) io.Reader { return &tapReader{r: r, in: in} }

func (r *inputRecorder) take() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.buf
	r.buf = nil
	return b
}

type tapReader struct {
	r  *inputRecorder
	in io.Reader
}

func (t *tapReader) Read(p []byte) (int, error) {
	n, err := t.in.Read(p)
	if n > 0 {
		t.r.mu.Lock()
		t.r.buf = append(t.r.buf, p[:n]...)
		t.r.mu.Unlock()
	}
	return n, err
}

// sshOnPort serves the SSH honeypot on addr (a port freed by an earlier
// server, or 127.0.0.1:0) with the host keys ks holds, and answers the
// port, the triggers it reports and a function that stops it.
func sshOnPort(t *testing.T, addr string, ks KeyStore) (int, *triggerLog, func()) {
	t.Helper()
	var ln net.Listener
	var err error
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if ln, err = net.Listen("tcp", addr); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	signers, err := sshHostSigners(ks, port)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	cfg := sshConfig{
		TokenID: "tok", Banner: "OpenSSH_9.6", Signers: signers,
		Host: "fs01", FS: testShellFS(t), Seed: sha256.Sum256([]byte("agent-1ssh")), LocalPort: port,
	}
	log := &triggerLog{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSSH(ctx, ln, cfg, log.report)
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); _ = ln.Close(); <-done }) }
	t.Cleanup(stop)
	return port, log, stop
}

// opensshArgs are the client's options: nothing is read from this
// machine's configuration, agent or keys, and the host keys go to known.
func opensshArgs(port int, strict, known, tty string) []string {
	return []string{"-F", "/dev/null", tty,
		"-o", "UserKnownHostsFile=" + known, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=" + strict,
		"-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
		"-o", "NumberOfPasswordPrompts=1",
		"-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "SendEnv=none", "-o", "SetEnv=LANG=C",
		"-p", fmt.Sprint(port), "alice@127.0.0.1"}
}

// opensshEnv is all the client gets: no login, host or display of this
// machine, a home of its own and the askpass script.
func opensshEnv(home, askpass string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "USER=alice", "LOGNAME=alice", "TERM=xterm",
		"LANG=C", "SSH_ASKPASS=" + askpass, "SSH_ASKPASS_REQUIRE=force",
	}
}

// TestSSHRealClientOpenSSH runs the OpenSSH client against the honeypot:
// a login with a password, a session of commands that ends in sudo, the
// same host key after a restart, and a refusal after the keys change.
// With -update-fixtures it saves what the shell read from the client.
func TestSSHRealClientOpenSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test needs a POSIX ssh client")
	}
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
	known := filepath.Join(dir, "known_hosts")

	rec := &inputRecorder{}
	saved := shellInputTap
	shellInputTap = rec.tap
	t.Cleanup(func() { shellInputTap = saved })

	run := func(port int, strict, stdin string) (string, string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, opensshArgs(port, strict, known, "-tt")...)
		cmd.Env = opensshEnv(home, askpass)
		cmd.Dir = dir
		cmd.WaitDelay = 5 * time.Second
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	ks := keystore.Memory()
	port, log, stop := sshOnPort(t, "127.0.0.1:0", ks)
	stdout, stderr, err := run(port, "accept-new", sshFixtureScript)
	// "exit" answers the status of the last command, and sudo -l failed
	// (three wrong passwords), as in bash: the client exits with 1.
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatalf("run 1: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "whoami\r\nalice\r\n") && !strings.Contains(stdout, "$ whoami\nalice\n") {
		t.Errorf("run 1: whoami's own output line is missing:\n%q", stdout)
	}
	for _, want := range []string{"notes.txt", "secret notes", "[sudo] password for alice:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("run 1: the output lacks %q:\n%s", want, stdout)
		}
	}
	input := rec.take()
	// The session ends with the client: wait for its last report.
	var triggers []Trigger
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		triggers = log.all()
		if countEvents(triggers, "command") >= 5 && countEvents(triggers, "sudo_password") >= 3 {
			break
		}
	}
	triggers = log.all() // once more: a command beyond the five fails the test
	if n := countEvents(triggers, "credential_attempt"); n != 1 {
		t.Errorf("%d credential attempts, want 1", n)
	}
	var cmds []string
	passwords := 0
	for _, tr := range triggers {
		switch tr.Detail["event"] {
		case "credential_attempt":
			if tr.Detail["user"] != "alice" {
				t.Errorf("credential attempt for %v", tr.Detail["user"])
			}
		case "command":
			c, _ := tr.Detail["command"].(string)
			cmds = append(cmds, c)
		case "sudo_password":
			passwords++
		}
	}
	if want := []string{"whoami", "ls", "cat notes.txt", "sudo -l", "exit"}; fmt.Sprint(cmds) != fmt.Sprint(want) {
		t.Errorf("commands = %q, want %q", cmds, want)
	}
	if passwords != 3 {
		t.Errorf("%d sudo passwords, want 3", passwords)
	}
	if *updateFixtures {
		if !strings.Contains(string(input), "sudo -l") {
			t.Fatalf("no session input recorded: %q", input)
		}
		writeFixture(t, sshFixturePiped, input)
	}

	// The same keys on the same port after a restart: OpenSSH still trusts
	// the key it saved.
	stop()
	port2, _, stop2 := sshOnPort(t, fmt.Sprintf("127.0.0.1:%d", port), ks)
	if port2 != port {
		t.Fatalf("restarted on port %d, not %d", port2, port)
	}
	if stdout, stderr, err := run(port, "yes", "exit\n"); err != nil {
		t.Errorf("run 2 (same keys): %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}

	// New keys: the control, so run 2 passed because the key matched.
	stop2()
	_, _, _ = sshOnPort(t, fmt.Sprintf("127.0.0.1:%d", port), keystore.Memory())
	stdout, stderr, err = run(port, "yes", "exit\n")
	if err == nil || !strings.Contains(stderr, "HOST IDENTIFICATION HAS CHANGED") {
		t.Errorf("run 3 (new keys): err %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
}

// replayFixture runs the shell on what OpenSSH sent and answers the
// commands and sudo passwords it reported, its output and its status.
func replayFixture(t *testing.T, path string) (cmds []string, passwords int, out string, status int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the real-client tests with -update-fixtures)", err)
	}
	checkFixtureHasNoLocalNames(t, path, data)
	env := testShellEnv(t, "alice")
	env.PTY = true
	env.Term = "xterm"
	var buf bytes.Buffer
	status = runShellIO(env, "", bytes.NewReader(data), &buf, func(e shellEvent) {
		switch e.Event {
		case "command":
			c, _ := e.Detail["command"].(string)
			cmds = append(cmds, c)
		case "sudo_password":
			passwords++
		}
	})
	return cmds, passwords, buf.String(), status
}

// TestShellFixtureFromOpenSSH replays the keystrokes OpenSSH sent with a
// pipe as its input, with no client and no network.
func TestShellFixtureFromOpenSSH(t *testing.T) {
	cmds, passwords, out, status := replayFixture(t, sshFixturePiped)
	if status != 1 { // exit answers sudo -l's status
		t.Errorf("status %d, want 1", status)
	}
	if want := []string{"whoami", "ls", "cat notes.txt", "sudo -l", "exit"}; fmt.Sprint(cmds) != fmt.Sprint(want) {
		t.Errorf("commands = %q, want %q\n%s", cmds, want, out)
	}
	if passwords != 3 {
		t.Errorf("%d sudo passwords, want 3", passwords)
	}
	for _, want := range []string{"alice", "secret notes"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
}

// checkFixtureHasNoLocalNames fails when data holds this machine's host
// name or the login of whoever runs the test (writeFixture refuses to
// write them; this refuses to replay a file that has them).
func checkFixtureHasNoLocalNames(t *testing.T, path string, data []byte) {
	t.Helper()
	var local []string
	if h, err := os.Hostname(); err == nil {
		short, _, _ := strings.Cut(h, ".")
		local = append(local, h, short)
	}
	if raw, err := os.ReadFile("/etc/hostname"); err == nil {
		h := strings.TrimSpace(string(raw))
		short, _, _ := strings.Cut(h, ".")
		local = append(local, h, short)
	}
	if u, err := user.Current(); err == nil {
		local = append(local, u.Username)
	}
	for _, v := range []string{"USER", "LOGNAME"} {
		local = append(local, os.Getenv(v))
	}
	if home, err := os.UserHomeDir(); err == nil {
		local = append(local, filepath.Base(home))
	}
	lower := bytes.ToLower(data)
	for _, name := range local {
		if len(name) < 3 || name == "root" {
			continue
		}
		if bytes.Contains(lower, []byte(strings.ToLower(name))) {
			t.Fatalf("%s carries this machine's name %q", path, name)
		}
	}
}

// TestShellFixtureFromOpenSSHOnATerminal replays what OpenSSH sent when a
// person typed on a terminal (escape sequences, CR, control bytes). It
// needs no client and no pseudo-terminal.
func TestShellFixtureFromOpenSSHOnATerminal(t *testing.T) {
	cmds, passwords, out, status := replayFixture(t, sshFixturePTY)
	// What bash would run for the keys (sshPTYReported): Up recalls
	// "whoami", Left inserts in the middle, Tab completes notes.txt.
	want := []string{"whoami", "ls", "whoami", "whoami", "echo abc", "cat notes.txt", "id", "sudo -l", "echo done"}
	if fmt.Sprintf("%q", cmds) != fmt.Sprintf("%q", want) {
		t.Errorf("commands = %q, want %q\n%s", cmds, want, out)
	}
	if passwords != 1 || status != 0 {
		t.Errorf("%d sudo passwords (want 1), status %d (want 0)", passwords, status)
	}
}
