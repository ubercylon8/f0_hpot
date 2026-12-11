// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// testShellFS holds notes.txt ("secret notes\n") and report.docx (three
// bytes, a token's artifact), plus the files given as name, text pairs.
func testShellFS(t testing.TB, more ...string) *DecoyFS {
	t.Helper()
	files := []interface{}{
		map[string]interface{}{"name": "notes.txt", "text": "secret notes\n", "modified": "2025-03-04T10:20:30Z"},
		map[string]interface{}{"name": "report.docx", "data": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), "artifact_of": "abc23456"},
	}
	for i := 0; i+1 < len(more); i += 2 {
		files = append(files, map[string]interface{}{"name": more[i], "data": base64.StdEncoding.EncodeToString([]byte(more[i+1]))})
	}
	fs := ParseDecoyFiles(map[string]interface{}{"agent_id": "agent-1", "files": files})
	if fs.Len() != len(files) {
		t.Fatalf("the test files parsed as %d of %d", fs.Len(), len(files))
	}
	return fs
}

var testShellNow = time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)

// testShellEnv is a session of user on the host fs01, from 192.0.2.7, with
// testShellFS's files, at a fixed time.
func testShellEnv(t testing.TB, user string) *shellEnv {
	t.Helper()
	env := newShellEnv(user, "fs01")
	env.FS = testShellFS(t)
	env.Seed = sha256.Sum256([]byte("agent-1ssh"))
	env.RemoteIP = "192.0.2.7"
	env.Now = func() time.Time { return testShellNow }
	env.Session = "0a1b2c3d"
	return env
}

// execShell runs script as an exec request of env, with no input, and
// answers the output, the status and the events.
func execShell(env *shellEnv, script string) (string, int, []shellEvent) {
	env.Exec = true
	var out bytes.Buffer
	var events []shellEvent
	status := runShellIO(env, script, strings.NewReader(""), &out, func(e shellEvent) { events = append(events, e) })
	return out.String(), status, events
}

func TestShellCommands(t *testing.T) {
	exact := func(want string) func(string) error {
		return func(got string) error {
			if got != want {
				return fmt.Errorf("want %q", want)
			}
			return nil
		}
	}
	has := func(parts ...string) func(string) error {
		return func(got string) error {
			for _, p := range parts {
				if !strings.Contains(got, p) {
					return fmt.Errorf("does not hold %q", p)
				}
			}
			return nil
		}
	}
	matches := func(re string) func(string) error {
		return func(got string) error {
			if !regexp.MustCompile(re).MatchString(got) {
				return fmt.Errorf("does not match %s", re)
			}
			return nil
		}
	}
	cases := []struct {
		user, script string
		check        func(string) error
		status       int
	}{
		{"alice", "whoami", exact("alice\n"), 0},
		{"root", "whoami", exact("root\n"), 0},
		{"alice", "id", exact("uid=1000(alice) gid=1000(alice) groups=1000(alice),27(sudo)\n"), 0},
		{"root", "id", exact("uid=0(root) gid=0(root) groups=0(root)\n"), 0},
		{"alice", "id root", exact("uid=0(root) gid=0(root) groups=0(root)\n"), 0},
		{"alice", "id bob", exact("id: ‘bob’: no such user\n"), 1},
		{"alice", "hostname", exact("fs01\n"), 0},
		{"alice", "uname", exact("Linux\n"), 0},
		{"alice", "uname -r", exact("6.8.0-45-generic\n"), 0},
		{"alice", "uname -n", exact("fs01\n"), 0},
		{"alice", "uname -m", exact("x86_64\n"), 0},
		{"alice", "uname -rm", exact("6.8.0-45-generic x86_64\n"), 0},
		{"alice", "uname -a", exact("Linux fs01 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n"), 0},
		{"alice", "uname -z", has("uname: invalid option -- 'z'\n"), 1},
		{"alice", "pwd", exact("/home/alice\n"), 0},
		{"root", "pwd", exact("/root\n"), 0},
		{"alice", "cd /etc; pwd", exact("/etc\n"), 0},
		{"alice", "cd /var/log; cd ..; pwd", exact("/var\n"), 0},
		{"alice", "cd /tmp; cd; pwd", exact("/home/alice\n"), 0},
		{"alice", "cd /; cd ~; pwd", exact("/home/alice\n"), 0},
		{"alice", "cd ..; pwd; cd ../..; pwd; cd .; pwd", exact("/home\n/\n/\n"), 0},
		{"alice", "cd /nope", exact("bash: line 1: cd: /nope: No such file or directory\n"), 1},
		{"alice", "cd notes.txt", exact("bash: line 1: cd: notes.txt: Not a directory\n"), 1},
		{"alice", "cd /etc/passwd", exact("bash: line 1: cd: /etc/passwd: Not a directory\n"), 1},
		{"alice", "cd /root", exact("bash: line 1: cd: /root: Permission denied\n"), 1},
		{"root", "cd /root; pwd", exact("/root\n"), 0},
		{"alice", "ls", exact("notes.txt\nreport.docx\n"), 0},
		{"alice", "ls ~", exact("notes.txt\nreport.docx\n"), 0},
		{"alice", "ls -a", exact(".\n..\n.bash_logout\n.bashrc\nnotes.txt\n.profile\nreport.docx\n"), 0},
		{"alice", "ls -l", has("total 8\n"), 0},
		{"alice", "ls -l", matches(`(?m)^-rw-r--r-- 1 alice alice 13 \w{3} [ \d]\d [ \d:]{5} notes\.txt$`), 0},
		{"alice", "ls -l", matches(`(?m)^-rw-r--r-- 1 alice alice  3 \w{3} [ \d]\d [ \d:]{5} report\.docx$`), 0},
		{"alice", "ls -l notes.txt", matches(`^-rw-r--r-- 1 alice alice 13 Mar  4  2025 notes\.txt\n$`), 0},
		{"alice", "ls -la", has("drwxr-x--- 2 alice alice 4096 ", " .\n", "drwxr-xr-x 3 root  root  4096 ", " ..\n", " .bashrc\n"), 0},
		{"alice", "ls /", exact("bin\nboot\ndev\netc\nhome\nlib\nlib64\nmedia\nmnt\nopt\nproc\nroot\nrun\nsbin\nsrv\nsys\ntmp\nusr\nvar\n"), 0},
		{"alice", "ls -l /", has("lrwxrwxrwx  1 root root    7 ", " bin -> usr/bin\n", " etc\n"), 0},
		{"alice", "ls /etc", exact("hostname\nhosts\nos-release\npasswd\nshadow\n"), 0},
		{"alice", "ls /home", exact("alice\n"), 0},
		{"root", "ls /home", exact(""), 0},
		{"root", "ls", exact("notes.txt\nreport.docx\n"), 0},
		{"alice", "ls /tmp", exact(""), 0},
		{"alice", "ls /root", exact("ls: cannot open directory '/root': Permission denied\n"), 2},
		{"alice", "ls /nope", exact("ls: cannot access '/nope': No such file or directory\n"), 2},
		{"alice", "ls /etc/hostname notes.txt", exact("/etc/hostname\nnotes.txt\n"), 0},
		{"alice", "ls /etc /tmp", exact("/etc:\nhostname\nhosts\nos-release\npasswd\nshadow\n\n/tmp:\n"), 0},
		{"alice", "ls *", exact("ls: cannot access '*': No such file or directory\n"), 2},
		{"alice", "cat notes.txt", exact("secret notes\n"), 0},
		{"alice", "cat ~/notes.txt", exact("secret notes\n"), 0},
		{"alice", "cat /home/alice/notes.txt", exact("secret notes\n"), 0},
		{"alice", "cd /etc; cat ../home/alice/notes.txt", exact("secret notes\n"), 0},
		{"alice", "cd /etc; cat notes.txt", exact("cat: notes.txt: No such file or directory\n"), 1},
		{"alice", "cat NOTES.TXT", exact("cat: NOTES.TXT: No such file or directory\n"), 1},
		{"alice", "cat report.docx", exact("\x01\x02\x03"), 0},
		{"alice", "cat", exact(""), 0},
		{"alice", "cat /etc", exact("cat: /etc: Is a directory\n"), 1},
		{"alice", "cat /etc/hostname", exact("fs01\n"), 0},
		{"alice", "cat /etc/os-release", exact("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n"), 0},
		{"alice", "cat /etc/hosts", has("127.0.0.1 localhost\n", "127.0.1.1 fs01\n"), 0},
		{"alice", "cat /etc/passwd", has("root:x:0:0:root:/root:/bin/bash\n", "www-data:x:33:", "sshd:x:", "alice:x:1000:1000:"), 0},
		{"root", "cat /etc/passwd", func(got string) error {
			if strings.Contains(got, ":1000:") {
				return errors.New("lists a user with uid 1000")
			}
			return nil
		}, 0},
		{"alice", "cat /etc/shadow", exact("cat: /etc/shadow: Permission denied\n"), 1},
		{"root", "cat /etc/shadow", matches(`(?m)^root:\$y\$j9T\$[./0-9A-Za-z]{22}\$[./0-9A-Za-z]{43}:\d+:0:99999:7:::$`), 0},
		{"root", "cat /etc/shadow", matches(`(?m)^daemon:\*:\d+:0:99999:7:::$`), 0},
		{"alice", "cat notes.txt /nope", exact("secret notes\ncat: /nope: No such file or directory\n"), 1},
		{"alice", "ps", matches(`^    PID TTY          TIME CMD\n +\d+ \?        00:00:00 sshd\n +\d+ \?        00:00:00 ps\n$`), 0},
		{"alice", "ps aux", has("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n", "/sbin/init", "[kthreadd]", "cron", "sshd: alice [priv]", "ps aux"), 0},
		{"alice", "ps -ef", has("UID          PID    PPID  C STIME TTY          TIME CMD\n", "/usr/sbin/rsyslogd"), 0},
		{"alice", "w", has("load average: 0.00, 0.01, 0.05\n", "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"), 0},
		{"alice", "env", has("SHELL=/bin/bash\n", "HOME=/home/alice\n", "USER=alice\n", "LOGNAME=alice\n", "PWD=/home/alice\n", "LANG=en_US.UTF-8\n", "SHLVL=1\n", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n", "_=/usr/bin/env\n"), 0},
		{"alice", "whoami; history", has("alice\n    1  whoami; history\n"), 0},
		{"alice", "frobnicate --now", exact("bash: line 1: frobnicate: command not found\n"), 127},
		{"alice", "whoami\nfrobnicate", exact("alice\nbash: line 2: frobnicate: command not found\n"), 127},
		{"alice", "frobnicate; whoami", exact("bash: line 1: frobnicate: command not found\nalice\n"), 0},
		{"alice", "exit", exact(""), 0},
		{"alice", "exit; whoami", exact(""), 0},
		{"alice", "frobnicate; exit", exact("bash: line 1: frobnicate: command not found\n"), 0},
		{"alice", "logout", exact(""), 0},
		{"alice", "sudo -l", exact("sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n"), 1},
		{"root", "sudo -l", exact("User root may run the following commands on fs01:\n    (ALL : ALL) ALL\n"), 0},
		{"root", "sudo whoami", exact("root\n"), 0},
		{"root", "sudo cat notes.txt", exact("secret notes\n"), 0},
		{"root", "sudo -u www-data id", exact("uid=0(root) gid=0(root) groups=0(root)\n"), 0},
		{"root", "sudo -C", has("usage: sudo -h | -K | -k | -V\n"), 1}, // an option missing its value
		{"root", "sudo -i", exact(""), 0},
		{"alice", "whoami > /tmp/x", exact(""), 0},
		{"alice", "ls -l notes.txt | grep x", matches(`notes\.txt\n$`), 0},
	}
	for _, c := range cases {
		out, status, _ := execShell(testShellEnv(t, c.user), c.script)
		if err := c.check(out); err != nil || status != c.status {
			t.Errorf("%s: %q: output %q (%v), status %d, want %d", c.user, c.script, out, err, status, c.status)
		}
	}

	// root's hash differs between two honeypots.
	shadow := func(seed string) string {
		env := testShellEnv(t, "root")
		env.Seed = sha256.Sum256([]byte(seed))
		out, _, _ := execShell(env, "cat /etc/shadow")
		return strings.SplitN(out, "\n", 2)[0]
	}
	if a, b := shadow("agent-1ssh"), shadow("agent-2ssh"); a == b {
		t.Errorf("two seeds give the same root line %q", a)
	}
}

// The events of an exec: one command each, in order, numbered, with the
// file cat read.
func TestShellReportsEachCommand(t *testing.T) {
	env := testShellEnv(t, "alice")
	_, status, events := execShell(env, "whoami; cat notes.txt report.docx; ls\ncat report.docx")
	if status != 0 || len(events) != 4 {
		t.Fatalf("status %d, events %+v", status, events)
	}
	want := []string{"whoami", "cat notes.txt report.docx", "ls", "cat report.docx"}
	for i, e := range events {
		d := e.Detail
		if e.Event != "command" || d["command"] != want[i] || d["seq"] != i+1 || d["user"] != "alice" ||
			d["session"] != "0a1b2c3d" || d["pty"] != false || d["source_ip"] != "192.0.2.7" {
			t.Errorf("event %d: %s %+v", i, e.Event, d)
		}
	}
	if events[1].Detail["file"] != "notes.txt" || events[1].Detail["artifact_of"] != nil {
		t.Errorf("cat notes.txt: %+v", events[1].Detail)
	}
	if events[3].Detail["file"] != "report.docx" || events[3].Detail["artifact_of"] != "abc23456" {
		t.Errorf("cat report.docx: %+v", events[3].Detail)
	}
	if _, ok := events[0].Detail["file"]; ok {
		t.Errorf("whoami names a file: %+v", events[0].Detail)
	}
	// A session id is made when none is given: 8 hex characters.
	env = testShellEnv(t, "alice")
	env.Session = ""
	_, _, events = execShell(env, "id")
	if s, _ := events[0].Detail["session"].(string); !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(s) {
		t.Errorf("session %q", s)
	}
}

// The second login sees the first one's time and address, not a time that
// moves with the clock; the uptime grows with it.
func TestShellLastLoginAndUptimeHoldStill(t *testing.T) {
	logins := newShellLogins()
	since := testShellNow.Add(-time.Hour)
	banner := func(at time.Time, from string) (string, string) {
		env := testShellEnv(t, "alice")
		env.PTY = true
		env.Since = since
		env.Now = func() time.Time { return at }
		env.RemoteIP = from
		env.LastLogin, env.LastFrom = logins.swap(env.User, at, from)
		var out bytes.Buffer
		runShellIO(env, "", strings.NewReader("w\rexit\r"), &out, func(shellEvent) {})
		s := out.String()
		last := regexp.MustCompile(`Last login: [^\r]*`).FindString(s)
		up := regexp.MustCompile(`up [^,]*, +[^,]*`).FindString(s)
		return last, up
	}
	first, up1 := banner(testShellNow, "192.0.2.7")
	if !regexp.MustCompile(`^Last login: \w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4} from 10\.\d+\.\d+\.\d+$`).MatchString(first) {
		t.Fatalf("first login: %q", first)
	}
	again, _ := banner(testShellNow.Add(2*time.Minute), "198.51.100.9")
	if again != "Last login: Wed May  6 07:08:09 2026 from 192.0.2.7" {
		t.Errorf("second login: %q", again)
	}
	third, up3 := banner(testShellNow.Add(3*time.Hour+5*time.Minute), "192.0.2.7")
	if third != "Last login: Wed May  6 07:10:09 2026 from 198.51.100.9" {
		t.Errorf("third login: %q", third)
	}
	if up1 == "" || up1 == up3 {
		t.Errorf("uptime %q then %q three hours later", up1, up3)
	}
	// Without a login record (a sensor's first login) the time shown
	// comes from when the sensor started, not from the clock.
	logins = newShellLogins()
	b, _ := banner(testShellNow.Add(time.Minute), "192.0.2.7")
	logins = newShellLogins()
	c, _ := banner(testShellNow.Add(time.Hour), "192.0.2.7")
	if b != first || c != first {
		t.Errorf("first logins: %q, %q and %q", first, b, c)
	}
}

// With a PTY: the banner, the prompt, echo, the prompt following cd, \r\n.
func TestShellWithAPTY(t *testing.T) {
	env := testShellEnv(t, "alice")
	env.PTY = true
	var out bytes.Buffer
	var events []shellEvent
	status := runShellIO(env, "", strings.NewReader("whoami\rcd /etc\rcd ~/\rcd /\r\x04"), &out, func(e shellEvent) { events = append(events, e) })
	got := out.String()
	wantStart := "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\r\n\r\nLast login: "
	if !strings.HasPrefix(got, wantStart) {
		t.Fatalf("output starts %q", got[:min(len(got), 120)])
	}
	_, rest, _ := strings.Cut(got, "\r\nalice@fs01:~$ ")
	want := "whoami\r\nalice\r\nalice@fs01:~$ cd /etc\r\nalice@fs01:/etc$ cd ~/\r\nalice@fs01:~$ cd /\r\nalice@fs01:/$ logout\r\n"
	if rest != want || status != 0 {
		t.Errorf("after the banner %q, status %d; want %q", rest, status, want)
	}
	if len(events) != 4 || events[0].Detail["pty"] != true {
		t.Errorf("events %+v", events)
	}
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") {
		t.Errorf("a bare \\n in %q", got)
	}

	env = testShellEnv(t, "root")
	env.PTY = true
	out.Reset()
	runShellIO(env, "", strings.NewReader("cd /var/log\r"), &out, func(shellEvent) {})
	if !strings.HasSuffix(out.String(), "root@fs01:~# cd /var/log\r\nroot@fs01:/var/log# logout\r\n") {
		t.Errorf("root: %q", out.String())
	}

	// ls with a PTY puts names in columns as wide as the terminal.
	env = testShellEnv(t, "alice")
	env.PTY = true
	out.Reset()
	runShellIO(env, "", strings.NewReader("ls\rls /\r"), &out, func(shellEvent) {})
	if !strings.Contains(out.String(), "ls\r\nnotes.txt  report.docx\r\n") {
		t.Errorf("ls: %q", out.String())
	}
	if !strings.Contains(out.String(), "ls /\r\nbin   dev  home  lib64  mnt  proc  run   srv  tmp  var\r\nboot  etc  lib   media  opt  root  sbin  sys  usr\r\n") {
		t.Errorf("ls /: %q", out.String())
	}
}

// sudo with a PTY: three prompts with echo off, three reports, then the
// refusal; Ctrl-C at the prompt ends it.
func TestShellSudoAsksThreeTimes(t *testing.T) {
	shellSudoDelay = 0
	t.Cleanup(func() { shellSudoDelay = 2 * time.Second })
	env := testShellEnv(t, "alice")
	env.PTY = true
	env.Exec = true
	var out bytes.Buffer
	var events []shellEvent
	status := runShellIO(env, "sudo -l", strings.NewReader("pw1\rpw2\rpw3\r"), &out, func(e shellEvent) { events = append(events, e) })
	want := "[sudo] password for alice: \r\nSorry, try again.\r\n[sudo] password for alice: \r\nSorry, try again.\r\n[sudo] password for alice: \r\nsudo: 3 incorrect password attempts\r\n"
	if out.String() != want || status != 1 {
		t.Errorf("output %q, status %d", out.String(), status)
	}
	if len(events) != 4 || events[0].Event != "command" {
		t.Fatalf("events %+v", events)
	}
	for i, e := range events[1:] {
		d := e.Detail
		if e.Event != "sudo_password" || d["password"] != fmt.Sprintf("pw%d", i+1) || d["user"] != "alice" ||
			d["command"] != "sudo -l" || d["session"] != "0a1b2c3d" || d["source_ip"] != "192.0.2.7" {
			t.Errorf("sudo_password %d: %+v", i, d)
		}
	}

	// Ctrl-C at the prompt.
	out.Reset()
	events = nil
	status = runShellIO(env, "sudo id", strings.NewReader("pw\x03"), &out, func(e shellEvent) { events = append(events, e) })
	if out.String() != "[sudo] password for alice: ^C\r\n" || status != 1 || len(events) != 1 {
		t.Errorf("Ctrl-C: %q, %d, %+v", out.String(), status, events)
	}

	// A password is reported at most 128 bytes long, and a session reports
	// at most shellMaxSudoReports of them.
	env = testShellEnv(t, "alice")
	env.PTY = true
	in := strings.Repeat("sudo id\r"+strings.Repeat("p", 300)+"\rb\rc\r", 5)
	events = nil
	runShellIO(env, "", strings.NewReader(in), io.Discard, func(e shellEvent) { events = append(events, e) })
	n := 0
	for _, e := range events {
		if e.Event == "sudo_password" {
			n++
			if pw, _ := e.Detail["password"].(string); len(pw) > 128 {
				t.Errorf("a %d-byte password reported", len(pw))
			}
		}
	}
	if n != shellMaxSudoReports {
		t.Errorf("%d sudo_password reports in a session, want %d", n, shellMaxSudoReports)
	}
}

func TestShellReportsAtMost64CommandsThenSaysSoOnce(t *testing.T) {
	env := testShellEnv(t, "alice")
	var out bytes.Buffer
	var events []shellEvent
	status := runShellIO(env, "", strings.NewReader(strings.Repeat("id\n", 70)), &out, func(e shellEvent) { events = append(events, e) })
	if status != 0 {
		t.Errorf("status %d", status)
	}
	if len(events) != shellMaxCommands+1 {
		t.Fatalf("%d events", len(events))
	}
	for i, e := range events[:shellMaxCommands] {
		if e.Event != "command" || e.Detail["seq"] != i+1 {
			t.Errorf("event %d: %s %+v", i, e.Event, e.Detail)
		}
	}
	last := events[shellMaxCommands]
	if last.Event != "session_truncated" || last.Detail["reason"] != "commands" || last.Detail["session"] != "0a1b2c3d" {
		t.Errorf("last event %s %+v", last.Event, last.Detail)
	}
	if n := strings.Count(out.String(), "uid=1000(alice)"); n != 70 {
		t.Errorf("%d id lines answered, want 70", n)
	}
}

// Without a PTY a shell has no prompt, no banner and no echo.
func TestShellWithoutAPTY(t *testing.T) {
	env := testShellEnv(t, "alice")
	var out bytes.Buffer
	status := runShellIO(env, "", strings.NewReader("id\nfrobnicate\nexit\nwhoami\n"), &out, func(shellEvent) {})
	want := "uid=1000(alice) gid=1000(alice) groups=1000(alice),27(sudo)\n-bash: line 2: frobnicate: command not found\n"
	if out.String() != want || status != 0 {
		t.Errorf("output %q, status %d", out.String(), status)
	}
}

// The output of a session stops at shellMaxOutput bytes, said once.
func TestShellOutputCapInRunShellIO(t *testing.T) {
	for _, pty := range []bool{false, true} {
		env := testShellEnv(t, "alice")
		env.FS = testShellFS(t, "big", strings.Repeat("line\n", 40<<10))
		env.PTY = pty
		var out bytes.Buffer
		var events []shellEvent
		status := runShellIO(env, "cat big; cat big; id", strings.NewReader(""), &out, func(e shellEvent) { events = append(events, e) })
		if out.Len() != shellMaxOutput || status != 1 {
			t.Errorf("pty %v: %d bytes, status %d", pty, out.Len(), status)
		}
		n := 0
		for _, e := range events {
			if e.Event == "session_truncated" {
				n++
				if e.Detail["reason"] != "output" {
					t.Errorf("reason %v", e.Detail["reason"])
				}
			}
			if e.Event == "command" && e.Detail["command"] == "id" {
				t.Error("id ran after the output was cut")
			}
		}
		if n != 1 {
			t.Errorf("pty %v: %d session_truncated", pty, n)
		}
	}
}

func TestShellRunsNothingOnTheHost(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "m")
	for _, line := range []string{
		"touch " + marker,
		"sh -c 'echo x > " + marker + "'",
		"echo x > " + marker,
		"cat notes.txt > " + marker,
		"cat notes.txt >> " + marker,
		"$(touch " + marker + ")",
		"`touch " + marker + "`",
		"cat notes.txt | tee " + marker,
		"sudo touch " + marker,
		"ls; touch " + marker + " && id",
		"cd " + filepath.Dir(marker),
		"cat " + marker,
	} {
		for _, user := range []string{"alice", "root"} {
			out, _, _ := execShell(testShellEnv(t, user), line)
			if strings.Contains(out, "secret notes") && strings.Contains(line, ">") {
				t.Errorf("%q answered %q though its output goes elsewhere", line, out)
			}
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the marker exists, or cannot be checked: %v", err)
	}
	if out, _, _ := execShell(testShellEnv(t, "alice"), "cat "+filepath.Dir(marker)); !strings.Contains(out, "No such file or directory") {
		t.Errorf("a real directory answered %q", out)
	}
	out, _, _ := execShell(testShellEnv(t, "alice"), "cat /etc/hostname")
	if out != "fs01\n" {
		t.Errorf("cat /etc/hostname: %q", out)
	}
	// The redirect created nothing in the shell's own tree either.
	out, _, _ = execShell(testShellEnv(t, "alice"), "cat notes.txt > copy.txt; ls; cat copy.txt")
	if out != "notes.txt\nreport.docx\ncat: copy.txt: No such file or directory\n" {
		t.Errorf("after a redirect: %q", out)
	}
}

// Every command of the table, the banner and the prompts, as alice and as
// root, with and without a PTY.
func TestShellSaysNothingThatNamesTheProduct(t *testing.T) {
	shellSudoDelay = 0
	t.Cleanup(func() { shellSudoDelay = 2 * time.Second })
	script := []string{"whoami", "id", "hostname", "uname -a", "pwd", "ls -la", "ls -la /", "ls -l /etc", "ls /home",
		"cat /etc/os-release /etc/hosts /etc/passwd /etc/shadow /etc/hostname", "cat notes.txt", "ps", "ps aux", "ps -ef", "ps -e",
		"w", "env", "history", "sudo -l", "x", "y", "z", "sudo id", "frobnicate", "cd /var/log", "ls", "cd /nope", "exit"}
	forbidden := regexp.MustCompile(`(?i)hpot|deception|honey|canary|decoy|f[o0]rt[i1]ka`)
	for _, user := range []string{"alice", "root"} {
		for _, pty := range []bool{false, true} {
			env := testShellEnv(t, user)
			env.PTY = pty
			var out bytes.Buffer
			var reported bytes.Buffer
			runShellIO(env, "", strings.NewReader(strings.Join(script, "\r\n")+"\r\n"), &out, func(e shellEvent) {
				fmt.Fprintf(&reported, "%s %v\n", e.Event, e.Detail)
			})
			if m := forbidden.FindString(out.String()); m != "" {
				t.Errorf("%s, pty %v: the shell says %q:\n%s", user, pty, m, out.String())
			}
			if out.Len() < 2000 {
				t.Errorf("%s, pty %v: only %d bytes of output", user, pty, out.Len())
			}
		}
	}
	// A host name that is empty or unusable falls back to an ordinary one.
	for _, h := range []string{"", "...", "\x1b[31m"} {
		if got := shellHostName(h); got != "ubuntu" {
			t.Errorf("shellHostName(%q) = %q", h, got)
		}
	}
	if got := shellHostName("FS-02.corp.example"); got != "fs-02" {
		t.Errorf("shellHostName = %q", got)
	}
}

// --- over SSH ---

// sshShellServer serves the shell for host fs01 with testShellFS's files.
func sshShellServer(t *testing.T, more ...string) (string, *triggerLog) {
	t.Helper()
	return sshTestServer(t, sshConfig{Host: "fs01", FS: testShellFS(t, more...), Seed: sha256.Sum256([]byte("agent-1ssh"))})
}

func commandEvents(l *triggerLog, event string) []Trigger {
	var out []Trigger
	for _, tr := range l.all() {
		if tr.Detail["event"] == event {
			out = append(out, tr)
		}
	}
	return out
}

func exitStatus(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var ee *gossh.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("not an exit status: %v", err)
	}
	return ee.ExitStatus()
}

func TestSSHExecWithoutAPTYAnswersAndReportsEveryCommand(t *testing.T) { // Review Focus 3
	addr, triggers := sshShellServer(t)
	client := sshLogin(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := session.Output("whoami; ls; cat notes.txt; sudo -l")
	want := "alice\nnotes.txt\nreport.docx\nsecret notes\n" +
		"sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n" +
		"sudo: a password is required\n"
	if string(out) != want || exitStatus(t, err) != 1 {
		t.Errorf("output %q, %v", out, err)
	}
	cmds := commandEvents(triggers, "command")
	wantCmds := []string{"whoami", "ls", "cat notes.txt", "sudo -l"}
	if len(cmds) != len(wantCmds) {
		t.Fatalf("%d command triggers: %+v", len(cmds), cmds)
	}
	session0 := cmds[0].Detail["session"]
	for i, tr := range cmds {
		d := tr.Detail
		if d["command"] != wantCmds[i] || d["seq"] != i+1 || d["session"] != session0 || d["pty"] != false ||
			d["user"] != "alice" || d["source_ip"] != "127.0.0.1" || tr.Severity != "high" || tr.Sensor != "ssh" || tr.TokenID != "tok" {
			t.Errorf("trigger %d: %+v", i, tr)
		}
	}
	if cmds[2].Detail["file"] != "notes.txt" {
		t.Errorf("cat notes.txt: %+v", cmds[2].Detail)
	}
	if n := len(commandEvents(triggers, "command_execution")); n != 0 {
		t.Errorf("%d command_execution triggers", n)
	}

	session, err = client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Output("true-ish"); exitStatus(t, err) != 127 {
		t.Errorf("true-ish: %v", err)
	}
	if cmds := commandEvents(triggers, "command"); cmds[len(cmds)-1].Detail["session"] == session0 {
		t.Error("two sessions share a session id")
	}
}

func TestSSHShellWithoutAPTYHasNoPromptAndNoEcho(t *testing.T) { // Review Focus 3
	addr, triggers := sshShellServer(t)
	session, err := sshLogin(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	session.Stdin = strings.NewReader("id\nexit\n")
	session.Stdout = &stdout
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := session.Wait(); err != nil {
		t.Errorf("exit: %v", err)
	}
	if got := stdout.String(); got != "uid=1000(alice) gid=1000(alice) groups=1000(alice),27(sudo)\n" {
		t.Errorf("stdout %q", got)
	}
	if n := len(commandEvents(triggers, "command")); n != 2 {
		t.Errorf("%d command triggers", n)
	}
}

// expecter reads a session's output in the background.
type expecter struct {
	mu   sync.Mutex
	buf  []byte
	mark int
	done bool
}

func newExpecter(r io.Reader) *expecter {
	e := &expecter{}
	go func() {
		p := make([]byte, 4096)
		for {
			n, err := r.Read(p)
			e.mu.Lock()
			e.buf = append(e.buf, p[:n]...)
			if err != nil {
				e.done = true
			}
			e.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return e
}

// expect waits for want after the last match and answers what came
// between, want included.
func (e *expecter) expect(t *testing.T, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		if i := bytes.Index(e.buf[e.mark:], []byte(want)); i >= 0 {
			got := string(e.buf[e.mark : e.mark+i+len(want)])
			e.mark += i + len(want)
			e.mu.Unlock()
			return got
		}
		done, seen := e.done, string(e.buf[e.mark:])
		e.mu.Unlock()
		if done || time.Now().After(deadline) {
			t.Fatalf("no %q in %q", want, seen)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSSHInteractiveShell(t *testing.T) {
	shellSudoDelay = 0
	t.Cleanup(func() { shellSudoDelay = 2 * time.Second })
	logged := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	addr, triggers := sshShellServer(t)
	session, err := sshLogin(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	e := newExpecter(stdout)
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	banner := e.expect(t, "alice@fs01:~$ ")
	if !strings.HasPrefix(banner, "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\r\n\r\nLast login: ") {
		t.Errorf("banner %q", banner)
	}
	send := func(s string) {
		if _, err := io.WriteString(stdin, s); err != nil {
			t.Fatal(err)
		}
	}
	send("whoami\r")
	if got := e.expect(t, "alice@fs01:~$ "); got != "whoami\r\nalice\r\nalice@fs01:~$ " {
		t.Errorf("whoami: %q", got)
	}
	send("cd /etc\r")
	if got := e.expect(t, "alice@fs01:/etc$ "); got != "cd /etc\r\nalice@fs01:/etc$ " {
		t.Errorf("cd: %q", got)
	}
	send("sudo -l\r")
	e.expect(t, "sudo -l\r\n[sudo] password for alice: ")
	for i := 0; i < 2; i++ {
		send("hunter2\r")
		if got := e.expect(t, "[sudo] password for alice: "); got != "\r\nSorry, try again.\r\n[sudo] password for alice: " {
			t.Errorf("try %d: %q", i+1, got)
		}
	}
	send("hunter2\r")
	if got := e.expect(t, "alice@fs01:/etc$ "); got != "\r\nsudo: 3 incorrect password attempts\r\nalice@fs01:/etc$ " {
		t.Errorf("third try: %q", got)
	}
	send("\x03")
	if got := e.expect(t, "alice@fs01:/etc$ "); got != "^C\r\nalice@fs01:/etc$ " {
		t.Errorf("Ctrl-C: %q", got)
	}
	send("exit\r")
	e.expect(t, "exit\r\nlogout\r\n")
	if err := session.Wait(); err != nil {
		t.Errorf("exit status: %v", err)
	}

	pws := commandEvents(triggers, "sudo_password")
	if len(pws) != 3 {
		t.Fatalf("%d sudo_password triggers", len(pws))
	}
	for _, tr := range pws {
		d := tr.Detail
		if d["password"] != "hunter2" || d["user"] != "alice" || d["command"] != "sudo -l" || tr.Severity != "high" {
			t.Errorf("sudo_password %+v", tr)
		}
	}
	cmds := commandEvents(triggers, "command")
	if len(cmds) != 4 || cmds[0].Detail["pty"] != true || cmds[3].Detail["command"] != "exit" {
		t.Errorf("commands %+v", cmds)
	}
	if strings.Contains(logged.String(), "hunter2") {
		t.Errorf("the agent log holds the sudo password:\n%s", logged.String())
	}

	// root's prompt ends in "# ".
	cfg := sshTestClientConfig(nil, gossh.Password("x"))
	cfg.User = "root"
	client, err := gossh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err = client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdout, _ = session.StdoutPipe()
	stdin, _ = session.StdinPipe()
	e = newExpecter(stdout)
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	e.expect(t, "\r\nroot@fs01:~# ")
	_, _ = io.WriteString(stdin, "\x04")
	e.expect(t, "logout\r\n")
	if err := session.Wait(); err != nil {
		t.Errorf("Ctrl-D: %v", err)
	}
}

// The reported user is the login name, cleaned and capped; the shell takes
// a login name of another shape as admin.
func TestSSHShellReportsTheLoginNameCleaned(t *testing.T) {
	addr, triggers := sshShellServer(t)
	cfg := sshTestClientConfig(nil, gossh.Password("x"))
	cfg.User = "Al\x1bice\u202e" + strings.Repeat("e", 100)
	client, err := gossh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := session.Output("whoami; pwd")
	if string(out) != "admin\n/home/admin\n" || err != nil {
		t.Errorf("output %q, %v", out, err)
	}
	cmds := commandEvents(triggers, "command")
	if len(cmds) != 2 {
		t.Fatalf("%d command triggers", len(cmds))
	}
	user, _ := cmds[0].Detail["user"].(string)
	if !strings.HasPrefix(user, "Al?ice?eee") || len(user) != maxReportName {
		t.Errorf("user %q (%d bytes)", user, len(user))
	}
}

func TestShellCommandIsCappedAt512Bytes(t *testing.T) {
	addr, triggers := sshShellServer(t)
	session, err := sshLogin(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = session.Output("cat \x1b" + strings.Repeat("a", 2000))
	cmds := commandEvents(triggers, "command")
	if len(cmds) != 1 {
		t.Fatalf("%d command triggers", len(cmds))
	}
	if c, _ := cmds[0].Detail["command"].(string); len(c) != shellMaxLine || !strings.HasPrefix(c, "cat ?aaa") {
		t.Errorf("command of %d bytes: %.20q", len(c), c)
	}
}

func TestShellOutputIsCappedAt256KiB(t *testing.T) {
	addr, triggers := sshShellServer(t, "big", strings.Repeat("0123456789abcdef", 200<<10/16))
	session, err := sshLogin(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := session.Output("cat big; cat big; id")
	if len(out) != shellMaxOutput || exitStatus(t, err) != 1 {
		t.Errorf("%d bytes, %v", len(out), err)
	}
	if bytes.Contains(out, []byte("uid=")) {
		t.Error("id was answered after the cap")
	}
	if n := len(commandEvents(triggers, "session_truncated")); n != 1 {
		t.Errorf("%d session_truncated", n)
	}
	if tr := commandEvents(triggers, "session_truncated"); len(tr) == 1 && (tr[0].Detail["reason"] != "output" || tr[0].Severity != "medium") {
		t.Errorf("%+v", tr[0])
	}
}
