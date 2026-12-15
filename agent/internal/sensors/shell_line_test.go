// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// readLines reads every line of input through a lineReader until an error
// other than errShellInterrupt, and answers the lines, the interrupts
// (as the line "^C"), the final error and what was echoed.
func readLines(input string, pty, noEcho bool) (lines []string, last error, echoed string) {
	var echo bytes.Buffer
	l := newLineReader(strings.NewReader(input), &echo, pty)
	for i := 0; i < 1000; i++ {
		line, err := l.ReadLine("", noEcho)
		if errors.Is(err, errShellInterrupt) {
			lines = append(lines, "^C")
			continue
		}
		if err != nil {
			return lines, err, echo.String()
		}
		lines = append(lines, line)
	}
	panic("ReadLine never ended")
}

func TestLineReaderWithAPTY(t *testing.T) {
	cases := []struct {
		name, input string
		noEcho      bool
		lines       []string
		echoed      string // checked when not empty
	}{
		{"backspace", "whoamx\x7fi\r", false, []string{"whoami"}, "whoamx\b \bi\r\n"},
		{"ctrl-h", "ab\x08c\r", false, []string{"ac"}, "ab\b \bc\r\n"},
		{"backspace at column 0", "\x7f\x7f\x08id\r", false, []string{"id"}, "id\r\n"},
		{"backspace over a multibyte character", "aé\x7f\r", false, []string{"a"}, ""},
		{"ctrl-u", "ab\x15id\r", false, []string{"id"}, ""},
		{"arrow keys", "ls\x1b[A\x1b[D\r", false, []string{"ls"}, "ls\b\r\n"},
		{"ss3 keys", "l\x1bOAs\r", false, []string{"ls"}, ""},
		{"alt key", "\x1bbls\r", false, []string{"ls"}, ""},
		{"bracketed paste", "\x1b[200~id\x1b[201~\r", false, []string{"id"}, ""},
		{"escape flood", strings.Repeat("\x1b", 5000) + "[Aid\r", false, []string{"id"}, ""},
		{"a long escape is cut at 16 bytes", "\x1b[" + strings.Repeat("1", 14) + "id\r", false, []string{"id"}, ""},
		{"ctrl-c", "\x03", false, []string{"^C"}, "^C\r\n"},
		{"ctrl-c drops the line", "abc\x03id\r", false, []string{"^C", "id"}, ""},
		{"ctrl-d on an empty line", "\x04", false, nil, ""},
		{"ctrl-d inside a line", "a\x04b\r", false, []string{"ab"}, ""},
		{"crlf", "id\r\nls\r\n", false, []string{"id", "ls"}, "id\r\nls\r\n"},
		{"lf alone", "id\nls\n", false, []string{"id", "ls"}, ""},
		{"empty lines stay", "\r\r", false, []string{"", ""}, ""},
		{"nuls and controls dropped", "i\x00d\x1c\x1f\x1e\r", false, []string{"id"}, "id\r\n"},
		{"invalid utf-8 dropped", "a\xff\xfeb\xe2\x82c\x82\r", false, []string{"abc"}, "abc\r\n"},
		{"no echo", "hunter2\r", true, []string{"hunter2"}, "\r\n"},
		{"no echo backspace", "hunter3\x7f2\r", true, []string{"hunter2"}, "\r\n"},
		{"unterminated line at the end", "whoami", false, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lines, last, echoed := readLines(c.input, true, c.noEcho)
			if !equalLines(lines, c.lines) {
				t.Errorf("lines %q, want %q", lines, c.lines)
			}
			if last != io.EOF {
				t.Errorf("ended with %v, want io.EOF", last)
			}
			if c.echoed != "" && echoed != c.echoed {
				t.Errorf("echoed %q, want %q", echoed, c.echoed)
			}
		})
	}

	// A line is at most shellMaxLine bytes; what would pass it is dropped
	// and not echoed.
	lines, _, echoed := readLines(strings.Repeat("a", 600)+"\r", true, false)
	if len(lines) != 1 || lines[0] != strings.Repeat("a", shellMaxLine) {
		t.Errorf("a 600-byte line read as %d line(s) of %v bytes", len(lines), lineLens(lines))
	}
	if echoed != strings.Repeat("a", shellMaxLine)+"\r\n" {
		t.Errorf("echoed %d bytes, want the %d kept and \\r\\n", len(echoed), shellMaxLine)
	}
	// 64 KiB with no line end: nothing is returned and nothing grows.
	lines, last, echoed := readLines(strings.Repeat("b", 64<<10), true, false)
	if len(lines) != 0 || last != io.EOF || len(echoed) != shellMaxLine {
		t.Errorf("64 KiB without a newline: lines %v, %v, %d bytes echoed", lineLens(lines), last, len(echoed))
	}
	// A multibyte character that would pass the limit is not split.
	lines, _, _ = readLines(strings.Repeat("a", shellMaxLine-1)+"é\r", true, false)
	if len(lines) != 1 || lines[0] != strings.Repeat("a", shellMaxLine-1) {
		t.Errorf("a character across the limit gave %v", lineLens(lines))
	}

	// The prompt is written before the line is read.
	var echo bytes.Buffer
	l := newLineReader(strings.NewReader("id\r"), &echo, true)
	if line, err := l.ReadLine("$ ", false); line != "id" || err != nil || echo.String() != "$ id\r\n" {
		t.Errorf("ReadLine with a prompt: %q, %v, echoed %q", line, err, echo.String())
	}
}

func TestLineReaderWithoutAPTY(t *testing.T) {
	lines, last, echoed := readLines("id\r\nwhoami\n", false, false)
	if !equalLines(lines, []string{"id", "whoami"}) || last != io.EOF || echoed != "" {
		t.Errorf("lines %q, %v, echoed %q", lines, last, echoed)
	}
	// No editing: control bytes stay, Ctrl-C and Ctrl-D are not keys.
	lines, last, _ = readLines("a\x7fb\x03\x04\x1b[A\n", false, false)
	if !equalLines(lines, []string{"a\x7fb\x03\x04\x1b[A"}) || last != io.EOF {
		t.Errorf("lines %q, %v", lines, last)
	}
	// A line over the limit is cut there; the next one starts after its
	// newline.
	lines, _, _ = readLines(strings.Repeat("x", 2000)+"\nls\n", false, false)
	if len(lines) != 2 || lines[0] != strings.Repeat("x", shellMaxLine) || lines[1] != "ls" {
		t.Errorf("lines %v", lineLens(lines))
	}
	// A last line without a newline is still a line.
	lines, last, _ = readLines("id\nwhoami", false, false)
	if !equalLines(lines, []string{"id", "whoami"}) || last != io.EOF {
		t.Errorf("lines %q, %v", lines, last)
	}
	// 64 KiB without a newline gives one line of the limit.
	lines, _, _ = readLines(strings.Repeat("y", 64<<10), false, false)
	if len(lines) != 1 || len(lines[0]) != shellMaxLine {
		t.Errorf("lines %v", lineLens(lines))
	}
}

func equalLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func lineLens(lines []string) []int {
	out := make([]int, len(lines))
	for i, l := range lines {
		out[i] = len(l)
	}
	return out
}

// editLine reads one line at a PTY with a history and a completer, and
// answers it and what was echoed.
func editLine(t *testing.T, input string, noEcho bool) (string, string) {
	t.Helper()
	var echo bytes.Buffer
	l := newLineReader(strings.NewReader(input), &echo, true)
	l.history = func() []string { return []string{"ls -l", "whoami"} }
	l.complete = func(word string, command bool) []string {
		pool := []string{"notes.txt", "Documents/", "new/", "Q3 budget.xlsx", "a$b(1)&c"}
		if command {
			pool = []string{"wget", "who", "whoami"}
		}
		var out []string
		for _, c := range pool {
			if strings.HasPrefix(c, word) {
				out = append(out, c)
			}
		}
		return out
	}
	line, err := l.ReadLine("$ ", noEcho)
	if err != nil {
		t.Fatalf("%q: %v", input, err)
	}
	return line, strings.TrimPrefix(echo.String(), "$ ")
}

// The editing keys answer as bash's readline: the line read, and what is
// echoed to keep the screen right.
func TestLineEditorKeys(t *testing.T) {
	for _, c := range []struct {
		name, input, line, echo string
	}{
		{"insert in the middle", "ac\x1b[Db\r", "abc", "ac\bbc\b\r\n"},
		{"Home and End", "bc\x1b[Ha\x1b[Fd\r", "abcd", "bc\b\babc\b\bbcd\r\n"},
		{"Home and End, SS3", "bc\x1bOHa\x1bOFd\r", "abcd", ""},
		{"Home and End, tilde", "bc\x1b[1~a\x1b[4~d\r", "abcd", ""},
		{"Ctrl-A and Ctrl-E", "bc\x01a\x05d\r", "abcd", ""},
		{"Ctrl-B and Ctrl-F", "ac\x02b\x06d\r", "abcd", "ac\bbc\bcd\r\n"},
		{"Right at the end", "a\x1b[C\x1b[Cb\r", "ab", "ab\r\n"},
		{"Left at the start", "\x1b[D\x02a\r", "a", "a\r\n"},
		{"Backspace in the middle", "abc\x1b[D\x7f\r", "ac", "abc\b\bc \b\b\r\n"},
		{"Delete", "abc\x01\x1b[3~\r", "bc", "abc\b\b\bbc \b\b\b\r\n"},
		{"Ctrl-D in the middle", "abc\x01\x04\r", "bc", ""},
		{"Ctrl-D at the end", "ab\x04\r", "ab", "ab\r\n"},
		{"Ctrl-U from the middle", "abc\x1b[D\x15\r", "c", "abc\b\b\bc  \b\b\b\r\n"},
		{"Ctrl-K", "abc\x1b[D\x1b[D\x0b\r", "a", "abc\b\b  \b\b\r\n"},
		{"Ctrl-W", "echo foo bar\x17baz\r", "echo foo baz", ""},
		{"Ctrl-W over blanks", "echo foo  \x17x\r", "echo x", ""},
		{"Up", "\x1b[A\r", "whoami", "whoami\r\n"},
		{"Up twice", "\x1b[A\x1b[A\r", "ls -l", "whoami\b\b\b\b\b\bls -l \b\r\n"},
		{"Up past the top", "\x1b[A\x1b[A\x1b[A\r", "ls -l", ""},
		{"Up over a typed line, Down back to it", "typed\x1b[A\x1b[B\r", "typed", "typed\b\b\b\b\bwhoami\b\b\b\b\b\btyped \b\r\n"},
		{"Down at the bottom", "x\x1b[B\r", "x", "x\r\n"},
		{"Ctrl-P and Ctrl-N", "\x10\x10\x0e\r", "whoami", ""},
		{"an edit to a recalled line", "\x1b[A\x7f\x7fx\r", "whoax", ""},
		{"Ctrl-L", "ab\x1b[D\x0c\r", "ab", "ab\b\x1b[H\x1b[2J$ ab\b\r\n"},
		{"Tab: one file", "cat no\t\r", "cat notes.txt ", "cat notes.txt \r\n"},
		{"Tab: one directory", "cd Doc\t\r", "cd Documents/", "cd Documents/\r\n"},
		{"Tab: one command", "whoa\t\r", "whoami ", ""},
		{"Tab: none", "zzz\t\r", "zzz", "zzz\a\r\n"},
		{"Tab: several, then a list", "wh\t\t\r", "wh", "wh\a\r\nwho     whoami\r\n$ wh\r\n"},
		{"Tab after a pipe is a command", "id | wg\t\r", "id | wget ", ""},
		{"Tab: a name with a space, quoted as bash quotes it", "cat Q\t\r", `cat Q3\ budget.xlsx `, `cat Q3\ budget.xlsx ` + "\r\n"},
		{"Tab after an escaped space", `cat Q3\ b` + "\t\r", `cat Q3\ budget.xlsx `, ""},
		{"Tab: the characters bash escapes", "cat a\t\r", `cat a\$b\(1\)\&c `, ""},
		{"Ctrl-R", "a\x12\r", "a", "a\a\r\n"},
		{"a character of two bytes in the middle", "ab\x1b[D\xc3\xa9\r", "aéb", "ab\béb\b\r\n"},
		{"backspace over it", "aéb\x1b[D\x7f\r", "ab", ""},
		{"an unknown sequence, whole", "\x1b[5~\x1b[1;5Cid\r", "id", "id\r\n"},
		{"a password: no editing", "pw\x1b[Dx\x01y\r", "pwxy", "\r\n"},
	} {
		line, echo := editLine(t, c.input, c.name == "a password: no editing")
		if line != c.line {
			t.Errorf("%s: line %q, want %q", c.name, line, c.line)
		}
		if c.echo != "" && echo != c.echo {
			t.Errorf("%s: echoed %q, want %q", c.name, echo, c.echo)
		}
	}
	// A line at the limit takes no insertion, nor a completion.
	full := strings.Repeat("a", shellMaxLine)
	if line, _ := editLine(t, full+"\x01b\r", false); line != full {
		t.Errorf("an insertion into a full line: %d bytes", len(line))
	}
	if line, echo := editLine(t, "cat "+strings.Repeat("n", shellMaxLine-6)+"\x7f\x7f"+"no\t\r", false); len(line) > shellMaxLine || !strings.Contains(echo, "\a") {
		t.Errorf("a completion past the limit: %d bytes", len(line))
	}
}

// At a session's prompt Tab completes from the table and the virtual
// tree, and Up recalls the session's own lines.
func TestShellPromptCompletesAndRecalls(t *testing.T) {
	env := testShellEnv(t, "alice")
	env.PTY = true
	var cmds []string
	var out strings.Builder
	runShellIO(env, "", strings.NewReader("cat no\t\rcd /e\t\rpwd\r\x1b[A\x1b[A\rwhoam\t\rls /usr/b\t\x7f\rexit\r"), &out, func(e shellEvent) {
		if e.Event == "command" {
			cmds = append(cmds, fmt.Sprint(e.Detail["command"]))
		}
	})
	want := []string{"cat notes.txt", "cd /etc/", "pwd", "cd /etc/", "whoami", "ls /usr/bin", "exit"}
	if fmt.Sprintf("%q", cmds) != fmt.Sprintf("%q", want) {
		t.Errorf("commands %q, want %q\n%s", cmds, want, out.String())
	}
	if got := env.completions("/usr/", false); !slices.Contains(got, "/usr/bin/") || !slices.Contains(got, "/usr/lib/") {
		t.Errorf("/usr/ completes to %q", got)
	}
	if got := env.completions("~/.b", false); fmt.Sprint(got) != "[~/.bash_logout ~/.bashrc]" {
		t.Errorf("dot files: %q", got)
	}
}

// A window-change request sets the width the next line lays out in.
func TestSSHWindowChangeSetsTheWidth(t *testing.T) {
	addr, _ := sshShellServer(t)
	session, err := sshLogin(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 200, gossh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	e := newExpecter(stdout)
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	e.expect(t, "alice@fs01:~$ ")
	rows := func() int {
		if _, err := io.WriteString(stdin, "ls /etc\r"); err != nil {
			t.Fatal(err)
		}
		return strings.Count(e.expect(t, "alice@fs01:~$ "), "\r\n") - 1
	}
	wide := rows()
	if err := session.WindowChange(24, 30); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if narrow := rows(); narrow <= wide {
		t.Errorf("ls /etc takes %d rows at 200 columns and %d at 30", wide, narrow)
	}
}
