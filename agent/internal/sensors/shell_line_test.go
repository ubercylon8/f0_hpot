// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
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
		{"arrow keys", "ls\x1b[A\x1b[D\r", false, []string{"ls"}, "ls\r\n"},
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
		{"nuls and controls dropped", "i\x00d\x01\x1f\r", false, []string{"id"}, "id\r\n"},
		{"invalid utf-8 kept", "a\xff\xfeb\r", false, []string{"a\xff\xfeb"}, ""},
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
