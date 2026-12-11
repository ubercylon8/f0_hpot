// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitCommandsAndArgv(t *testing.T) {
	split := []struct {
		line string
		want []string
	}{
		{"whoami; ls && cat a || id", []string{"whoami", "ls", "cat a", "id"}},
		{`echo 'a;b'; id`, []string{`echo 'a;b'`, "id"}},
		{`echo "a && b" || id`, []string{`echo "a && b"`, "id"}},
		{`echo a\;b`, []string{`echo a\;b`}},
		{"id\nwhoami\n", []string{"id", "whoami"}},
		{" ;; ; ", nil},
		{"cat a | grep b; id", []string{"cat a | grep b", "id"}},
		{"sleep 1 & id", []string{"sleep 1 & id"}},
		{"echo 'unterminated; id", []string{"echo 'unterminated; id"}},
	}
	for _, c := range split {
		if got := splitCommands(c.line); !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitCommands(%q) = %q, want %q", c.line, got, c.want)
		}
	}
	if got := splitCommands(strings.Repeat("id;", 17)); len(got) != shellMaxPerLine {
		t.Errorf("17 commands on a line gave %d, want %d", len(got), shellMaxPerLine)
	}

	const home = "/home/alice"
	argv := []struct {
		cmd  string
		want []string
	}{
		{`cat "my file.txt" ~/x`, []string{"cat", "my file.txt", "/home/alice/x"}},
		{"cd ~", []string{"cd", "/home/alice"}},
		{"cd '~' a~", []string{"cd", "~", "a~"}},
		{"cat /etc/passwd | grep root", []string{"cat", "/etc/passwd"}},
		{"cat a > /tmp/b", []string{"cat", "a"}},
		{"cat a>/tmp/b", []string{"cat", "a"}},
		{"ls /nope 2>/dev/null", []string{"ls", "/nope"}},
		{"cat < /etc/passwd", []string{"cat"}},
		{"sleep 1 & id", []string{"sleep", "1"}},
		{"ls $(id) `id` *", []string{"ls", "$(id)", "`id`", "*"}},
		{"ls {a,b} $HOME", []string{"ls", "{a,b}", "$HOME"}},
		{`echo a\ b "c\"d" 'e\f'`, []string{"echo", "a b", `c"d`, `e\f`}},
		{`echo "unterminated  rest | x`, []string{"echo", "unterminated  rest | x"}},
		{"echo 'a b", []string{"echo", "a b"}},
		{"  \t ", nil},
		{"id # comment", []string{"id"}},
	}
	for _, c := range argv {
		if got := shellArgv(c.cmd, home); !reflect.DeepEqual(got, c.want) {
			t.Errorf("shellArgv(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}

	// Output is suppressed for a redirect of standard output only.
	for cmd, want := range map[string]bool{
		"cat a > /tmp/b":         true,
		"cat a >> /tmp/b":        true,
		"cat a 1>/tmp/b":         true,
		"cat a &>/dev/null":      true,
		"cat a 2>/dev/null":      false,
		"cat a '>' b":            false,
		"cat a | tee b":          false,
		"cat a":                  false,
		`cat "a > b"`:            false,
		"ls >/dev/null 2>&1":     true,
		"ls 2>/dev/null >/tmp/x": true,
	} {
		if got := shellRedirectsOutput(cmd); got != want {
			t.Errorf("shellRedirectsOutput(%q) = %v, want %v", cmd, got, want)
		}
	}
}
