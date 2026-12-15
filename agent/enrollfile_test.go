// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// sentinelToken stands for an enrolment token: no error may ever contain it,
// nor any part of it.
const sentinelToken = "f0et_SENTINEL0tokenSENTINEL0123456789abcdefghijklmn"

// writeEnrollFile writes content to a fresh file with the given mode and
// returns its path.
func writeEnrollFile(t *testing.T, content string, mode fs.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "enroll.env")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // past the umask
		t.Fatal(err)
	}
	return p
}

// assertNoToken fails when err's text holds the sentinel token or a part
// of it.
func assertNoToken(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(text, "SENTINEL") || strings.Contains(text, "f0et_") {
		t.Errorf("the text names the token: %q", text)
	}
}

func TestReadEnrollFileAcceptsAWellFormedFile(t *testing.T) {
	pad := "# " + strings.Repeat("x", 4096-len("# \nF0_AGENT_ENROLL_TOKEN="+sentinelToken+"\n")) + "\n"
	cases := []struct {
		name, content, server string
	}{
		{"server and token", "# written by the operator's tooling\n\nF0_AGENT_SERVER=https://console.example.test\nF0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n", "https://console.example.test"},
		{"token only, no final newline", "F0_AGENT_ENROLL_TOKEN=" + sentinelToken, ""},
		{"CRLF line endings", "F0_AGENT_SERVER=https://console.example.test\r\n\r\n# comment\r\nF0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\r\n", "https://console.example.test"},
		{"a UTF-8 comment", "# clé d'enrôlement\nF0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n", ""},
		{"a blank line of spaces", "   \nF0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n", ""},
		{"exactly 4096 bytes", pad + "F0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "exactly 4096 bytes" && len(c.content) != 4096 {
				t.Fatalf("the fixture is %d bytes", len(c.content))
			}
			server, token, err := readEnrollFile(writeEnrollFile(t, c.content, 0o600))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if server != c.server || token != sentinelToken {
				t.Fatalf("got server %q token %q", server, token)
			}
		})
	}
}

// Review Focus 1: a hostile or malformed file is refused, the refusal names
// the line and the problem, never the value, and nothing in it is run.
func TestReadEnrollFileRefusesAMalformedFile(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "ran")
	tok := "F0_AGENT_ENROLL_TOKEN="
	srv := "F0_AGENT_SERVER=https://console.example.test\n"
	cases := []struct {
		name, content string
		want          []string // each in the error
	}{
		{"double quotes", tok + `"` + sentinelToken + `"` + "\n", []string{"line 1", "quote"}},
		{"single quotes", srv + tok + "'" + sentinelToken + "'\n", []string{"line 2", "quote"}},
		{"command substitution", tok + "$(touch " + canary + ")\n", []string{"line 1", "$"}},
		{"backticks", tok + "`touch " + canary + "`\n", []string{"line 1", "backtick"}},
		{"a variable", tok + "${HOME}" + sentinelToken + "\n", []string{"line 1", "$"}},
		{"a backslash", tok + sentinelToken + `\` + "\n", []string{"line 1", "backslash"}},
		{"a second token line", srv + tok + sentinelToken + "\n" + tok + sentinelToken + "x\n", []string{"line 3", "F0_AGENT_ENROLL_TOKEN", "line 2"}},
		{"a second server line", srv + tok + sentinelToken + "\n" + srv, []string{"line 3", "F0_AGENT_SERVER"}},
		{"an unknown key", "F0_AGENT_TOKEN=" + sentinelToken + "\n", []string{"line 1", "unknown key"}},
		{"shell export", "export " + tok + sentinelToken + "\n", []string{"line 1", "unknown key"}},
		{"a lowercase key", "f0_agent_enroll_token=" + sentinelToken + "\n", []string{"line 1", "unknown key"}},
		{"a space before =", "F0_AGENT_ENROLL_TOKEN =" + sentinelToken + "\n", []string{"line 1", "unknown key"}},
		{"a line without =", srv + sentinelToken + "\n", []string{"line 2", "="}},
		{"a NUL byte in a value", tok + sentinelToken + "\x00\n", []string{"line 1", "NUL"}},
		{"a NUL byte in a comment", "# a\x00b\n" + tok + sentinelToken + "\n", []string{"line 1", "NUL"}},
		{"a space before the value", tok + " " + sentinelToken + "\n", []string{"line 1", "whitespace"}},
		{"a space after the value", tok + sentinelToken + " \n", []string{"line 1", "whitespace"}},
		{"a tab after the value", srv + tok + sentinelToken + "\t\n", []string{"line 2", "whitespace"}},
		{"a CR inside the value", tok + sentinelToken + "\rX\n", []string{"line 1", "control"}},
		{"a space inside the value", tok + "f0et_SENTINEL a\n", []string{"line 1", "space"}},
		{"non-ASCII in a value", tok + sentinelToken + "é\n", []string{"line 1", "non-ASCII"}},
		{"a byte-order mark", "\uFEFF" + tok + sentinelToken + "\n", []string{"byte-order mark"}},
		{"UTF-16", "F\x000\x00_\x00", []string{"line 1", "NUL"}},
		{"invalid UTF-8", "# \xff\xfe\n" + tok + sentinelToken + "\n", []string{"line 1", "UTF-8"}},
		{"an empty value", tok + "\n", []string{"line 1", "empty"}},
		{"no token line", srv, []string{"F0_AGENT_ENROLL_TOKEN"}},
		{"an empty file", "", []string{"F0_AGENT_ENROLL_TOKEN"}},
		{"over 4 KiB", "# " + strings.Repeat("x", 4096) + "\n" + tok + sentinelToken + "\n", []string{"4096"}},
		{"very large", strings.Repeat(tok+sentinelToken+"\n", 100000), []string{"4096"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := writeEnrollFile(t, c.content, 0o600)
			server, token, err := readEnrollFile(p)
			if err == nil {
				t.Fatalf("accepted: server %q token %q", server, token)
			}
			if server != "" || token != "" {
				t.Errorf("a refusal returned server %q token %q", server, token)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not say %q", err, w)
				}
			}
			if !strings.Contains(err.Error(), p) {
				t.Errorf("error %q does not name the file", err)
			}
			if strings.Contains(err.Error(), "\n") {
				t.Errorf("error %q is more than one line", err)
			}
			assertNoToken(t, err.Error())
			if _, err := os.Lstat(canary); err == nil {
				t.Fatal("the file's content was run")
			}
		})
	}
}

// The file holds a token: it must be the file itself, not a link to one,
// and no other account may read or write it.
func TestReadEnrollFileRefusesAFileOthersMayReach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the owner and mode rule is Unix's; on Windows the ACL is out of scope")
	}
	good := "F0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n"
	for _, mode := range []fs.FileMode{0o644, 0o640, 0o604, 0o660, 0o606, 0o610, 0o601, 0o770} {
		t.Run(fsOctal(mode), func(t *testing.T) {
			_, _, err := readEnrollFile(writeEnrollFile(t, good, mode))
			if err == nil {
				t.Fatal("accepted")
			}
			if want := fsOctal(mode); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not name the mode %s", err, want)
			}
			assertNoToken(t, err.Error())
		})
	}
	for _, mode := range []fs.FileMode{0o600, 0o400, 0o700} {
		if _, _, err := readEnrollFile(writeEnrollFile(t, good, mode)); err != nil {
			t.Errorf("mode %s refused: %v", fsOctal(mode), err)
		}
	}

	target := writeEnrollFile(t, good, 0o600)
	link := filepath.Join(t.TempDir(), "enroll.env")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readEnrollFile(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a symlink: %v", err)
	}

	dir := t.TempDir()
	if _, _, err := readEnrollFile(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: %v", err)
	}

	missing := filepath.Join(t.TempDir(), "enroll.env")
	if _, _, err := readEnrollFile(missing); err == nil || !strings.Contains(err.Error(), "does not exist") || !strings.Contains(err.Error(), missing) {
		t.Errorf("a missing file: %v", err)
	}
}

func fsOctal(m fs.FileMode) string {
	const digits = "01234567"
	p := uint32(m.Perm())
	return string([]byte{'0', digits[p>>6&7], digits[p>>3&7], digits[p&7]})
}

// The owner rule: root, or the account the agent runs as.
func TestEnrollFileAccessNamesTheOwnerAndTheMode(t *testing.T) {
	cases := []struct {
		owner, me uint32
		perm      fs.FileMode
		want      string // "" when allowed
	}{
		{0, 0, 0o600, ""},
		{0, 1000, 0o600, ""},
		{1000, 1000, 0o600, ""},
		{1000, 1000, 0o400, ""},
		{1001, 1000, 0o600, "uid 1001"},
		{1001, 0, 0o600, "uid 1001"},
		{0, 0, 0o644, "0644"},
		{0, 0, 0o620, "0620"},
	}
	for _, c := range cases {
		err := enrollFileAccess(c.owner, c.me, c.perm)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("owner %d, me %d, mode %s: refused: %v", c.owner, c.me, fsOctal(c.perm), err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("owner %d, me %d, mode %s: %v, want it to say %q", c.owner, c.me, fsOctal(c.perm), err, c.want)
		}
	}
}

// --server and the file's F0_AGENT_SERVER: either one, or both the same.
func TestEnrollServer(t *testing.T) {
	// Userinfo in a URL would be a secret in the log: a refusal names no
	// server.
	const a, b = "https://u:pw@console.example.test", "https://other.example.test"
	cases := []struct {
		flag, file, want string
		refused          string
	}{
		{"", a, a, ""},
		{a, "", a, ""},
		{a, a, a, ""},
		{a, b, "", "differ"},
		{"", "", "", "--server"},
	}
	for _, c := range cases {
		got, err := enrollServer(c.flag, c.file)
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("--server %q, file %q: %q, %v; want a refusal saying %q", c.flag, c.file, got, err, c.refused)
			}
			if err != nil && (strings.Contains(err.Error(), "example.test") || strings.Contains(err.Error(), "pw")) {
				t.Errorf("the refusal %q names a server", err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("--server %q, file %q: %q, %v; want %q", c.flag, c.file, got, err, c.want)
		}
	}
}

// agentRun is one run of the built agent: what it wrote to stderr and its
// exit code.
type agentRun struct {
	stderr string
	code   int
}

// runBuiltAgent runs bin with args and HOME set to home (its state directory
// is then home/.f0-deception), with no other environment but PATH. A run
// that does not exit within a minute fails the test: an enrolment from a
// file must never go on to run the agent.
func runBuiltAgent(t *testing.T, bin, home string, args ...string) agentRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%v did not exit: %s", args, stderr.String())
	}
	run := agentRun{stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		run.code = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return run
}

// failedWith checks that run failed with one line on stderr saying each of
// want, and naming no token.
func (run agentRun) failedWith(t *testing.T, want ...string) {
	t.Helper()
	if run.code == 0 {
		t.Errorf("exit code 0; stderr %q", run.stderr)
	}
	if n := strings.Count(run.stderr, "\n"); n != 1 || !strings.HasSuffix(run.stderr, "\n") {
		t.Errorf("stderr is %d lines, want one: %q", n, run.stderr)
	}
	for _, w := range want {
		if !strings.Contains(run.stderr, w) {
			t.Errorf("stderr %q does not say %q", run.stderr, w)
		}
	}
	assertNoToken(t, run.stderr)
}

// fakeEnrollConsole answers enrolments with status and body, and records
// the tokens it was sent.
type fakeEnrollConsole struct {
	mu     sync.Mutex
	tokens []string
	status int
	body   map[string]string
}

func (f *fakeEnrollConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	_ = json.NewDecoder(r.Body).Decode(&in)
	f.mu.Lock()
	f.tokens = append(f.tokens, in["enrollment_token"])
	status, body := f.status, f.body
	f.mu.Unlock()
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeEnrollConsole) answer(status int, body map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func (f *fakeEnrollConsole) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tokens)
}

// agentState is the state the agent saved under home, or "" when none.
func agentState(t *testing.T, home string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, ".f0-deception", "agent.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --enroll-file end to end, through the built binary: what the package's
// postinstall and the MSI's custom action run. Each run's state directory
// is a fresh HOME; a run that enrols saves its state there and exits.
func TestEnrollFileFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the state directory follows HOME on Unix only")
	}
	bin := buildAgent(t, "-X main.version=1.2.3")
	console := &fakeEnrollConsole{}
	srv := httptest.NewServer(console)
	defer srv.Close()
	file := func(t *testing.T, content string) string {
		return writeEnrollFile(t, content, 0o600)
	}
	withServer := "F0_AGENT_SERVER=" + srv.URL + "\nF0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n"
	tokenOnly := "F0_AGENT_ENROLL_TOKEN=" + sentinelToken + "\n"

	t.Run("enrols, saves the state and exits", func(t *testing.T) {
		console.answer(http.StatusCreated, map[string]string{"agent_id": "agt_file", "agent_key": "k1"})
		home := t.TempDir()
		before := len(console.sent())
		run := runBuiltAgent(t, bin, home, "--enroll-file", file(t, withServer))
		if run.code != 0 {
			t.Fatalf("exit %d: %s", run.code, run.stderr)
		}
		if sent := console.sent()[before:]; len(sent) != 1 || sent[0] != sentinelToken {
			t.Fatalf("the console was sent %q", sent)
		}
		if st := agentState(t, home); !strings.Contains(st, "agt_file") || !strings.Contains(st, srv.URL) {
			t.Fatalf("state %q", st)
		}
		assertNoToken(t, run.stderr)
	})

	t.Run("takes the server from --server", func(t *testing.T) {
		console.answer(http.StatusCreated, map[string]string{"agent_id": "agt_flag", "agent_key": "k1"})
		home := t.TempDir()
		run := runBuiltAgent(t, bin, home, "--server", srv.URL, "--enroll-file", file(t, tokenOnly))
		if run.code != 0 || !strings.Contains(agentState(t, home), "agt_flag") {
			t.Fatalf("exit %d: %s; state %q", run.code, run.stderr, agentState(t, home))
		}
	})

	// The MSI's custom action passes --package-managed too, so a flag a
	// quote in ENROLL_TOKEN_FILE appends is refused by an existing rule:
	// --install and --uninstall under --package-managed, and
	// --package-managed=false as a flag given twice. Nothing is sent.
	t.Run("the MSI's command line enrols and exits; an appended flag is refused", func(t *testing.T) {
		console.answer(http.StatusCreated, map[string]string{"agent_id": "agt_msi", "agent_key": "k1"})
		home := t.TempDir()
		msi := []string{"--package-managed", "--server", srv.URL, "--enroll-file", file(t, tokenOnly)}
		run := runBuiltAgent(t, bin, home, msi...)
		if run.code != 0 || !strings.Contains(agentState(t, home), "agt_msi") {
			t.Fatalf("exit %d: %s; state %q", run.code, run.stderr, agentState(t, home))
		}
		for _, extra := range [][]string{{"--install"}, {"--uninstall"}, {"--package-managed=false", "--install"}} {
			home := t.TempDir()
			before := len(console.sent())
			run := runBuiltAgent(t, bin, home, append(slices.Clone(msi), extra...)...)
			if run.code == 0 {
				t.Fatalf("%q appended: exit 0", extra)
			}
			if len(console.sent()) != before || agentState(t, home) != "" {
				t.Fatalf("%q appended: it enrolled anyway", extra)
			}
			assertNoToken(t, run.stderr)
		}
	})

	t.Run("refuses a --server that differs from the file's", func(t *testing.T) {
		home := t.TempDir()
		before := len(console.sent())
		runBuiltAgent(t, bin, home, "--server", "https://other.example.test", "--enroll-file", file(t, withServer)).
			failedWith(t, "differ")
		if len(console.sent()) != before || agentState(t, home) != "" {
			t.Fatal("it enrolled anyway")
		}
	})

	// The token, and every request after it the agent key, would cross a
	// network in clear: refused before anything is read or sent.
	t.Run("refuses http to a host that is not loopback, on both paths", func(t *testing.T) {
		const lan = "http://user:pw-sentinel@192.0.2.1:8080"
		for _, args := range [][]string{
			{"--server", lan, "--enroll-file", file(t, tokenOnly)},
			{"--enroll-file", file(t, "F0_AGENT_SERVER=http://192.0.2.1:8080\nF0_AGENT_ENROLL_TOKEN="+sentinelToken+"\n")},
			{"--server", lan, "--enroll", sentinelToken},
		} {
			home := t.TempDir()
			before := len(console.sent())
			run := runBuiltAgent(t, bin, home, args...)
			run.failedWith(t, "https", "loopback")
			if len(console.sent()) != before {
				t.Fatalf("%q: it enrolled anyway", args)
			}
			if _, err := os.Lstat(filepath.Join(home, ".f0-deception")); err == nil {
				t.Fatalf("%q: a refused server still created the state directory", args)
			}
			assertNoToken(t, run.stderr)
			if strings.Contains(run.stderr, "pw-sentinel") || strings.Contains(run.stderr, "192.0.2.1") {
				t.Fatalf("%q: the refusal repeats the URL: %s", args, run.stderr)
			}
		}
	})

	t.Run("refuses a file without a server when --server is not given", func(t *testing.T) {
		runBuiltAgent(t, bin, t.TempDir(), "--enroll-file", file(t, tokenOnly)).failedWith(t, "--server")
	})

	t.Run("a malformed file names the line", func(t *testing.T) {
		home := t.TempDir()
		runBuiltAgent(t, bin, home, "--enroll-file", file(t, "F0_AGENT_SERVER="+srv.URL+"\nF0_AGENT_ENROLL_TOKEN=\""+sentinelToken+"\"\n")).
			failedWith(t, "line 2", "quote")
		if _, err := os.Lstat(filepath.Join(home, ".f0-deception")); err == nil {
			t.Fatal("a refused file still created the state directory")
		}
	})

	t.Run("a file others may read names the mode", func(t *testing.T) {
		runBuiltAgent(t, bin, t.TempDir(), "--enroll-file", writeEnrollFile(t, withServer, 0o644)).failedWith(t, "0644")
	})

	t.Run("an unreachable server says so", func(t *testing.T) {
		gone := httptest.NewServer(http.NotFoundHandler())
		gone.Close()
		run := runBuiltAgent(t, bin, t.TempDir(), "--enroll-file", file(t, "F0_AGENT_SERVER="+gone.URL+"\nF0_AGENT_ENROLL_TOKEN="+sentinelToken+"\n"))
		run.failedWith(t, "enrollment failed", "connection refused")
	})

	t.Run("a refused token says what the console said", func(t *testing.T) {
		console.answer(http.StatusUnauthorized, map[string]string{"message": "invalid or expired enrollment token"})
		home := t.TempDir()
		runBuiltAgent(t, bin, home, "--enroll-file", file(t, withServer)).failedWith(t, "401", "invalid or expired enrollment token")
		if agentState(t, home) != "" {
			t.Fatal("a refused enrolment saved state")
		}
	})

	t.Run("--enroll and --enroll-file together are refused", func(t *testing.T) {
		before := len(console.sent())
		runBuiltAgent(t, bin, t.TempDir(), "--server", srv.URL, "--enroll", "x", "--enroll-file", file(t, tokenOnly)).
			failedWith(t, "--enroll", "--enroll-file")
		if len(console.sent()) != before {
			t.Fatal("it enrolled anyway")
		}
	})

	t.Run("--install with a malformed file installs nothing", func(t *testing.T) {
		runBuiltAgent(t, bin, t.TempDir(), "--install", "--enroll-file", file(t, "F0_AGENT_ENROLL_TOKEN\n")).failedWith(t, "line 1")
	})

	// As --enroll does: an agent enrolled already enrols again, its state
	// replaced only when the console accepts; a refusal leaves it.
	t.Run("an enrolled agent enrols again, as with --enroll", func(t *testing.T) {
		home := t.TempDir()
		console.answer(http.StatusCreated, map[string]string{"agent_id": "agt_first", "agent_key": "k1"})
		if run := runBuiltAgent(t, bin, home, "--enroll-file", file(t, withServer)); run.code != 0 {
			t.Fatalf("first enrolment: %s", run.stderr)
		}
		first := agentState(t, home)

		console.answer(http.StatusConflict, map[string]string{"message": "this host name is enrolled already"})
		before := len(console.sent())
		fromFile := runBuiltAgent(t, bin, home, "--enroll-file", file(t, withServer))
		fromFile.failedWith(t, "Enrollment refused: this host name is enrolled already")
		fromFlag := runBuiltAgent(t, bin, home, "--server", srv.URL, "--enroll", sentinelToken)
		fromFlag.failedWith(t, "Enrollment refused: this host name is enrolled already")
		if got := len(console.sent()) - before; got != 2 {
			t.Fatalf("%d enrolment requests, want one each", got)
		}
		if agentState(t, home) != first {
			t.Fatal("a refused enrolment changed the state")
		}

		console.answer(http.StatusCreated, map[string]string{"agent_id": "agt_second", "agent_key": "k2"})
		if run := runBuiltAgent(t, bin, home, "--enroll-file", file(t, withServer)); run.code != 0 {
			t.Fatalf("second enrolment: %s", run.stderr)
		}
		if st := agentState(t, home); !strings.Contains(st, "agt_second") {
			t.Fatalf("state %q after enrolling again", st)
		}
	})
}
