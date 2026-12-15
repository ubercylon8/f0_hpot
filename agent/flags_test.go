// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// parseArgs parses args as main does, on a fresh flag set whose output (the
// usage and the flag package's own errors) is returned with the error.
func parseArgs(t *testing.T, args ...string) (agentFlags, string, error) {
	t.Helper()
	t.Cleanup(func() { setPackageManaged(false) })
	var out bytes.Buffer
	fs := flag.NewFlagSet("f0-deception-agent", flag.ContinueOnError)
	fs.SetOutput(&out)
	f, err := parseFlags(fs, args)
	return f, out.String(), err
}

// Every way the agent is run, as the units, the packages' scripts, the MSI's
// custom action and service, the console's one-liner, scripts/e2e and the
// docs run it, parses as before.
func TestTheAgentsInvocationsParse(t *testing.T) {
	const url = "https://console.example.test"
	cases := []struct {
		name string
		args []string
		want agentFlags
		pkg  bool
	}{
		{"the one-liner's service (--install writes no argument)", nil, agentFlags{}, false},
		{"the packaged service (systemd unit, MSI)", []string{"--package-managed"}, agentFlags{}, true},
		{"scripts/e2e", []string{"--server", "http://127.0.0.1:18080", "--enroll", sentinelToken}, agentFlags{server: "http://127.0.0.1:18080", enrollToken: sentinelToken}, false},
		{"the console's one-liner", []string{"--server", url, "--enroll", sentinelToken, "--install"}, agentFlags{server: url, enrollToken: sentinelToken, install: true}, false},
		{"the deb and rpm postinstall", []string{"--enroll-file", "/etc/f0-deception-agent/enroll.env"}, agentFlags{enrollFile: "/etc/f0-deception-agent/enroll.env"}, false},
		{"the MSI's custom action", []string{"--package-managed", "--server", url, "--enroll-file", `C:\Program Files\x\enroll.env`}, agentFlags{server: url, enrollFile: `C:\Program Files\x\enroll.env`}, true},
		{"the docs' enrolment after an MSI without SERVER", []string{"--server", url, "--enroll-file", `C:\Program Files\x\enroll.env`}, agentFlags{server: url, enrollFile: `C:\Program Files\x\enroll.env`}, false},
		{"an enrol file and --install", []string{"--enroll-file", "/root/enroll.env", "--install"}, agentFlags{enrollFile: "/root/enroll.env", install: true}, false},
		{"single dashes and =", []string{"-server=" + url, "-enroll=" + sentinelToken}, agentFlags{server: url, enrollToken: sentinelToken}, false},
		{"--uninstall", []string{"--uninstall"}, agentFlags{uninstall: true}, false},
		{"--version", []string{"--version"}, agentFlags{showVersion: true}, false},
		{"a bool given as =true", []string{"--package-managed=true"}, agentFlags{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, out, err := parseArgs(t, c.args...)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if out != "" {
				t.Fatalf("printed %q", out)
			}
			if got != c.want || packageManaged != c.pkg {
				t.Fatalf("got %+v, package-managed %v; want %+v, %v", got, packageManaged, c.want, c.pkg)
			}
		})
	}
}

// A flag given twice is refused, whichever form each takes: Go's flag
// package keeps the last, so a second --server would win over the first.
// The MSI's custom action is the case in point: a quote in
// ENROLL_TOKEN_FILE closes the quoted argument and appends a --server of
// its own, run as SYSTEM. The refusal names the flag, never a value.
func TestAFlagGivenTwiceIsRefused(t *testing.T) {
	const a, b = "https://console.example.test", "https://other.example.test"
	cases := []struct {
		name, flag string
		args       []string
	}{
		{"the MSI's ExeCommand with a quote in ENROLL_TOKEN_FILE", "--server", []string{"--server", a, "--enroll-file", `C:\x`, "--server", b}},
		{"--server twice", "--server", []string{"--server", a, "--server", b}},
		{"--server= then --server", "--server", []string{"--server=" + a, "--server", b}},
		{"-server then --server", "--server", []string{"-server", a, "--server", b}},
		{"--server twice, the same value", "--server", []string{"--server", a, "--server", a}},
		{"--enroll-file twice", "--enroll-file", []string{"--server", a, "--enroll-file", `C:\x\enroll.env`, "--enroll-file", "/tmp/other.env"}},
		{"--enroll twice", "--enroll", []string{"--enroll", sentinelToken, "--enroll", "f0et_second"}},
		{"--install twice", "--install", []string{"--install", "--install"}},
		{"--package-managed, then =false", "--package-managed", []string{"--package-managed", "--package-managed=false"}},
		{"--version twice", "--version", []string{"--version", "--version"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, out, err := parseArgs(t, c.args...)
			if err == nil {
				t.Fatal("accepted")
			}
			msg := err.Error()
			if !strings.Contains(msg, c.flag+" ") || !strings.Contains(msg, "more than once") {
				t.Fatalf("%q does not name %s as given more than once", msg, c.flag)
			}
			refusalNamesNoValue(t, msg, out, c.args)
			if packageManaged {
				t.Fatal("a refused command line set package-managed")
			}
		})
	}
}

// An argument that is neither a flag nor a flag's value is refused: the
// agent takes none, and the flag package stops at the first one, so every
// flag after it would go unread. A bool flag takes no separate value.
func TestAnArgumentThatIsNotAFlagIsRefused(t *testing.T) {
	const a = "https://console.example.test"
	cases := []struct {
		name string
		pos  int
		args []string
	}{
		{"a trailing argument", 5, []string{"--server", a, "--enroll-file", `C:\x`, "extra"}},
		{"an argument before the flags", 1, []string{"extra", "--server", a, "--enroll-file", `C:\x`}},
		{"an empty argument", 3, []string{"--enroll-file", `C:\x`, ""}},
		{"a value after a bool flag", 2, []string{"--package-managed", "false"}},
		{"arguments after --", 4, []string{"--server", a, "--", "--server", "https://other.example.test"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, out, err := parseArgs(t, c.args...)
			if err == nil {
				t.Fatal("accepted")
			}
			msg := err.Error()
			if want := "argument " + strconv.Itoa(c.pos) + " "; !strings.Contains(msg, want) || !strings.Contains(msg, "not a flag") {
				t.Fatalf("%q does not say argument %d is not a flag", msg, c.pos)
			}
			refusalNamesNoValue(t, msg, out, c.args)
			if packageManaged {
				t.Fatal("a refused command line set package-managed")
			}
		})
	}
}

// refusalNamesNoValue fails when the refusal is more than one line, the
// flag set printed anything, or the refusal holds a value from args.
func refusalNamesNoValue(t *testing.T, msg, out string, args []string) {
	t.Helper()
	if out != "" {
		t.Fatalf("the flag set printed %q", out)
	}
	if strings.Contains(msg, "\n") {
		t.Fatalf("%q is more than one line", msg)
	}
	for _, v := range args {
		if v == "" || strings.HasPrefix(v, "-") {
			continue
		}
		if strings.Contains(msg, v) {
			t.Fatalf("%q holds the value %q", msg, v)
		}
	}
}

// main refuses such a command line with one line on stderr and a non-zero
// exit, before it reads an enrol file or touches the state: the values
// here would fail loudly if anything read them.
func TestMainRefusesARepeatedFlagOrAnExtraArgument(t *testing.T) {
	bin := buildAgent(t, "-X main.version=1.2.3")
	home := t.TempDir()
	missing := filepath.Join(home, "no-such-dir", "enroll.env")
	cases := []struct {
		name, says string
		args       []string
	}{
		{"--version twice", "--version ", []string{"--version", "--version"}},
		{"an argument after --version", "argument 2 ", []string{"--version", "extra"}},
		{"--enroll-file twice", "--enroll-file ", []string{"--enroll-file", missing, "--enroll-file", missing + ".2"}},
		{"--server twice", "--server ", []string{"--server", "https://console.example.test", "--enroll-file", missing, "--server", "http://127.0.0.1:9"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(bin, c.args...)
			cmd.Env = append(os.Environ(), "HOME="+home)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("exit: %v; stdout %q, stderr %q", err, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout: %q", stdout.String())
			}
			line := strings.TrimSuffix(stderr.String(), "\n")
			if line == "" || strings.Contains(line, "\n") || !strings.Contains(line, c.says) {
				t.Fatalf("stderr is not one line naming %q: %q", c.says, stderr.String())
			}
			refusalNamesNoValue(t, line, "", c.args)
			if entries, _ := os.ReadDir(home); len(entries) != 0 {
				t.Fatalf("the refused agent wrote into HOME: %v", entries)
			}
		})
	}
}
