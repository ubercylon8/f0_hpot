// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"strings"
)

// The password tools: each reads what it is given as sudo -S does,
// reports it, and changes nothing.

// passwd asks for the current password (root: the new one twice), reports
// what it is given, and cannot change it.
func (e *shellEnv) passwd(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "")
	for _, a := range args {
		if a == "--stdin" {
			if pw, err := x.lines().ReadLine("", true); err == nil {
				e.reportPassword(x, pw)
			}
			fmt.Fprint(x.err, "passwd: unrecognized option '--stdin'\nUsage: passwd [options] [LOGIN]\n")
			return 2
		}
	}
	if len(operands) > 0 && operands[0] != e.User && e.UID != 0 {
		fmt.Fprintf(x.err, "passwd: You may not view or modify password information for %s.\n", operands[0])
		return 1
	}
	in := x.lines()
	prompt := func(p string) bool {
		fmt.Fprint(x.err, p)
		pw, err := in.ReadLine("", true)
		if err != nil {
			return false
		}
		e.reportPassword(x, pw)
		return true
	}
	user := e.User
	if len(operands) > 0 {
		user = operands[0]
	}
	if e.UID == 0 {
		fmt.Fprint(x.err, "New password: ")
		if pw, err := in.ReadLine("", true); err == nil {
			e.reportPassword(x, pw)
			// The same password again is the same capture: not reported twice.
			fmt.Fprint(x.err, "Retype new password: ")
			if again, err := in.ReadLine("", true); err == nil && again != pw {
				e.reportPassword(x, again)
			}
		}
	} else {
		fmt.Fprintf(x.out, "Changing password for %s.\n", user)
		if prompt("Current password: ") {
			e.wait(shellSudoDelay)
		}
	}
	fmt.Fprint(x.err, "passwd: Authentication token manipulation error\npasswd: password unchanged\n")
	return 10
}

// su asks for the password at a terminal and refuses it; root's su
// changes nothing.
func (e *shellEnv) su(args []string, x *shellIO) int {
	if e.UID == 0 {
		return 0
	}
	if !e.PTY {
		fmt.Fprint(x.err, "su: must be run from a terminal\n")
		return 1
	}
	fmt.Fprint(x.err, "Password: ")
	pw, err := x.in.ReadLine("", true)
	if err == nil {
		e.reportSecret(x, pw, false) // su reads the terminal, never a pipe
	}
	e.wait(shellSudoDelay)
	fmt.Fprint(x.err, "su: Authentication failure\n")
	return 1
}

// chpasswd reads user:password lines, reports each password, and changes
// none.
func (e *shellEnv) chpasswd(_ []string, x *shellIO) int {
	in := x.lines()
	n := 0
	for n < shellMaxSudoTries*3 {
		line, err := in.ReadLine("", true)
		if err != nil {
			break
		}
		n++
		user, pw, found := strings.Cut(line, ":")
		if !found {
			fmt.Fprintf(x.err, "chpasswd: line %d: missing new password\n", n)
			continue
		}
		e.reportPassword(x, pw)
		fmt.Fprintf(x.err, "chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed\n", user, n, user)
	}
	if n == 0 {
		return 0
	}
	return 1
}
