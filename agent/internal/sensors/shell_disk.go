// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"strings"
)

// The host's programs: interpreters and shells run nothing, the disk is
// read-only where the user may write, and the package tools cannot take
// their lock.

func (e *shellEnv) python(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "--version" || a == "-V" {
			fmt.Fprintln(x.out, "Python 3.12.3")
			return 0
		}
	}
	return 0
}

func (e *shellEnv) perl(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "-v" || a == "--version" {
			fmt.Fprint(x.out, "\nThis is perl 5, version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi\n(with 51 registered patches, see perl -V for more detail)\n\n"+
				"Copyright 1987-2023, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
				"Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
			return 0
		}
	}
	return 0
}

// sh answers sh, dash and bash. -c's argument, or a script piped in, runs
// through the table as a child shell's would, one deep (nested); a script
// file that is not there is said as each shell says it, one that is runs
// nothing.
func (e *shellEnv) sh(name string, args []string, x *shellIO) int {
	command := false
	for _, a := range args {
		switch {
		case a == "--version" && name == "bash":
			fmt.Fprint(x.out, "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\nThis is free software; you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
			return 0
		case strings.HasPrefix(a, "-") && !command:
			command = strings.ContainsRune(a, 'c')
		case command:
			status, _ := e.nestedAs(name, a, x)
			return status
		default:
			if _, isDir, _ := e.dir(e.resolve(a)); isDir {
				return 0
			}
			if _, _, _, found, _ := e.file(e.resolve(a)); !found {
				if name == "bash" {
					fmt.Fprintf(x.err, "bash: %s: No such file or directory\n", a)
				} else {
					fmt.Fprintf(x.err, "%s: 0: cannot open %s: No such file\n", name, a)
				}
				return 127
			}
			return 0
		}
	}
	if command {
		if name == "bash" {
			fmt.Fprint(x.err, "bash: -c: option requires an argument\n")
		} else {
			fmt.Fprintf(x.err, "%s: 0: -c requires an argument\n", name)
		}
		return 2
	}
	if x.piped {
		// A script on standard input (a here-document, a pipe): each of
		// its commands is reported as the shell runs it.
		prev := e.scriptLines
		e.scriptLines = true
		defer func() { e.scriptLines = prev }()
		status, _ := e.nestedAs(name, string(x.stdin), &shellIO{in: x.in, out: x.out, err: x.err, emit: x.emit})
		return status
	}
	return 0
}

// nestedAs runs text as the child shell name would (nested).
func (e *shellEnv) nestedAs(name, text string, x *shellIO) (int, bool) {
	prev := e.nestName
	e.nestName = name
	defer func() { e.nestName = prev }()
	return e.nested(text, x.stdin, x.piped, x.out, x.err)
}

// --- the disk: read-only where the user may write ---

// exists reports whether p (resolved) is in the tree.
func (e *shellEnv) exists(p string) bool {
	if _, isDir, _ := e.dir(p); isDir {
		return true
	}
	_, _, _, found, denied := e.file(p)
	return found || denied
}

// owns reports whether the user owns p: root everything, others their
// home directory's files.
func (e *shellEnv) owns(p string) bool {
	return e.UID == 0 || p == e.Home || strings.HasPrefix(p, e.Home+"/")
}

func (e *shellEnv) chmod(tool, what string, args []string, x *shellIO) int {
	_, operands := shellOptions(args, "")
	if len(operands) < 2 {
		if len(operands) == 1 {
			fmt.Fprintf(x.err, "%s: missing operand after ‘%s’\nTry '%s --help' for more information.\n", tool, operands[0], tool)
		} else {
			fmt.Fprintf(x.err, "%s: missing operand\nTry '%s --help' for more information.\n", tool, tool)
		}
		return 1
	}
	for _, f := range operands[1:] {
		p := e.resolve(f)
		switch {
		case !e.exists(p):
			fmt.Fprintf(x.err, "%s: cannot access '%s': No such file or directory\n", tool, f)
		case e.owns(p) && (tool == "chmod" || e.UID == 0):
			fmt.Fprintf(x.err, "%s: changing %s of '%s': Read-only file system\n", tool, what, f)
		default:
			fmt.Fprintf(x.err, "%s: changing %s of '%s': Operation not permitted\n", tool, what, f)
		}
	}
	return 1
}

func (e *shellEnv) rm(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "")
	_, force := flags['f']
	_, rec1 := flags['r']
	_, rec2 := flags['R']
	recursive := rec1 || rec2
	for _, a := range args {
		if a == "--recursive" {
			recursive = true
		}
		if a == "--force" {
			force = true
		}
	}
	if len(operands) == 0 {
		if force {
			return 0
		}
		fmt.Fprint(x.err, "rm: missing operand\nTry 'rm --help' for more information.\n")
		return 1
	}
	status := 0
	for _, f := range operands {
		p := e.resolve(f)
		_, isDir, _ := e.dir(p)
		switch {
		case p == "/" && recursive:
			fmt.Fprint(x.err, "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
		case !e.exists(p):
			if force {
				continue
			}
			fmt.Fprintf(x.err, "rm: cannot remove '%s': No such file or directory\n", f)
		case isDir && !recursive:
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Is a directory\n", f)
		case e.mayWrite(p):
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Read-only file system\n", f)
		default:
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Permission denied\n", f)
		}
		status = 1
	}
	return status
}

func (e *shellEnv) mkdir(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "m")
	_, parents := flags['p']
	if len(operands) == 0 {
		fmt.Fprint(x.err, "mkdir: missing operand\nTry 'mkdir --help' for more information.\n")
		return 1
	}
	status := 0
	for _, f := range operands {
		p := e.resolve(f)
		if _, isDir, _ := e.dir(p); isDir && parents {
			continue
		}
		msg := "File exists"
		if !e.exists(p) {
			msg = e.cannotWrite(p, false)
			if msg == "No such file or directory" && parents {
				msg = "Read-only file system"
				if !e.mayWrite(p) {
					msg = "Permission denied"
				}
			}
		}
		fmt.Fprintf(x.err, "mkdir: cannot create directory ‘%s’: %s\n", f, msg)
		status = 1
	}
	return status
}

func (e *shellEnv) touch(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "dtr")
	if len(operands) == 0 {
		fmt.Fprint(x.err, "touch: missing file operand\nTry 'touch --help' for more information.\n")
		return 1
	}
	for _, f := range operands {
		p := e.resolve(f)
		if _, isDir, _ := e.dir(p); isDir {
			fmt.Fprintf(x.err, "touch: setting times of '%s': %s\n", f, map[bool]string{true: "Read-only file system", false: "Permission denied"}[e.mayWrite(p)])
			continue
		}
		fmt.Fprintf(x.err, "touch: cannot touch '%s': %s\n", f, e.cannotWrite(p, true))
	}
	return 1
}

// copyTargets answers cp's and mv's sources and where each would go, or
// says why there is no target.
func (e *shellEnv) copyTargets(tool string, operands []string, x *shellIO) (srcs, dsts []string, ok bool) {
	if len(operands) < 2 {
		if len(operands) == 1 {
			fmt.Fprintf(x.err, "%s: missing destination file operand after '%s'\nTry '%s --help' for more information.\n", tool, operands[0], tool)
		} else {
			fmt.Fprintf(x.err, "%s: missing file operand\nTry '%s --help' for more information.\n", tool, tool)
		}
		return nil, nil, false
	}
	target := operands[len(operands)-1]
	_, intoDir, _ := e.dir(e.resolve(target))
	if len(operands) > 2 && !intoDir {
		fmt.Fprintf(x.err, "%s: target '%s': Not a directory\n", tool, target)
		return nil, nil, false
	}
	for _, src := range operands[:len(operands)-1] {
		dst := target
		if intoDir {
			dst = strings.TrimSuffix(target, "/") + "/" + src[strings.LastIndexByte(src, '/')+1:]
		}
		srcs, dsts = append(srcs, src), append(dsts, dst)
	}
	return srcs, dsts, true
}

func (e *shellEnv) cp(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "St")
	_, r1 := flags['r']
	_, r2 := flags['R']
	_, archive := flags['a']
	srcs, dsts, ok := e.copyTargets("cp", operands, x)
	if !ok {
		return 1
	}
	for i, src := range srcs {
		p := e.resolve(src)
		_, isDir, _ := e.dir(p)
		_, _, _, found, denied := e.file(p)
		switch {
		case !isDir && !found && !denied:
			fmt.Fprintf(x.err, "cp: cannot stat '%s': No such file or directory\n", src)
		case denied:
			fmt.Fprintf(x.err, "cp: cannot open '%s' for reading: Permission denied\n", src)
		case isDir && !(r1 || r2 || archive):
			fmt.Fprintf(x.err, "cp: -r not specified; omitting directory '%s'\n", src)
		case isDir:
			fmt.Fprintf(x.err, "cp: cannot create directory '%s': %s\n", dsts[i], e.cannotWrite(e.resolve(dsts[i]), false))
		default:
			fmt.Fprintf(x.err, "cp: cannot create regular file '%s': %s\n", dsts[i], e.cannotWrite(e.resolve(dsts[i]), true))
		}
	}
	return 1
}

func (e *shellEnv) mv(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "St")
	srcs, dsts, ok := e.copyTargets("mv", operands, x)
	if !ok {
		return 1
	}
	for i, src := range srcs {
		p := e.resolve(src)
		if !e.exists(p) {
			fmt.Fprintf(x.err, "mv: cannot stat '%s': No such file or directory\n", src)
			continue
		}
		msg := "Read-only file system"
		if !e.mayWrite(p) || !e.mayWrite(e.resolve(dsts[i])) {
			msg = "Permission denied"
		}
		fmt.Fprintf(x.err, "mv: cannot move '%s' to '%s': %s\n", src, dsts[i], msg)
	}
	return 1
}

// --- packages and cron ---

// apt cannot take dpkg's or the lists' lock: a user may not, and root
// finds the disk read-only.
func (e *shellEnv) apt(tool string, args []string, x *shellIO) int {
	sub := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	errno := "13: Permission denied"
	if e.UID == 0 {
		errno = "30: Read-only file system"
	}
	warn := func() {
		if tool == "apt" && !e.PTY {
			fmt.Fprint(x.err, "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n")
		}
	}
	switch sub {
	case "install", "remove", "purge", "upgrade", "dist-upgrade", "full-upgrade", "autoremove", "reinstall":
		warn()
		fmt.Fprintf(x.err, "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (%s)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", errno)
		return 100
	case "update":
		warn()
		fmt.Fprint(x.out, "Reading package lists... Done\n")
		fmt.Fprintf(x.err, "E: Could not open lock file /var/lib/apt/lists/lock - open (%s)\nE: Unable to lock directory /var/lib/apt/lists/\n", errno)
		return 100
	}
	return 0
}

func (e *shellEnv) dpkg(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "-i" || a == "--install" || a == "-r" || a == "--remove" || a == "-P" || a == "--purge" {
			if e.UID != 0 {
				fmt.Fprint(x.err, "dpkg: error: requested operation requires superuser privilege\n")
				return 2
			}
			fmt.Fprint(x.err, "dpkg: error: unable to access the dpkg database directory /var/lib/dpkg: Read-only file system\n")
			return 2
		}
	}
	return 0
}

// crontab has no table to list or remove, and cannot install one.
func (e *shellEnv) crontab(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "u")
	user := e.User
	if u, ok := flags['u']; ok && u != "" {
		if e.UID != 0 && u != e.User {
			fmt.Fprintf(x.err, "must be privileged to use -u\n")
			return 1
		}
		user = u
	}
	_, list := flags['l']
	_, remove := flags['r']
	_, edit := flags['e']
	switch {
	case list || remove:
		fmt.Fprintf(x.err, "no crontab for %s\n", user)
		return 1
	case edit:
		fmt.Fprintf(x.err, "no crontab for %s - using an empty one\ncrontab: no changes made to crontab\n", user)
		return 0
	case len(operands) == 0 && !x.piped:
		return 0
	}
	suffix := make([]byte, 6)
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for i := range suffix {
		suffix[i] = letters[e.seedN(fmt.Sprintf("crontab/%d/%d", i, e.now().UnixNano()), len(letters))]
	}
	fmt.Fprintf(x.err, "/var/spool/cron/crontabs/tmp.%s: Read-only file system\n", suffix)
	return 1
}
