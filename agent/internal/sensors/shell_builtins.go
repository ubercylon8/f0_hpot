// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// bash's builtins, as the shell answers them: from their own arguments and
// the session's bounded state (its directory, at most shellMaxVars
// variables and aliases of shellMaxVarLen bytes, its history). Nothing is
// written anywhere else.

const (
	shellMaxVars   = 32  // variables (and aliases) a session may set
	shellMaxVarLen = 256 // bytes of one variable's value
)

// shellBuiltin are the commands bash runs itself, in no process of its own.
var shellBuiltin = map[string]bool{
	"cd": true, "pwd": true, "history": true, "exit": true, "logout": true, "echo": true, "printf": true,
	"export": true, "unset": true, "true": true, "false": true, ":": true, "alias": true, "unalias": true,
	"ulimit": true, "set": true, "type": true, "command": true, "umask": true, "hash": true, "source": true,
	".": true, "eval": true, "read": true, "test": true, "[": true, "kill": true, "declare": true,
	"typeset": true, "local": true, "readonly": true, "shopt": true, "wait": true, "jobs": true,
	"builtin": true, "enable": true, "times": true, "trap": true, "disown": true, "bg": true, "fg": true,
}

// lookupVar answers a variable's value and whether it is set: one set in
// the session, or one bash or the login gives every session.
func (e *shellEnv) lookupVar(name string) (string, bool) {
	if v, ok := e.vars[name]; ok {
		return v.value, v.set
	}
	interactive := e.interactive()
	switch name {
	case "HOME":
		return e.Home, true
	case "USER", "LOGNAME":
		return e.User, true
	case "PATH":
		return shellPath, true
	case "SHELL":
		return "/bin/bash", true
	case "PWD":
		return e.Cwd, true
	case "OLDPWD":
		return e.oldPWD, e.oldPWD != ""
	case "HOSTNAME":
		return e.Host, true
	case "UID", "EUID":
		return strconv.Itoa(e.UID), true
	case "BASH":
		return "/usr/bin/bash", true
	case "BASH_VERSION":
		return "5.2.21(1)-release", true
	case "LANG":
		return "en_US.UTF-8", true
	case "SHLVL":
		return "1", true
	case "IFS":
		return " \t\n", true
	case "TERM":
		return e.Term, e.PTY
	case "SSH_CLIENT":
		return e.sshClient(), true
	case "SSH_CONNECTION":
		return e.sshConnection(), true
	case "SSH_TTY":
		return "/dev/pts/0", e.PTY
	case "HISTFILE":
		return e.Home + "/.bash_history", interactive
	case "HISTSIZE":
		return "1000", interactive
	case "HISTFILESIZE":
		return "2000", interactive
	case "PS1":
		return `\[\e]0;\u@\h: \w\a\]${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ `, interactive
	case "?":
		return strconv.Itoa(e.status), true
	case "$":
		return strconv.Itoa(e.pid.bash), true
	case "0":
		if interactive {
			return "-bash", true
		}
		return "bash", true
	case "#":
		return "0", true
	case "-":
		if interactive {
			return "himBHs", true
		}
		return "hB", true
	}
	return "", false
}

// sshClient and sshConnection are what sshd puts in SSH_CLIENT and
// SSH_CONNECTION: the client's address and port, and the server's.
func (e *shellEnv) sshClient() string {
	return fmt.Sprintf("%s %d %d", e.RemoteIP, e.RemotePort, e.LocalPort)
}

func (e *shellEnv) sshConnection() string {
	return fmt.Sprintf("%s %d %s %d", e.RemoteIP, e.RemotePort, e.hostAddr(), e.LocalPort)
}

// setVar sets a variable in the session, its value cut at shellMaxVarLen
// bytes. Past shellMaxVars names a new one is not kept.
func (e *shellEnv) setVar(name, value string, export bool) {
	e.keepVar(name, shellVar{value: truncateUTF8(value, shellMaxVarLen), set: true, exported: export})
}

// unsetVar unsets a variable for the session.
func (e *shellEnv) unsetVar(name string) {
	e.keepVar(name, shellVar{})
}

func (e *shellEnv) keepVar(name string, v shellVar) {
	if old, ok := e.vars[name]; ok {
		v.exported = v.exported || old.exported && v.set
		e.vars[name] = v
		return
	}
	if len(e.vars) >= shellMaxVars {
		return
	}
	if e.vars == nil {
		e.vars = map[string]shellVar{}
	}
	e.vars[name] = v
	e.varNames = append(e.varNames, name)
}

// aliasTable is the session's aliases: Ubuntu's .bashrc's in an
// interactive shell, and those set in the session.
func (e *shellEnv) aliasTable() map[string]string {
	if e.aliases == nil && !e.interactive() {
		// bash -c reads no .bashrc: no aliases until one is set (and
		// none is expanded).
		e.aliases = map[string]string{}
	}
	if e.aliases == nil {
		e.aliases = map[string]string{
			"egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto", "grep": "grep --color=auto",
			"l": "ls -CF", "la": "ls -A", "ll": "ls -alF", "ls": "ls --color=auto",
		}
		if e.UID != 0 {
			e.aliases["alert"] = `notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"`
		}
	}
	return e.aliases
}

// shellQuoteAlias is value as alias prints it, in single quotes.
func shellQuoteAlias(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"cd":       (*shellEnv).cd,
		"pwd":      func(e *shellEnv, _ []string, x *shellIO) int { fmt.Fprintln(x.out, e.Cwd); return 0 },
		"history":  (*shellEnv).history,
		"exit":     (*shellEnv).exit,
		"logout":   (*shellEnv).exit,
		"echo":     (*shellEnv).echo,
		"printf":   (*shellEnv).printf,
		"export":   (*shellEnv).export,
		"unset":    (*shellEnv).unset,
		"true":     func(*shellEnv, []string, *shellIO) int { return 0 },
		":":        func(*shellEnv, []string, *shellIO) int { return 0 },
		"false":    func(*shellEnv, []string, *shellIO) int { return 1 },
		"alias":    (*shellEnv).alias,
		"unalias":  (*shellEnv).unalias,
		"ulimit":   (*shellEnv).ulimit,
		"type":     (*shellEnv).typeOf,
		"command":  (*shellEnv).commandV,
		"which":    (*shellEnv).which,
		"umask":    (*shellEnv).umask,
		"test":     (*shellEnv).test,
		"[":        (*shellEnv).test,
		"kill":     (*shellEnv).kill,
		"set":      silentBuiltin,
		"hash":     silentBuiltin,
		"source":   silentBuiltin,
		".":        silentBuiltin,
		"eval":     silentBuiltin,
		"declare":  silentBuiltin,
		"typeset":  silentBuiltin,
		"local":    silentBuiltin,
		"readonly": silentBuiltin,
		"shopt":    silentBuiltin,
		"wait":     silentBuiltin,
		"jobs":     silentBuiltin,
		"builtin":  silentBuiltin,
		"enable":   silentBuiltin,
		"trap":     silentBuiltin,
		"disown":   silentBuiltin,
		"read":     func(*shellEnv, []string, *shellIO) int { return 1 },
		"times": func(_ *shellEnv, _ []string, x *shellIO) int {
			fmt.Fprint(x.out, "0m0.012s 0m0.004s\n0m0.000s 0m0.000s\n")
			return 0
		},
		"bg": func(e *shellEnv, _ []string, x *shellIO) int { return e.noJob("bg", x) },
		"fg": func(e *shellEnv, _ []string, x *shellIO) int { return e.noJob("fg", x) },
	} {
		shellCommandTable[name] = f
	}
}

// silentBuiltin answers a builtin that prints nothing here.
func silentBuiltin(*shellEnv, []string, *shellIO) int { return 0 }

func (e *shellEnv) noJob(name string, x *shellIO) int {
	fmt.Fprintf(x.err, "%s%s: current: no such job\n", e.errPrefix(), name)
	return 1
}

func (e *shellEnv) cd(args []string, x *shellIO) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) > 1 {
		fmt.Fprintf(x.err, "%scd: too many arguments\n", e.errPrefix())
		return 1
	}
	target, show := "", false
	switch {
	case len(args) == 0:
		home, ok := e.lookupVar("HOME")
		if !ok {
			fmt.Fprintf(x.err, "%scd: HOME not set\n", e.errPrefix())
			return 1
		}
		target = home
	case args[0] == "-":
		if e.oldPWD == "" {
			fmt.Fprintf(x.err, "%scd: OLDPWD not set\n", e.errPrefix())
			return 1
		}
		target, show = e.oldPWD, true
	default:
		target = args[0]
	}
	logical := target
	if !strings.HasPrefix(logical, "/") {
		logical = e.Cwd + "/" + logical
	}
	logical = shellCleanPath(logical)
	p := e.resolve(target)
	_, isDir, allowed := e.dir(p)
	switch {
	case isDir && !allowed:
		fmt.Fprintf(x.err, "%scd: %s: Permission denied\n", e.errPrefix(), target)
		return 1
	case isDir:
		e.oldPWD, e.Cwd = e.Cwd, logical
		if show {
			fmt.Fprintln(x.out, e.Cwd)
		}
		return 0
	}
	reason := "No such file or directory"
	if _, _, _, found, denied := e.file(p); found {
		reason = "Not a directory"
	} else if denied {
		reason = "Permission denied"
	}
	fmt.Fprintf(x.err, "%scd: %s: %s\n", e.errPrefix(), target, reason)
	return 1
}

func (e *shellEnv) history(args []string, x *shellIO) int {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'c') {
			e.historyBase += len(e.History)
			e.History = e.History[:0]
			return 0
		}
	}
	for i, line := range e.History {
		fmt.Fprintf(x.out, "%5d  %s\n", e.historyBase+i+1, line)
	}
	return 0
}

// exit ends the session with status n mod 256 (the last status when none
// is given); a word that is not a number is refused with status 2.
func (e *shellEnv) exit(args []string, x *shellIO) int {
	status := e.status
	if e.interactive() && e.depth == 0 && len(e.pipeline) < 2 {
		fmt.Fprint(x.out, "logout\n")
	}
	if len(args) > 0 {
		n, err := strconv.ParseInt(strings.TrimSpace(args[0]), 10, 64)
		if err != nil {
			fmt.Fprintf(x.err, "%sexit: %s: numeric argument required\n", e.errPrefix(), args[0])
			status = 2
		} else if m := n & 0xff; m >= 0 && m <= 255 {
			// n mod 256, as bash does; the bounds are stated for the
			// reader and for static analysis.
			status = int(m)
		}
	}
	e.exitReq, e.exitStatus = true, status
	return status
}

// echo prints its arguments; -n leaves out the newline, -e reads \x6F,
// \101, \0101, \n, \t, \\, \c and their like. At most shellMaxLine bytes
// are printed.
func (e *shellEnv) echo(args []string, x *shellIO) int {
	newline, escapes := true, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0][1:], "neE") == "" {
		for _, c := range args[0][1:] {
			switch c {
			case 'n':
				newline = false
			case 'e':
				escapes = true
			case 'E':
				escapes = false
			}
		}
		args = args[1:]
	}
	var b []byte
	for i, a := range args {
		if i > 0 {
			b = append(b, ' ')
		}
		if !escapes {
			b = append(b, a...)
			continue
		}
		out, stop := shellEscapes(a, true)
		b = append(b, out...)
		if stop {
			newline = false
			break
		}
		if len(b) > shellMaxLine {
			break
		}
	}
	if newline {
		b = append(b, '\n')
	}
	_, _ = x.out.Write(b[:min(len(b), shellMaxLine)])
	return 0
}

// shellEscapes reads the backslash escapes of s as echo -e (echo set) or
// printf's format reads them, and reports a \c (echo: stop printing).
func shellEscapes(s string, echo bool) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 == len(s) {
			out = append(out, c)
			continue
		}
		i++
		switch d := s[i]; d {
		case 'a':
			out = append(out, 7)
		case 'b':
			out = append(out, 8)
		case 'e', 'E':
			out = append(out, 27)
		case 'f':
			out = append(out, 12)
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, 11)
		case '\\':
			out = append(out, '\\')
		case 'c':
			if echo {
				return out, true
			}
			out = append(out, '\\', 'c')
		case 'x':
			v, n := 0, 0
			for n < 2 && i+1 < len(s) && shellHex(s[i+1]) >= 0 {
				v = v*16 + shellHex(s[i+1])
				i++
				n++
			}
			if n == 0 {
				out = append(out, '\\', 'x')
			} else {
				out = append(out, byte(v))
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			digits := 2
			if echo && d == '0' {
				digits = 3
			}
			v := int(d - '0')
			for ; digits > 0 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7'; digits-- {
				v = v*8 + int(s[i+1]-'0')
				i++
			}
			out = append(out, byte(v))
		default:
			out = append(out, '\\', d)
		}
	}
	return out, false
}

func shellHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// printf prints its format with %s, %d and %% filled from its arguments,
// the format used again while arguments remain; any other directive is
// printed as written. At most shellMaxLine bytes are printed.
func (e *shellEnv) printf(args []string, x *shellIO) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintf(x.err, "%sprintf: usage: printf [-v var] format [arguments]\n", e.errPrefix())
		return 2
	}
	format, rest := args[0], args[1:]
	var out []byte
	status := 0
	for {
		used := false
		for i := 0; i < len(format) && len(out) <= shellMaxLine; i++ {
			c := format[i]
			switch {
			case c == '\\':
				// The escape's extent: \xHH, \NNN, or one character.
				j := min(i+2, len(format))
				if j == i+2 && format[i+1] == 'x' {
					for j < len(format) && j < i+4 && shellHex(format[j]) >= 0 {
						j++
					}
				} else if j == i+2 && format[i+1] >= '0' && format[i+1] <= '7' {
					for j < len(format) && j < i+4 && format[j] >= '0' && format[j] <= '7' {
						j++
					}
				}
				b, _ := shellEscapes(format[i:j], false)
				out = append(out, b...)
				i = j - 1
			case c == '%' && i+1 < len(format) && format[i+1] == '%':
				out = append(out, '%')
				i++
			case c == '%' && i+1 < len(format) && (format[i+1] == 's' || format[i+1] == 'd'):
				arg := ""
				if len(rest) > 0 {
					arg, rest, used = rest[0], rest[1:], true
				}
				if format[i+1] == 's' {
					out = append(out, arg...)
				} else {
					n, err := strconv.ParseInt(strings.TrimSpace(arg), 0, 64)
					if err != nil && arg != "" {
						fmt.Fprintf(x.err, "%sprintf: %s: invalid number\n", e.errPrefix(), arg)
						status = 1
					}
					out = strconv.AppendInt(out, n, 10)
				}
				i++
			default:
				out = append(out, c)
			}
		}
		if !used || len(rest) == 0 || len(out) > shellMaxLine {
			break
		}
	}
	_, _ = x.out.Write(out[:min(len(out), shellMaxLine)])
	return status
}

// export sets and exports variables; with none it lists the exported ones.
func (e *shellEnv) export(args []string, x *shellIO) int {
	if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	if len(args) == 0 {
		env := e.environ()
		sort.Strings(env)
		for _, kv := range env {
			name, value, _ := strings.Cut(kv, "=")
			fmt.Fprintf(x.out, "declare -x %s=%q\n", name, value)
		}
		return 0
	}
	status := 0
	for _, a := range args {
		name, value, hasValue := strings.Cut(a, "=")
		if !shellName(name) {
			fmt.Fprintf(x.err, "%sexport: `%s': not a valid identifier\n", e.errPrefix(), a)
			status = 1
			continue
		}
		if !hasValue {
			v, set := e.lookupVar(name)
			if !set {
				continue
			}
			value = v
		}
		e.setVar(name, value, true)
	}
	return status
}

func (e *shellEnv) unset(args []string, _ *shellIO) int {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && shellName(a) {
			e.unsetVar(a)
		}
	}
	return 0
}

// alias prints the aliases (of an interactive shell: none otherwise) or
// sets them.
func (e *shellEnv) alias(args []string, x *shellIO) int {
	table := e.aliasTable()
	if len(args) > 0 && args[0] == "-p" {
		args = args[1:]
	}
	if len(args) == 0 {
		names := make([]string, 0, len(table))
		for name := range table {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(x.out, "alias %s=%s\n", name, shellQuoteAlias(table[name]))
		}
		return 0
	}
	status := 0
	for _, a := range args {
		name, value, set := strings.Cut(a, "=")
		if set {
			if len(table) < shellMaxVars || table[name] != "" {
				table[name] = truncateUTF8(value, shellMaxVarLen)
			}
			continue
		}
		if v, ok := table[name]; ok {
			fmt.Fprintf(x.out, "alias %s=%s\n", name, shellQuoteAlias(v))
			continue
		}
		fmt.Fprintf(x.err, "%salias: %s: not found\n", e.errPrefix(), name)
		status = 1
	}
	return status
}

func (e *shellEnv) unalias(args []string, x *shellIO) int {
	table := e.aliasTable()
	status := 0
	for _, a := range args {
		if a == "-a" {
			for k := range table {
				delete(table, k)
			}
			continue
		}
		if _, ok := table[a]; !ok {
			fmt.Fprintf(x.err, "%sunalias: %s: not found\n", e.errPrefix(), a)
			status = 1
			continue
		}
		delete(table, a)
	}
	return status
}

// ulimit answers the limits a login on the persona's machine has.
func (e *shellEnv) ulimit(args []string, x *shellIO) int {
	m := e.machine()
	procs := strconv.Itoa(m.memKB / 256)
	limits := []struct{ text, flag, value string }{
		{"real-time non-blocking time  (microseconds, -R)", "R", "unlimited"},
		{"core file size              (blocks, -c)", "c", "0"},
		{"data seg size               (kbytes, -d)", "d", "unlimited"},
		{"scheduling priority                 (-e)", "e", "0"},
		{"file size                   (blocks, -f)", "f", "unlimited"},
		{"pending signals                     (-i)", "i", procs},
		{"max locked memory           (kbytes, -l)", "l", strconv.Itoa(m.memKB / 8)},
		{"max memory size             (kbytes, -m)", "m", "unlimited"},
		{"open files                          (-n)", "n", "1024"},
		{"pipe size                (512 bytes, -p)", "p", "8"},
		{"POSIX message queues         (bytes, -q)", "q", "819200"},
		{"real-time priority                  (-r)", "r", "0"},
		{"stack size                  (kbytes, -s)", "s", "8192"},
		{"cpu time                   (seconds, -t)", "t", "unlimited"},
		{"max user processes                  (-u)", "u", procs},
		{"virtual memory              (kbytes, -v)", "v", "unlimited"},
		{"file locks                          (-x)", "x", "unlimited"},
	}
	flag := "f"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return 0 // setting a limit: accepted, and changes nothing seen
		}
		for _, c := range a[1:] {
			if c == 'a' {
				for _, l := range limits {
					fmt.Fprintf(x.out, "%s %s\n", l.text, l.value)
				}
				return 0
			}
			if c != 'H' && c != 'S' {
				flag = string(c)
			}
		}
	}
	for _, l := range limits {
		if l.flag == flag {
			fmt.Fprintln(x.out, l.value)
			return 0
		}
	}
	fmt.Fprintf(x.err, "%sulimit: -%s: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]\n", e.errPrefix(), flag)
	return 2
}

func (e *shellEnv) umask(args []string, x *shellIO) int {
	if len(args) == 0 {
		if e.UID == 0 {
			fmt.Fprintln(x.out, "0022")
		} else {
			fmt.Fprintln(x.out, "0002")
		}
	}
	return 0
}

// shellCommandAt answers the command a path names, when it is where the
// table's command lives.
func shellCommandAt(p string) (string, bool) {
	dir, name := p[:strings.LastIndexByte(p, '/')], p[strings.LastIndexByte(p, '/')+1:]
	where, ok := shellCommandDir[name]
	if !ok || shellCommandTable[name] == nil {
		return "", false
	}
	for _, d := range []string{where, strings.TrimPrefix(where, "/usr")} {
		if dir == d {
			return name, true
		}
	}
	return "", false
}

// commandPath answers where name is found on the PATH: an alias (an
// interactive shell's), a builtin, or a file.
func (e *shellEnv) commandPath(name string) (kind, where string) {
	if v, ok := e.aliasTable()[name]; ok {
		return "alias", v
	}
	if shellBuiltin[name] {
		return "builtin", name
	}
	switch name {
	case "if", "then", "else", "elif", "fi", "case", "esac", "for", "while", "until", "do", "done", "in", "function", "select", "time", "{", "}", "!", "[[", "]]":
		return "keyword", name
	}
	if dir, ok := shellCommandDir[name]; ok {
		return "file", dir + "/" + name
	}
	return "", ""
}

func (e *shellEnv) typeOf(args []string, x *shellIO) int {
	terse, pathOnly := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		terse = terse || strings.ContainsRune(args[0], 't')
		pathOnly = pathOnly || strings.ContainsAny(args[0], "pP")
		args = args[1:]
	}
	status := 0
	for _, name := range args {
		kind, where := e.commandPath(name)
		switch {
		case kind == "":
			if !terse && !pathOnly {
				fmt.Fprintf(x.err, "%stype: %s: not found\n", e.errPrefix(), name)
			}
			status = 1
		case terse:
			fmt.Fprintln(x.out, kind)
		case pathOnly:
			if kind == "file" {
				fmt.Fprintln(x.out, where)
			}
		case kind == "alias":
			fmt.Fprintf(x.out, "%s is aliased to `%s'\n", name, where)
		case kind == "builtin":
			fmt.Fprintf(x.out, "%s is a shell builtin\n", name)
		case kind == "keyword":
			fmt.Fprintf(x.out, "%s is a shell keyword\n", name)
		default:
			fmt.Fprintf(x.out, "%s is %s\n", name, where)
		}
	}
	return status
}

// commandV answers command -v and -V; command NAME runs NAME, past its
// aliases.
func (e *shellEnv) commandV(args []string, x *shellIO) int {
	if len(args) == 0 {
		return 0
	}
	if args[0] != "-v" && args[0] != "-V" {
		if args[0] == "-p" {
			args = args[1:]
		}
		if len(args) == 0 {
			return 0
		}
		return e.runArgv(args, x)
	}
	verbose := args[0] == "-V"
	status := 0
	for _, name := range args[1:] {
		kind, where := e.commandPath(name)
		switch {
		case kind == "":
			if verbose {
				fmt.Fprintf(x.err, "%scommand: %s: not found\n", e.errPrefix(), name)
			}
			status = 1
		case verbose:
			return e.typeOf([]string{name}, x)
		case kind == "alias":
			fmt.Fprintf(x.out, "alias %s=%s\n", name, shellQuoteAlias(where))
		default:
			fmt.Fprintln(x.out, where)
		}
	}
	return status
}

// which is debianutils' which: the files on the PATH, nothing for the
// rest.
func (e *shellEnv) which(args []string, x *shellIO) int {
	status := 0
	for _, name := range args {
		if strings.HasPrefix(name, "-") {
			continue
		}
		if dir, ok := shellCommandDir[name]; ok {
			fmt.Fprintln(x.out, dir+"/"+name)
			continue
		}
		status = 1
	}
	return status
}

// test answers the common tests: of files in the tree, of strings, and of
// numbers.
func (e *shellEnv) test(args []string, x *shellIO) int {
	if len(args) > 0 && args[len(args)-1] == "]" {
		args = args[:len(args)-1]
	}
	not := false
	if len(args) > 0 && args[0] == "!" {
		not, args = true, args[1:]
	}
	result := func(ok bool) int {
		if ok != not {
			return 0
		}
		return 1
	}
	switch len(args) {
	case 0:
		return result(false)
	case 1:
		return result(args[0] != "")
	case 2:
		p := e.resolve(args[1])
		_, isDir, _ := e.dir(p)
		data, _, _, found, _ := e.file(p)
		switch args[0] {
		case "-z":
			return result(args[1] == "")
		case "-n":
			return result(args[1] != "")
		case "-e", "-a":
			return result(isDir || found)
		case "-d":
			return result(isDir)
		case "-f", "-r":
			return result(found && !isDir)
		case "-s":
			return result(found && len(data) > 0)
		case "-w":
			return result(false)
		case "-x":
			return result(isDir)
		}
	case 3:
		a, op, b := args[0], args[1], args[2]
		an, errA := strconv.Atoi(a)
		bn, errB := strconv.Atoi(b)
		numeric := errA == nil && errB == nil
		switch op {
		case "=", "==":
			return result(a == b)
		case "!=":
			return result(a != b)
		case "-eq":
			return result(numeric && an == bn)
		case "-ne":
			return result(numeric && an != bn)
		case "-lt":
			return result(numeric && an < bn)
		case "-le":
			return result(numeric && an <= bn)
		case "-gt":
			return result(numeric && an > bn)
		case "-ge":
			return result(numeric && an >= bn)
		}
	}
	return 2
}

// kill refuses what may not be signalled: another user's processes, or
// processes that are not there. The session's own are left running.
func (e *shellEnv) kill(args []string, x *shellIO) int {
	procs := e.procs("")
	status := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		pid, err := strconv.Atoi(a)
		if err != nil {
			fmt.Fprintf(x.err, "%skill: %s: arguments must be process or job IDs\n", e.errPrefix(), a)
			status = 1
			continue
		}
		owner := ""
		for _, p := range procs {
			if p.pid == pid {
				owner = p.user
			}
		}
		switch {
		case owner == "":
			fmt.Fprintf(x.err, "%skill: (%d) - No such process\n", e.errPrefix(), pid)
			status = 1
		case owner != e.User && e.UID != 0:
			fmt.Fprintf(x.err, "%skill: (%d) - Operation not permitted\n", e.errPrefix(), pid)
			status = 1
		}
	}
	return status
}
