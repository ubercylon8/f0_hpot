// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Running a command as bash would, with nothing run: pipelines pass what a
// command printed to the next through a bounded buffer in memory, groups
// run their lists, redirects choose a stream or are refused, and every
// command is answered by the table (shellCommandTable) or not found.

const (
	shellMaxStages = 16       // commands of one pipeline
	shellMaxDepth  = 4        // groups within groups
	shellMaxPipe   = 64 << 10 // bytes passed from one command to the next
)

// shellNetDelay is how long a name takes not to resolve; a refused
// connection takes a twentieth of it. Tests shorten it.
var shellNetDelay = 2 * time.Second

// shellIO is where a command reads and writes.
type shellIO struct {
	in    *lineReader // the session's input: sudo, passwd and su read passwords from it
	stdin []byte      // the pipe's or a redirect's input, when piped
	piped bool
	out   io.Writer
	err   io.Writer
	emit  func(shellEvent)
}

// lines answers where a command reads password lines: the pipe's input
// when there is one, else the session's.
func (x *shellIO) lines() shellLineSource {
	if x.piped {
		return &shellPipeLines{data: x.stdin}
	}
	return x.in
}

// shellLineSource reads lines: the session's input, or a pipe's.
type shellLineSource interface {
	ReadLine(prompt string, noEcho bool) (string, error)
}

// shellPipeLines reads the lines of a pipe's input.
type shellPipeLines struct{ data []byte }

func (p *shellPipeLines) ReadLine(string, bool) (string, error) {
	if len(p.data) == 0 {
		return "", io.EOF
	}
	line := p.data
	if i := strings.IndexByte(string(p.data), '\n'); i >= 0 {
		line, p.data = p.data[:i], p.data[i+1:]
	} else {
		p.data = nil
	}
	return strings.TrimSuffix(string(line), "\r"), nil
}

// shellPipeBuf is what one command of a pipeline printed for the next: at
// most shellMaxPipe bytes, the rest dropped. A pipeline reuses it for a
// later stage once the stage that read it has ended (runPipeline).
type shellPipeBuf struct {
	b    []byte
	work *shellEnv // charged for every byte written (spend)
}

func (p *shellPipeBuf) Write(b []byte) (int, error) {
	if p.work != nil {
		p.work.spend(len(b))
	}
	if room := shellMaxPipe - len(p.b); room > 0 {
		keep := b[:min(len(b), room)]
		// Grown by doubling to at most shellMaxPipe, never past it.
		if need := len(p.b) + len(keep); need > cap(p.b) {
			grown := make([]byte, len(p.b), min(shellMaxPipe, max(need, 2*cap(p.b), shellPipeMin)))
			copy(grown, p.b)
			p.b = grown
		}
		p.b = append(p.b, keep...)
	}
	return len(b), nil
}

// shellPipeMin is the least a pipe's buffer holds once it is written to.
const shellPipeMin = 512

// reset empties p for the next stage, keeping what it holds room for.
func (p *shellPipeBuf) reset() { p.b = p.b[:0] }

// shellSaved is what a subshell may change and must leave as it was.
type shellSaved struct {
	cwd, oldPWD string
	vars        map[string]shellVar
	varNames    []string
	aliases     map[string]string
	status      int
}

func (e *shellEnv) save() shellSaved {
	sv := shellSaved{cwd: e.Cwd, oldPWD: e.oldPWD, varNames: append([]string(nil), e.varNames...), status: e.status}
	if e.vars != nil {
		sv.vars = make(map[string]shellVar, len(e.vars))
		for k, v := range e.vars {
			sv.vars[k] = v
		}
	}
	if e.aliases != nil {
		sv.aliases = make(map[string]string, len(e.aliases))
		for k, v := range e.aliases {
			sv.aliases[k] = v
		}
	}
	return sv
}

func (e *shellEnv) restore(sv shellSaved) {
	e.Cwd, e.oldPWD, e.vars, e.varNames, e.aliases = sv.cwd, sv.oldPWD, sv.vars, sv.varNames, sv.aliases
	e.exitReq = false
}

// runPipeline runs one pipeline and answers the last command's status.
// Each command of a pipeline of more than one runs in a subshell: what it
// changes (the directory, variables, exit) does not last.
func (s *shellSession) runPipeline(text string, stdin []byte, piped bool, out, errw io.Writer) int {
	e := s.env
	stages := splitPipeline(text)
	if len(stages) > shellMaxStages {
		stages = stages[:shellMaxStages]
	}
	multi := len(stages) > 1
	if multi {
		defer e.restore(e.save())
	}
	pids := make([]int, len(stages))
	var procs []shellPipeProc
	for i, st := range stages {
		argv := e.parse(st.text, true, false).argv
		if _, _, _, ok := shellGroup(st.text); ok {
			argv = []string{"bash"}
		}
		if len(argv) == 0 || !multi && shellBuiltin[argv[0]] {
			continue
		}
		pids[i] = e.forkFor(len(stages))
		procs = append(procs, shellPipeProc{pid: pids[i], args: strings.Join(argv, " ")})
	}
	status := 0
	// Two buffers serve every stage in turn: a stage writes to the one
	// the stage before it did not, whose bytes were the input of a stage
	// that has ended. Each starts with room for its first stage's input.
	var bufs [2]*shellPipeBuf
	for i, st := range stages {
		if e.gone() {
			break
		}
		var w io.Writer = out
		var buf *shellPipeBuf
		if i < len(stages)-1 {
			if buf = bufs[i%2]; buf == nil {
				buf = &shellPipeBuf{work: e, b: make([]byte, 0, min(len(stdin), shellMaxPipe))}
				bufs[i%2] = buf
			} else {
				buf.reset()
			}
			w = buf
		}
		ew := errw
		if st.errToPipe && buf != nil {
			ew = buf
		}
		e.curPID, e.pipeline = pids[i], procs
		status = s.runStage(st.text, stdin, piped, w, ew)
		if buf != nil {
			stdin, piped = buf.b, true
		}
	}
	e.pipeline = nil
	return status
}

// runList runs the commands of a list (a group's body, bash -c's
// argument, a command substitution) and answers the last one's status.
func (s *shellSession) runList(body string, stdin []byte, piped bool, out, errw io.Writer) int {
	e := s.env
	status := e.status
	// A script a child shell reads from its standard input runs as the
	// session's lines do: each line's commands, each reported, each line
	// charged to the session's work.
	script := e.scriptLines && e.nest == 1 && e.depth == 0
	items := splitCommandList(body)
	if script {
		items = splitCommandListMax(body, shellMaxScriptItems)
	}
	for _, item := range items {
		if e.gone() || e.discard {
			break
		}
		// So are the commands of bash -c's text, a substitution or a
		// group once the report of the command that holds them was cut:
		// what the cut hid is reported.
		if script || e.reportCut && (e.nest == 1 || e.depth > 0) {
			e.spendLine()
			s.reportScriptCommand(item.text)
			if e.gone() {
				break // past the session's reports or its work: not run
			}
		}
		if item.op == "&&" && status != 0 || item.op == "||" && status == 0 {
			continue
		}
		status = s.runPipeline(item.text, stdin, piped, out, errw)
		e.status = status
		if e.exitReq {
			break
		}
	}
	return status
}

// shellCapture keeps what a command substitution printed: at most
// shellMaxLine bytes.
type shellCapture struct {
	b    []byte
	work *shellEnv // charged for every byte written (spend)
}

func (c *shellCapture) Write(p []byte) (int, error) {
	if c.work != nil {
		c.work.spend(len(p))
	}
	if room := shellMaxLine - len(c.b); room > 0 {
		c.b = append(c.b, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

// nested runs text as a child bash would (a command substitution, or bash
// -c), in a subshell of the session, through the same table: only one
// deep, so a substitution or bash -c inside it does nothing. What it
// prints counts against the session's output, and its pauses against its
// budget. It answers false when it ran nothing.
func (e *shellEnv) nested(text string, stdin []byte, piped bool, out, errw io.Writer) (int, bool) {
	s := e.sess
	if s == nil || e.nest >= 1 || e.gone() {
		return 0, false
	}
	e.nest++
	sv := e.save()
	curPID, pipeline, command, depth, discard := e.curPID, e.pipeline, e.command, e.depth, e.discard
	defer func() {
		e.restore(sv)
		e.curPID, e.pipeline, e.command, e.depth, e.discard = curPID, pipeline, command, depth, discard
		e.nest--
	}()
	e.depth, e.status, e.discard = 0, 0, false
	return s.runList(text, stdin, piped, out, errw), true
}

// substitute is $(text) or `text`: what text prints, at most shellMaxLine
// bytes, without its trailing newlines.
func (e *shellEnv) substitute(text string) string {
	if e.sess == nil {
		return ""
	}
	c := &shellCapture{work: e}
	status, ran := e.nested(text, nil, false, &shellOutput{w: c, budget: e.sess.out.budget}, e.sess.errw)
	if ran {
		e.status = status
	}
	return strings.TrimRight(string(c.b), "\n")
}

// forkFor answers the id of a command's process. A one-command exec runs
// its command in bash's own process, as bash -c does.
func (e *shellEnv) forkFor(stages int) int {
	if e.Exec && !e.execMany && !e.forked && stages == 1 && e.depth == 0 {
		e.forked = true
		e.lastPID = e.pid.bash
		return e.pid.bash
	}
	e.forked = true
	return e.fork()
}

// runStage runs one command of a pipeline: a group, or a simple command.
func (s *shellSession) runStage(text string, stdin []byte, piped bool, out, errw io.Writer) int {
	e := s.env
	if body, tail, subshell, ok := shellGroup(text); ok {
		x, status, ok := s.redirect(e.parseSimple(tail).redirs, stdin, piped, out, errw)
		if !ok {
			return status
		}
		if e.depth >= shellMaxDepth {
			return 0
		}
		if subshell {
			defer e.restore(e.save())
		}
		e.depth++
		defer func() { e.depth-- }()
		return s.runList(body, x.stdin, x.piped, x.out, x.err)
	}
	if e.interactive() {
		text = e.expandAlias(text)
	}
	sc := e.parseSimple(text)
	if sc.err != "" {
		// An expansion failed (bash's arithmetic): the command does not
		// run, nor the rest of the line (bash discards it).
		fmt.Fprintf(errw, "%s%s\n", e.errPrefix(), sc.err)
		e.discard = true
		return 1
	}
	x, status, ok := s.redirect(sc.redirs, stdin, piped, out, errw)
	if !ok {
		return status
	}
	x.in, x.emit = s.in, s.report
	if len(sc.argv) == 0 {
		for _, a := range sc.assigns {
			name, value, _ := strings.Cut(a, "=")
			e.setVar(name, value, false)
		}
		if sc.substituted {
			return e.status // a command of only substitutions: the last one's
		}
		return 0
	}
	return e.runArgv(sc.argv, x)
}

// redirect applies a command's redirects in order. A redirect to a file
// is refused as the file system would refuse it, and the command is not
// run; /dev/null, /dev/stdout and /dev/stderr choose a stream. Nothing is
// opened.
func (s *shellSession) redirect(rs []shellRedir, stdin []byte, piped bool, out, errw io.Writer) (*shellIO, int, bool) {
	e := s.env
	fds := [3]io.Writer{nil, out, errw}
	x := &shellIO{stdin: stdin, piped: piped, in: s.in, emit: s.report}
	for _, r := range rs {
		fail := func(msg string) (*shellIO, int, bool) {
			fmt.Fprintf(fds[2], "%s%s\n", e.errPrefix(), msg)
			return nil, 1, false
		}
		if host, ok := shellDevTCP(r.target); ok && r.op != "dup" && r.op != "close" {
			port := ""
			if _, rest, _ := strings.Cut(r.target[len("/dev/tcp/"):], "/"); rest != "" {
				port, _, _ = strings.Cut(rest, "/")
			}
			if !e.netTarget(r.target, strings.ToLower(host), port) {
				return nil, 1, false // past the command's targets: not acted on
			}
			if shellIsIP(host) {
				e.wait(shellNetDelay / 20)
				fmt.Fprintf(fds[2], "%sconnect: Connection refused\n", e.errPrefix())
				return fail(r.target + ": Connection refused")
			}
			e.wait(shellNetDelay)
			fmt.Fprintf(fds[2], "%s%s: Temporary failure in name resolution\n", e.errPrefix(), host)
			return fail(r.target + ": Invalid argument")
		}
		switch r.op {
		case "<<<":
			if r.fd == 0 {
				x.stdin, x.piped = nil, true
				if r.target != "" {
					x.stdin = []byte(truncateUTF8(r.target, shellMaxLine) + "\n")
				}
			}
		case "<<":
			body := e.heredoc(r.target)
			if r.fd == 0 {
				x.stdin, x.piped = []byte(body), true
			}
		case "<":
			if r.target == "" {
				return fail("ambiguous redirect")
			}
			data, msg := e.readPath(r.target)
			if msg != "" {
				return fail(r.target + ": " + msg)
			}
			if e.gone() {
				// Its file_read passed the session's reports: nothing runs.
				return nil, 1, false
			}
			if r.fd == 0 {
				x.stdin, x.piped = data, true
			}
		case ">", ">>":
			if r.target == "" {
				return fail("ambiguous redirect")
			}
			w, msg := e.writeTarget(r.target, fds)
			if msg != "" {
				return fail(r.target + ": " + msg)
			}
			switch {
			case r.fd < 0:
				fds[1], fds[2] = w, w
			case r.fd == 1 || r.fd == 2:
				fds[r.fd] = w
			}
		case "dup":
			if (r.fd == 1 || r.fd == 2) && (r.dup == 1 || r.dup == 2) {
				fds[r.fd] = fds[r.dup]
			} else if r.fd != 0 && r.dup > 2 {
				return fail(fmt.Sprintf("%d: Bad file descriptor", r.dup))
			}
		case "close":
			if r.fd == 1 || r.fd == 2 {
				fds[r.fd] = io.Discard
			}
		case "bad":
			return fail(r.target + ": ambiguous redirect")
		}
	}
	x.out, x.err = fds[1], fds[2]
	return x, 0, true
}

// shellDevTCP answers the host of a /dev/tcp or /dev/udp path, which bash
// would connect to.
func shellDevTCP(p string) (string, bool) {
	for _, prefix := range []string{"/dev/tcp/", "/dev/udp/"} {
		if strings.HasPrefix(p, prefix) {
			host, _, _ := strings.Cut(p[len(prefix):], "/")
			return host, true
		}
	}
	return "", false
}

// readPath answers the content of the file a redirect reads, or why it
// cannot. A configured file it reads is reported as cat's is (readDecoy).
func (e *shellEnv) readPath(target string) ([]byte, string) {
	p := e.resolve(target)
	if _, isDir, _ := e.dir(p); isDir {
		return nil, ""
	}
	data, decoy, isDecoy, found, denied := e.file(p)
	switch {
	case denied:
		return nil, "Permission denied"
	case !found:
		return nil, "No such file or directory"
	}
	if isDecoy {
		e.readDecoy(decoy, len(data))
	}
	return data, ""
}

// writeTarget answers the stream a redirect to target writes to, or why
// the file cannot be written: the file system is read-only where the user
// could write, elsewhere permission is denied.
func (e *shellEnv) writeTarget(target string, fds [3]io.Writer) (io.Writer, string) {
	switch target {
	case "/dev/null", "/dev/zero", "/dev/full":
		return io.Discard, ""
	case "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1":
		return fds[1], ""
	case "/dev/stderr", "/dev/fd/2", "/proc/self/fd/2":
		return fds[2], ""
	case "/dev/tty":
		if e.PTY {
			return fds[1], ""
		}
		return nil, "No such device or address"
	}
	return nil, e.cannotWrite(e.resolve(target), true)
}

// cannotWrite is why the file at p (resolved) cannot be written or made:
// its directory is missing, it is a directory, the user may not write
// there, or the file system is read-only.
func (e *shellEnv) cannotWrite(p string, isFile bool) string {
	if _, isDir, _ := e.dir(p); isDir && isFile {
		return "Is a directory"
	}
	parent := p[:strings.LastIndexByte(p, '/')+1]
	if parent != "/" {
		parent = strings.TrimSuffix(parent, "/")
	}
	if _, isDir, allowed := e.dir(parent); !isDir {
		return "No such file or directory"
	} else if !allowed {
		return "Permission denied"
	}
	if e.mayWrite(p) {
		return "Read-only file system"
	}
	return "Permission denied"
}

// mayWrite reports whether the user could write at p on a writable disk:
// root anywhere, others in their home directory and the shared temporary
// directories.
func (e *shellEnv) mayWrite(p string) bool {
	if e.UID == 0 {
		return true
	}
	for _, dir := range []string{e.Home, "/tmp", "/var/tmp", "/dev/shm", "/run/lock"} {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	return false
}

// interactive reports whether bash would be interactive: a shell with a
// PTY, and not in a child (bash -c, a substitution).
func (e *shellEnv) interactive() bool { return e.PTY && !e.Exec && e.nest == 0 }

// expandAlias replaces the first word of an interactive shell's command
// with its alias, and the first word of that with its own, as bash does:
// no alias is expanded twice, so one naming itself, or a loop, ends.
func (e *shellEnv) expandAlias(text string) string {
	table := e.aliasTable()
	var used []string
	for len(used) < len(table) {
		end := strings.IndexAny(text, " \t")
		if end < 0 {
			end = len(text)
		}
		word := text[:end]
		value, ok := table[word]
		if !ok || slices.Contains(used, word) {
			break
		}
		used = append(used, word)
		text = value + text[end:]
	}
	return text
}

// runArgv runs one command: the table's, a path to one of its commands, or
// a path or name it does not have.
func (e *shellEnv) runArgv(argv []string, x *shellIO) int {
	name := argv[0]
	if strings.Contains(name, "/") {
		cmd, ok := shellCommandAt(name)
		if !ok {
			return e.runPath(name, x)
		}
		name = cmd
	}
	if f := shellCommandTable[name]; f != nil {
		return f(e, argv[1:], x)
	}
	return e.notFound(name, x)
}

// runPath answers a command given as a path the table has no command at:
// nothing there, a directory, or a file that may not be run.
func (e *shellEnv) runPath(name string, x *shellIO) int {
	p := e.resolve(name)
	if _, isDir, _ := e.dir(p); isDir {
		fmt.Fprintf(x.err, "%s%s: Is a directory\n", e.errPrefix(), name)
		return 126
	}
	if _, _, _, found, denied := e.file(p); found || denied {
		fmt.Fprintf(x.err, "%s%s: Permission denied\n", e.errPrefix(), name)
		return 126
	}
	fmt.Fprintf(x.err, "%s%s: No such file or directory\n", e.errPrefix(), name)
	return 127
}

// notFound answers a command the host does not have: Ubuntu's
// command-not-found at an interactive prompt, bash's own message
// otherwise.
func (e *shellEnv) notFound(name string, x *shellIO) int {
	if e.interactive() {
		if text := shellSuggestion(name, e.UID == 0); text != "" {
			fmt.Fprint(x.err, text)
			return 127
		}
		fmt.Fprintf(x.err, "%s: command not found\n", name)
		return 127
	}
	if e.nest > 0 && (e.nestName == "sh" || e.nestName == "dash") {
		fmt.Fprintf(x.err, "%s%s: not found\n", e.errPrefix(), name)
		return 127
	}
	fmt.Fprintf(x.err, "%s%s: command not found\n", e.errPrefix(), name)
	return 127
}

// shellSuggestion is what command-not-found (23.04.0) says of name, when
// its database knows a package for it.
func shellSuggestion(name string, root bool) string {
	sudo := "sudo "
	if root {
		sudo = ""
	}
	switch name {
	case "python":
		return "Command 'python' not found, did you mean:\n  command 'python3' from deb python3\n  command 'python' from deb python-is-python3\n"
	case "ifconfig", "netstat", "route", "arp":
		return "Command '" + name + "' not found, but can be installed with:\n" + sudo + "apt install net-tools\n"
	case "pip", "pip3":
		return "Command '" + name + "' not found, but can be installed with:\n" + sudo + "apt install python3-pip\n"
	case "gcc":
		return "Command 'gcc' not found, but can be installed with:\n" + sudo + "apt install gcc\n"
	}
	return ""
}
