// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	glssh "github.com/gliderlabs/ssh"
)

// The SSH sensor's emulated shell. An accepted session gets a prompt and a
// fixed set of commands, answered from configuration and the persona (an
// Ubuntu 24.04 server running OpenSSH 9.6, as the default banner says),
// over a small read-only tree held in memory. Nothing an intruder types is
// run, written anywhere, or used as a path on this host: every answer is
// rendered here.

const (
	shellMaxLine     = 512       // bytes of one line, and of a reported command
	shellMaxCommands = 64        // reports per session (command and sudo_password together)
	shellMaxOutput   = 256 << 10 // bytes written to the client per session
	shellMaxPerLine  = 16        // commands split from one line
	// shellMaxScriptItems bounds the commands of a script a child shell
	// reads from its standard input: a here-document's lines' worth.
	shellMaxScriptItems = shellMaxHeredocLines * shellMaxPerLine
	shellMaxSudoTries   = 3
	// shellMaxSudoReports is how many sudo passwords one session reports:
	// three runs of sudo. Each is a captured credential; past these, sudo
	// still asks and still refuses.
	shellMaxSudoReports = 9
	// shellMaxHistory is how many lines `history` keeps, oldest dropped
	// first; their numbers go on counting.
	shellMaxHistory = 128
	// shellMaxPassword is the most bytes of a password reported: in a
	// sudo_password event, and each of the values a command event's
	// password field holds.
	shellMaxPassword = shellMaxLine
	// shellMaxPasswords is the most bytes of a command event's password
	// field, its values and the newlines between them together.
	shellMaxPasswords = 4 << 10
	// shellMaxTargets is how many network targets a command acts on and
	// its event carries, and shellMaxTarget the bytes of each as shown,
	// and of the host and port it names.
	shellMaxTargets = 8
	shellMaxTarget  = 256
)

// shellSudoDelay is how long sudo waits after a wrong password, as
// pam_unix does. Tests shorten it.
var shellSudoDelay = 2 * time.Second

// shellDelayBudget is how long one session's commands may pause in all
// (sudo, the network tools, sleep): past it every pause is none, so a
// script of many pauses cannot hold its handler. Tests shorten it.
var shellDelayBudget = 30 * time.Second

const (
	// shellMaxScript and shellMaxScriptLines bound an exec request's
	// script before it is split: its bytes, then its lines.
	shellMaxScript      = 64 << 10
	shellMaxScriptLines = 256
	// shellMask replaces a captured password in a reported command.
	shellMask = "********"
)

// shellEnv is one session as the shell sees it.
type shellEnv struct {
	User, Host, Home, Cwd, Term, RemoteIP string
	RemotePort, LocalPort                 int  // the connection's, as SSH_CLIENT shows them
	UID                                   int  // 0 for root, 1000 otherwise
	PTY                                   bool // the client asked for a terminal
	Exec                                  bool // an exec request, not a shell
	FS                                    *DecoyFS
	Seed                                  [32]byte // the sensor's seed (sshSeed): what varies between honeypots
	Now                                   func() time.Time
	History                               []string

	// Session names the session in its reports: 8 hex characters, made
	// when empty.
	Session string
	// Width is the terminal's width in columns: ls lays names out in it.
	Width int
	// LiveWidth is the width as window-change requests set it; each line
	// takes it into Width as it starts. nil: Width throughout.
	LiveWidth *atomic.Int64
	// LastLogin and LastFrom are the previous login the banner shows;
	// zero: the last of the logins the seed places (lastLogin).
	LastLogin time.Time
	LastFrom  string
	// LastEnd is when the previous login ended; zero: it has not.
	LastEnd time.Time
	// PIDs hands out the sensor's process ids; nil: the session's own.
	PIDs *shellPIDs
	// Stderr is where an exec, or a shell without a PTY, writes its
	// errors; nil: with the output. With a PTY both are the terminal.
	Stderr io.Writer
	// Ctx ends with the session: every pause returns, and no further
	// command runs. nil: it does not end.
	Ctx context.Context
	// Gate is the sensor's limit on lines running at once; nil: none.
	Gate *shellGate

	started     time.Time // the session's start
	command     string    // the command being run, as reported
	line        int       // the line being run: of the script, or read
	historyBase int       // lines dropped from History
	pid         shellSessionPIDs
	lastPID     int             // the id of the last process the session started
	curPID      int             // the id of the command being run
	pipeline    []shellPipeProc // the processes of the pipeline being run
	hostMax     int             // the pid the host's own processes reached
	script      string          // an exec's script, as ps shows it
	execMany    bool            // the exec's script runs more than one command
	forked      bool            // a command of the exec ran in a process of its own
	status      int             // $?
	oldPWD      string
	vars        map[string]shellVar // set in the session: at most shellMaxVars
	varNames    []string            // vars' names, in the order first set
	aliases     map[string]string   // an interactive shell's: at most shellMaxVars
	bootAt      time.Time           // boot and installed, once worked out
	installAt   time.Time
	exitReq     bool // exit or logout ran
	exitStatus  int
	depth       int                // the groups the command being run is in
	delayLeft   time.Duration      // what the session may still pause (shellDelayBudget)
	sess        *shellSession      // the session running: substitutions and bash -c run through it
	nest        int                // 1 inside a substitution or bash -c
	nestName    string             // the child shell's name: bash, sh or dash
	discard     bool               // an expansion failed: the rest of the line is dropped
	scriptLines bool               // the child shell runs a script from standard input: its commands are reported
	reportCap   int                // reports before the session ends; 0: shellMaxCommands (tests raise it)
	reportCut   bool               // a command of the line was cut when reported: the commands it runs are reported
	heredocs    []shellHeredocBody // the bodies of the line's here-documents, not yet read
	tmpCache    []string           // tmpDirs, for tmpBoot
	tmpBoot     time.Time          // the boot tmpCache is for
	holding     bool               // the line holds a slot of Gate
	work        int64              // bytes moved through pipes and substitutions (spend)
	workLines   int                // lines run or read into here-documents
	dropped     bool               // past the work budget: the session is closed
}

// shellPipeProc is a command of the pipeline being run, as ps shows it.
type shellPipeProc struct {
	pid  int
	args string
}

// shellVar is a variable set, unset or exported in the session.
type shellVar struct {
	value         string
	set, exported bool
}

// shellSessionPIDs are the ids of a session's processes.
type shellSessionPIDs struct {
	priv, manager, sdpam, child, bash int
}

// shellUserName is a login name the shell takes as its user; any other is
// shown as admin.
var shellUserName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// newShellEnv is a session of login on host, in its home directory.
func newShellEnv(login, host string) *shellEnv {
	user := login
	if !shellUserName.MatchString(user) {
		user = "admin"
	}
	e := &shellEnv{User: user, Host: shellHostName(host), UID: 1000, Home: "/home/" + user,
		Term: "xterm-256color", Width: 80, Now: time.Now}
	if user == "root" {
		e.UID, e.Home = 0, "/root"
	}
	e.Cwd = e.Home
	return e
}

// shellHostName is the first label of name, lower-cased, when it is a host
// name label (letters, digits and inner hyphens, at most 63); otherwise an
// ordinary one.
func shellHostName(name string) string {
	label, _, _ := strings.Cut(strings.TrimSpace(name), ".")
	label = asciiLower(label)
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return shellDefHost
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return shellDefHost
		}
	}
	return label
}

// shellTerm is the client's terminal type as env shows it.
func shellTerm(term string) string {
	if term == "" || len(term) > 32 {
		return "xterm-256color"
	}
	for i := 0; i < len(term); i++ {
		c := term[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._+-", c) >= 0) {
			return "xterm-256color"
		}
	}
	return term
}

// seedN is a number below n that this honeypot always gives for label.
func (e *shellEnv) seedN(label string, n int) int {
	// The seed and the label hashed from a buffer on the stack: this runs
	// for most numbers the shell prints.
	var buf [160]byte
	b := append(buf[:0], e.Seed[:]...)
	b = append(b, label...)
	sum := sha256.Sum256(b)
	return int(binary.BigEndian.Uint32(sum[:]) % uint32(n))
}

// now is the session's clock.
func (e *shellEnv) now() time.Time {
	if e.Now == nil {
		return time.Now().UTC()
	}
	return e.Now().UTC()
}

// The persona's dates count back from the decoy epoch (SetDecoyEpoch), kept
// in the key store, so a restart moves none of them: the install, and from
// it the reboots and the logins the seed places.

// installed is when the persona's machine was set up: 300 to 499 days
// before the decoy epoch, and before every file's date.
func (e *shellEnv) installed() time.Time {
	if !e.installAt.IsZero() {
		return e.installAt
	}
	at := currentDecoyEpoch().Add(-time.Duration(300+e.seedN("install-days", 200))*24*time.Hour -
		time.Duration(e.seedN("install-secs", 86400))*time.Second)
	for _, f := range e.FS.Files() {
		if !f.Modified.After(at) {
			// A configured date before it: installed a few days earlier.
			at = f.Modified.Add(-time.Duration(1+e.seedN("install-before", 29))*24*time.Hour -
				time.Duration(e.seedN("install-before-secs", 86400))*time.Second)
		}
	}
	e.installAt = at.UTC().Truncate(time.Second)
	return e.installAt
}

// boot is when the persona's machine last started: it is rebooted every 14
// to 75 days from the install on, as the seed says, and boot is the last of
// those reboots before the session.
func (e *shellEnv) boot() time.Time {
	if !e.bootAt.IsZero() {
		return e.bootAt
	}
	now := e.started
	if now.IsZero() {
		now = e.now()
	}
	at := e.installed().Add(time.Duration(600+e.seedN("first-boot", 3000)) * time.Second)
	for i := 0; ; i++ {
		next := at.Add(time.Duration(14+e.seedN(fmt.Sprintf("reboot/%d", i), 62))*24*time.Hour +
			time.Duration(e.seedN(fmt.Sprintf("reboot-secs/%d", i), 86400))*time.Second)
		if !next.Before(now) {
			break
		}
		at = next
	}
	e.bootAt = at
	return at
}

// shellLoginSlot is the length of the slots the seed places the admin's
// logins in: one a slot.
func (e *shellEnv) loginSlot() time.Duration {
	return time.Duration(2+e.seedN("login-slot/"+e.User, 8)) * 24 * time.Hour
}

// scheduledLogin is the k-th last login the seed places for the user
// before the session (k = 0 is the last), from an address on the admin
// network, and how long it lasted. ok is false before the install.
func (e *shellEnv) scheduledLogin(k int) (at time.Time, from string, length time.Duration, ok bool) {
	now := e.started
	if now.IsZero() {
		now = e.now()
	}
	base, slot := e.installed(), e.loginSlot()
	n := int64(now.Sub(base) / slot)
	for i := n - int64(k); i >= n-int64(k)-1 && i >= 0; i-- {
		label := fmt.Sprintf("%s/%d", e.User, i)
		at = base.Add(time.Duration(i)*slot + time.Duration(e.seedN("login/"+label, int(slot/time.Second/2)))*time.Second)
		if i == n-int64(k) && !at.Before(now.Add(-10*time.Minute)) {
			continue // not yet: the slot's login is the one before
		}
		length = time.Duration(2+e.seedN("login-length/"+label, 88)) * time.Minute
		return at, shellLastFrom(e.Seed, "admin/"+strconv.Itoa(e.seedN("login-from/"+label, 3))), length, true
	}
	return time.Time{}, "", 0, false
}

// lastLogin is the previous login the banner shows: the one recorded, or
// the last one the seed places for this user.
func (e *shellEnv) lastLogin() (time.Time, string) {
	if !e.LastLogin.IsZero() && e.LastFrom != "" {
		return e.LastLogin, e.LastFrom
	}
	at, from, _, ok := e.scheduledLogin(0)
	if !ok {
		at, from = e.installed(), shellLastFrom(e.Seed, "admin/0")
	}
	return at, from
}

// shellLastFrom is the address a later login is shown the earlier one came
// from: never the real one (an intruder's, or the operator's own), but a
// private address on the honeypot's admin network, one for each source.
func shellLastFrom(seed [32]byte, from string) string {
	e := shellEnv{Seed: seed}
	return fmt.Sprintf("10.%d.%d.%d", e.seedN("admin-net-a", 256), e.seedN("admin-net-b", 256), 2+e.seedN("from/"+from, 252))
}

// prompt is bash's on Ubuntu: user@host:dir$ (# for root).
func (e *shellEnv) prompt() string {
	dir := e.Cwd
	if dir == e.Home {
		dir = "~"
	} else if strings.HasPrefix(dir, e.Home+"/") {
		dir = "~" + dir[len(e.Home):]
	}
	sign := "$"
	if e.UID == 0 {
		sign = "#"
	}
	return e.User + "@" + e.Host + ":" + dir + sign + " "
}

// errPrefix starts bash's own error lines: "-bash: " at a prompt,
// "bash: line N: " for an exec, "-bash: line N: " for a shell reading
// from a pipe.
func (e *shellEnv) errPrefix() string {
	switch {
	case e.nest > 0 && (e.nestName == "sh" || e.nestName == "dash"):
		return e.nestName + ": 1: "
	case e.nest > 0:
		return "bash: line 1: "
	case e.Exec:
		return fmt.Sprintf("bash: line %d: ", e.line)
	case !e.PTY:
		return fmt.Sprintf("-bash: line %d: ", e.line)
	}
	return "-bash: "
}

// shellEvent is what the shell reports: "command", "sudo_password" or
// "session_truncated", and its detail.
type shellEvent struct {
	Event  string
	Detail map[string]interface{}
	// raw is the command as typed: Detail's command is made from it,
	// masked and cut, when the event is reported.
	raw string
	// onLine is set on a password read from the command line itself (a
	// pipe, a here-string or a here-document): that line is masked.
	onLine bool
	secret string // the password whole, as the line holds it
	// logged is the command as the sensor's log shows it: cleaned, cut,
	// and every password the command delivered masked, carried or not.
	logged string
	// item is the seq of the command whose text the event carries: the
	// passwords that command delivered are masked in it.
	item int
}

// shellBudget is what a session may still write, its output and its
// errors together.
type shellBudget struct {
	left int
	full bool // something was cut
}

// shellOutput is a session's output, or its errors: counted against the
// session's budget, cut at shellMaxOutput, and with a PTY each \n sent as
// \r\n.
type shellOutput struct {
	w      io.Writer
	pty    bool
	budget *shellBudget
	err    error // the client is gone
	lastCR bool
}

func (o *shellOutput) Write(p []byte) (int, error) {
	if o.budget.full || o.err != nil || len(p) == 0 {
		return len(p), nil
	}
	out := p
	if o.pty {
		out = make([]byte, 0, len(p)+len(p)/8)
		for _, b := range p {
			if b == '\n' && !o.lastCR {
				out = append(out, '\r')
			}
			out = append(out, b)
			o.lastCR = b == '\r'
		}
	}
	if len(out) > o.budget.left {
		out = out[:o.budget.left]
		o.budget.full = true
	}
	o.budget.left -= len(out)
	if len(out) > 0 {
		if _, err := o.w.Write(out); err != nil {
			o.err = err
		}
	}
	return len(p), nil
}

// shellSession is runShellIO's state.
type shellSession struct {
	env         *shellEnv
	out         *shellOutput
	errw        *shellOutput // the errors: out, but for an exec or a shell with no PTY given a Stderr
	in          *lineReader
	emit        func(shellEvent)
	seq         int
	reported    int
	cutCommands bool
	dropSaid    bool // the work budget's session_truncated was sent
	sudoReports int
	pending     *shellEvent           // the command being run, until it is reported
	queue       []shellEvent          // the line's reports, sent when it ends
	secrets     map[int][]string      // by a command's seq: the passwords it delivered, masked in it
	targets     map[int][]shellTarget // by a command's seq: what its network commands connected to
	topSeq      int                   // the seq of the line's command being run
	filesRead   map[string]bool       // the configured files the session read, by name: each reported once
	// more reads the next line of a here-document: the script's, or the
	// input's after a "> " prompt.
	more func(prompt string) (string, error)
}

// runShellIO runs a session. A non-empty script is an exec request: its
// lines are run, nothing is read from in but by sudo, and the last
// command's status is answered. Otherwise it is a shell: with a PTY the
// login banner, then prompt, line, answer until exit, logout, Ctrl-D or
// the input's end; without a PTY lines are read with no prompt and no
// echo. Every command is reported through emit, at most shellMaxCommands
// times; the output is cut at shellMaxOutput, which ends the session with
// status 1.
func runShellIO(env *shellEnv, script string, in io.Reader, out io.Writer, emit func(shellEvent)) (status int) {
	if env.Now == nil {
		env.Now = time.Now
	}
	env.started = env.Now().UTC()
	env.delayLeft = shellDelayBudget
	if env.Session == "" {
		var b [4]byte
		_, _ = rand.Read(b[:])
		env.Session = hex.EncodeToString(b[:])
	}
	env.Width = shellWidth(env.Width)
	budget := &shellBudget{left: shellMaxOutput}
	s := &shellSession{env: env, out: &shellOutput{w: out, pty: env.PTY, budget: budget}, emit: emit}
	env.sess = s
	s.errw = s.out
	if env.Stderr != nil && !env.PTY {
		s.errw = &shellOutput{w: env.Stderr, budget: budget}
	}
	if in != nil {
		in = gateReader{r: in, e: env}
	}
	s.in = newLineReader(in, s.out, env.PTY)
	if env.LiveWidth == nil {
		env.LiveWidth = &atomic.Int64{}
		env.LiveWidth.Store(int64(env.Width))
	}
	s.in.width = env.LiveWidth
	s.in.history = func() []string { return env.History }
	s.in.complete = env.completions
	env.startProcesses()

	if script != "" {
		env.Exec = true
		env.script = reportText(script, shellMaxLine)
		lines := strings.SplitN(truncateUTF8(script, shellMaxScript), "\n", shellMaxScriptLines+1)
		if len(lines) > shellMaxScriptLines {
			lines = lines[:shellMaxScriptLines]
		}
		commands := 0
		for _, line := range lines {
			if commands += len(splitCommands(truncateUTF8(line, shellMaxLine))); commands > 1 {
				env.execMany = true
				break
			}
		}
		next := 0
		s.more = func(string) (string, error) {
			if next >= len(lines) {
				return "", io.EOF
			}
			next++
			env.line = next
			return lines[next-1], nil
		}
		for next < len(lines) && !env.gone() {
			line, _ := s.more("")
			st, ran, end := s.runLine(line)
			if ran {
				status = st
			}
			if end {
				return st
			}
		}
		return status
	}

	if env.PTY {
		at, from := env.lastLogin()
		fmt.Fprintf(s.out, "Welcome to %s (GNU/Linux %s %s)\n\n%s\nLast login: %s from %s\n",
			env.kernel().distro(), env.kernel().release, shellArch, env.motd(), at.UTC().Format("Mon Jan _2 15:04:05 2006"), from)
	}
	s.more = func(prompt string) (string, error) {
		if !env.PTY {
			prompt = ""
		}
		line, err := s.in.ReadLine(prompt, false)
		if err == nil {
			env.line++
		}
		return line, err
	}
	for {
		prompt := ""
		if env.PTY {
			prompt = env.prompt()
		}
		line, err := s.in.ReadLine(prompt, false)
		if s.cut() {
			return 1
		}
		if env.gone() {
			return 0
		}
		if errors.Is(err, errShellInterrupt) {
			env.status = 130
			continue
		}
		if err != nil {
			if env.PTY {
				fmt.Fprint(s.out, "logout\n")
			}
			return 0
		}
		env.line++
		if st, _, end := s.runLine(line); end {
			return st
		}
	}
}

// cut reports whether the session must end: its output reached the cap
// (said once, then), it spent its work budget, or the client is gone.
func (s *shellSession) cut() bool {
	if s.env.dropped {
		if !s.dropSaid {
			s.dropSaid = true
			s.emit(s.event("session_truncated", map[string]interface{}{"reason": "work"}))
		}
		return true
	}
	if s.out.budget.full {
		s.emit(s.event("session_truncated", map[string]interface{}{"reason": "output"}))
		return true
	}
	return s.out.err != nil || s.errw.err != nil
}

// runLine runs the commands of one line and answers the status of the
// last, whether one ran, and whether the session ends. Each command is
// reported, run or not (a command after && or || may not run); the line's
// reports are sent when it ends, with every password captured so far
// masked in their commands.
func (s *shellSession) runLine(line string) (status int, ran, end bool) {
	e := s.env
	defer s.flushLine()
	if e.LiveWidth != nil {
		e.Width = shellWidth(int(e.LiveWidth.Load()))
	}
	line = truncateUTF8(line, shellMaxLine)
	if strings.TrimSpace(line) != "" {
		e.History = append(e.History, line)
		if len(e.History) > shellMaxHistory {
			e.History = append(e.History[:0], e.History[1:]...)
			e.historyBase++
		}
	}
	status = e.status
	// The here-documents' bodies are read first, as bash does; each is
	// reported with the command that opened it. A line whose reading was
	// interrupted (Ctrl-C), or whose client went away, is reported and
	// not run.
	complete := s.readHeredocs(line)
	bodies := slices.Clone(e.heredocs)
	e.spendLine()
	if !e.hold() {
		complete = false
	}
	defer e.letGo()
	e.discard = false
	for _, item := range splitCommandList(line) {
		raw := item.text
		unterminated := false
		for range shellHeredocs(item.text) {
			if len(bodies) > 0 {
				// The delimiter only when it was read: a body cut short
				// must not look whole.
				raw += "\n" + bodies[0].body
				if bodies[0].ended {
					raw += bodies[0].delim
				} else {
					unterminated = true
				}
				bodies = bodies[1:]
			}
		}
		s.seq++
		s.topSeq = s.seq
		ev := s.event("command", map[string]interface{}{
			"seq": s.seq,
			"pty": e.PTY,
		})
		if unterminated {
			ev.Detail["unterminated"] = true
		}
		ev.raw, ev.item = raw, s.seq
		e.reportCut = shellReportCut(raw)
		s.pending = &ev
		e.command = raw
		if s.reported >= s.reportCap() {
			s.flush() // past the session's reports: it ends, this one not run
		}
		if complete && !e.gone() && !e.discard && !(item.op == "&&" && status != 0 || item.op == "||" && status == 0) {
			status = s.runPipeline(item.text, nil, false, s.out, s.errw)
			e.status, ran = status, true
		}
		s.flush()
		if s.cut() {
			return 1, true, true
		}
		if e.exitReq {
			return e.exitStatus, true, true
		}
	}
	switch {
	case !complete:
		e.status = 130
		return 130, false, false
	case e.gone():
		return status, ran, true
	}
	return status, ran, false
}

// event is a shellEvent with the session's own fields.
func (s *shellSession) event(name string, detail map[string]interface{}) shellEvent {
	detail["user"] = s.env.User
	detail["session"] = s.env.Session
	detail["source_ip"] = s.env.RemoteIP
	return shellEvent{Event: name, Detail: detail}
}

// flush reports the command being run, if it is not yet.
func (s *shellSession) flush() {
	if ev := s.pending; ev != nil {
		s.pending = nil
		s.report(*ev)
	}
}

// report reports a command or a sudo password, the command being run
// first: at most shellMaxCommands of them, then one session_truncated.
// They are queued until the line ends (flushLine).
func (s *shellSession) report(ev shellEvent) {
	if ev.Event == "sudo_password" {
		s.flush()
		// A password a command delivered (a pipe, a here-string, a
		// here-document) is masked in that command, and only there: the
		// rest of the line and other lines are evidence. The command's
		// event carries it in its password field, so masking is never the
		// only copy; past the ninth that is the only report of it. One
		// read at a prompt is in no command.
		if ev.onLine && ev.secret != "" {
			s.addSecret(s.topSeq, ev.secret)
			if s.seq != s.topSeq {
				s.addSecret(s.seq, ev.secret) // a line a child shell ran
			}
		}
		if s.sudoReports >= shellMaxSudoReports {
			return
		}
		s.sudoReports++
		ev.item = s.topSeq
		for k, v := range s.event("", map[string]interface{}{}).Detail {
			ev.Detail[k] = v
		}
	}
	if s.reported < s.reportCap() {
		s.reported++
		s.queue = append(s.queue, ev)
		return
	}
	// Past them the session ends, as a dropped connection: nothing is
	// answered that is not reported.
	if !s.cutCommands {
		s.cutCommands = true
		s.queue = append(s.queue, s.event("session_truncated", map[string]interface{}{"reason": "reports"}))
		s.dropSaid = true
		s.env.dropped = true
	}
}

// reportCap is how many reports the session sends before it ends.
func (s *shellSession) reportCap() int {
	if s.env.reportCap > 0 {
		return s.env.reportCap
	}
	return shellMaxCommands
}

// shellReportCut reports whether raw is cut when reported (cleaned, then
// cut to shellMaxLine bytes).
func shellReportCut(raw string) bool {
	// Cleaning never makes text longer.
	return len(raw) > shellMaxLine && len(reportText(raw, shellMaxLine+1)) > shellMaxLine
}

// reportScriptCommand reports a command a child shell runs (from a
// script on its standard input, or from text whose report was cut), after
// the command that started it: as the line's own commands are, with via
// naming the shell, "substitution" or "group". Empty ones and comments are
// not reported.
func (s *shellSession) reportScriptCommand(text string) {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "#") {
		return
	}
	e := s.env
	via := e.nestName
	switch {
	case e.nest == 0:
		via = "group"
	case via == "":
		via = "substitution"
	}
	if shellReportCut(text) {
		e.reportCut = true // what this one's cut hides is reported in turn
	}
	s.flush()
	s.seq++
	ev := s.event("command", map[string]interface{}{
		"seq": s.seq,
		"pty": e.PTY,
		"via": via,
	})
	ev.raw, ev.item = text, s.seq
	s.report(ev)
}

// fileRead reports that the command being run read the configured file
// f (size bytes), after the command's own report: once a session, as the
// SMB sensor reports a file once a connection. The file a token planted
// names the token in artifact_of.
func (s *shellSession) fileRead(f DecoyFile, size int) {
	if s.filesRead[f.Name] {
		return
	}
	if s.filesRead == nil {
		s.filesRead = map[string]bool{}
	}
	s.filesRead[f.Name] = true
	s.flush()
	ev := s.event("file_read", map[string]interface{}{
		"file": f.Name,
		"size": size,
		"seq":  s.seq,
	})
	if f.ArtifactOf != "" {
		ev.Detail["artifact_of"] = f.ArtifactOf
	}
	s.report(ev)
}

// readDecoy records that the command being run read the configured file
// f: see fileRead.
func (e *shellEnv) readDecoy(f DecoyFile, size int) {
	if e.sess != nil {
		e.sess.fileRead(f, size)
	}
}

// addSecret records that the command numbered seq delivered pw, in the
// order delivered. There is no bound but sudo's: a password left out
// would be left in the report.
func (s *shellSession) addSecret(seq int, pw string) {
	if s.secrets == nil {
		s.secrets = map[int][]string{}
	}
	if !slices.Contains(s.secrets[seq], pw) {
		s.secrets[seq] = append(s.secrets[seq], pw)
	}
}

// shellTarget is a target a network command connected to: as the shell
// expanded it, held at shellMaxTarget+shellMaxPassword bytes (so masking
// sees a whole password before the shown cut), and the host and port it
// names ("host:port", "[v6]:port"), held at shellMaxTarget bytes.
type shellTarget struct{ raw, host string }

// target records that a network command of the command being reported
// (the last one numbered) connected to t, as expanded, naming host and
// port; it answers false when the command already has shellMaxTargets
// others: then the command does not act on t.
func (s *shellSession) target(t, host, port string) bool {
	if s.targets == nil {
		s.targets = map[int][]shellTarget{}
	}
	raw := truncateUTF8(t, shellMaxTarget+shellMaxPassword)
	list := s.targets[s.seq]
	for _, have := range list {
		if have.raw == raw {
			return true
		}
	}
	if len(list) >= shellMaxTargets {
		return false
	}
	port = truncateUTF8(port, 16)
	host = truncateUTF8(host, shellMaxTarget-len(port)-3)
	hp := host + ":" + port
	if strings.Contains(host, ":") {
		hp = "[" + host + "]:" + port
	}
	s.targets[s.seq] = append(list, shellTarget{raw: raw, host: hp})
	return true
}

// flushLine sends the line's reports. In each, the passwords its command
// delivered are masked, longest first so a password that holds another
// is masked whole, in its command and its targets (masked: true when
// that changed one); then each is cleaned and cut, the command to
// shellMaxLine bytes (truncated: true when that cut it), each target and
// its host to shellMaxTarget. A command event whose text was masked
// carries the values in its password field, newline between them (a
// password read is a line, and holds none), each cut to shellMaxPassword
// bytes, at most shellMaxPasswords bytes in all. A value is masked only
// if it is carried there: one that does not fit is left as typed, and
// passwords_left_out counts them.
func (s *shellSession) flushLine() {
	s.flush()
	carried := map[int][]string{} // by item: the values masked, in the order delivered
	for _, ev := range s.queue {
		if ev.raw == "" && ev.Event != "command" {
			s.emit(ev)
			continue
		}
		targets := s.targets[ev.item]
		if ev.Event != "command" {
			targets = nil
		}
		values, known := carried[ev.item]
		left := 0
		if !known {
			values, left = s.carried(ev.item, ev.raw, targets)
			carried[ev.item] = values
		}
		mask := func(text string) string {
			return shellMaskValues(text, values)
		}
		text := mask(ev.raw)
		ev.Detail["command"] = reportText(text, shellMaxLine)
		ev.logged = reportText(shellMaskValues(ev.raw, s.secrets[ev.item]), shellMaxLine)
		if len(reportText(text, shellMaxLine+1)) > shellMaxLine {
			ev.Detail["truncated"] = true
		}
		masked := text != ev.raw
		if len(targets) > 0 {
			shown := make([]string, len(targets))
			hosts := make([]string, len(targets))
			for i, t := range targets {
				shown[i] = reportText(mask(t.raw), shellMaxTarget)
				hosts[i] = reportText(mask(t.host), shellMaxTarget)
				masked = masked || shown[i] != reportText(t.raw, shellMaxTarget) || hosts[i] != reportText(t.host, shellMaxTarget)
			}
			ev.Detail["targets"] = shown
			ev.Detail["target_hosts"] = hosts
		}
		if masked {
			ev.Detail["masked"] = true
		}
		if ev.Event == "command" && len(values) > 0 {
			var b strings.Builder
			for _, v := range values {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(truncateUTF8(v, shellMaxPassword))
			}
			ev.Detail["password"] = b.String()
		}
		if ev.Event == "command" && left > 0 {
			ev.Detail["passwords_left_out"] = left
		}
		s.emit(ev)
	}
	s.queue = s.queue[:0]
	clear(s.secrets)
	clear(s.targets)
}

// carried answers the passwords the command numbered item delivered that
// its report masks, in the order delivered: those its text or its targets
// show (masked longest first, so one inside another that is masked is
// not), as many as its password field holds (each cut to
// shellMaxPassword bytes, a newline between them, at most
// shellMaxPasswords bytes); and how many it shows that did not fit.
func (s *shellSession) carried(item int, raw string, targets []shellTarget) ([]string, int) {
	secrets := s.secrets[item]
	if len(secrets) == 0 {
		return nil, 0
	}
	byLength := slices.Clone(secrets)
	sort.SliceStable(byLength, func(i, j int) bool { return len(byLength[i]) > len(byLength[j]) })
	shown := map[string]bool{}
	see := func(text string) {
		for _, pw := range byLength {
			if masked := strings.ReplaceAll(text, pw, shellMask); masked != text {
				text = masked
				shown[pw] = true
			}
		}
	}
	see(raw)
	for _, t := range targets {
		see(t.raw)
		see(t.host)
	}
	var values []string
	size, left := 0, 0
	for _, pw := range secrets { // in the order delivered
		if !shown[pw] {
			continue
		}
		n := len(truncateUTF8(pw, shellMaxPassword))
		if len(values) > 0 {
			n++
		}
		if size+n > shellMaxPasswords {
			left++
			continue
		}
		size += n
		values = append(values, pw)
	}
	return values, left
}

// shellMaskValues masks each of values in text, longest first.
func shellMaskValues(text string, values []string) string {
	if len(values) == 0 {
		return text
	}
	byLength := slices.Clone(values)
	sort.SliceStable(byLength, func(i, j int) bool { return len(byLength[i]) > len(byLength[j]) })
	for _, pw := range byLength {
		text = strings.ReplaceAll(text, pw, shellMask)
	}
	return text
}

// shellHeredoc is a here-document a line opens: its delimiter, and
// whether leading tabs are stripped (<<-).
type shellHeredoc struct {
	delim string
	strip bool
}

// shellHeredocBody is a here-document's body, read after its line.
type shellHeredocBody struct {
	delim, body string
	ended       bool // its delimiter was read
}

// shellMaxHeredocs bounds the here-documents of one line, and
// shellMaxHeredocLines the lines of their bodies together.
const (
	shellMaxHeredocs     = 8
	shellMaxHeredocLines = 64
)

// shellHeredocs answers the here-documents line opens (<<word, <<-word;
// not <<<), in order: outside quotes and comments.
func shellHeredocs(line string) []shellHeredoc {
	var out []shellHeredoc
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '#' && shellWordStart(line, i):
			return out
		case c == '<' && strings.HasPrefix(line[i:], "<<<"):
			i += 2
		case c == '<' && strings.HasPrefix(line[i:], "<<"):
			j := i + 2
			strip := j < len(line) && line[j] == '-'
			if strip {
				j++
			}
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			k := j
			for k < len(line) && strings.IndexByte(" \t;&|<>()", line[k]) < 0 {
				k++
			}
			word := strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(line[j:k])
			if word != "" && len(out) < shellMaxHeredocs {
				out = append(out, shellHeredoc{word, strip})
			}
			i = k - 1
		}
	}
	return out
}

// readHeredocs reads the bodies of the here-documents line opens, as bash
// does before it runs the line: from the script's next lines, or after a
// "> " prompt. The line's bodies keep at most shellMaxHeredocLines lines
// and shellMaxPipe bytes together; past either the reading stops, and the
// lines that follow are read as commands. It answers false when the
// reading was interrupted (Ctrl-C) or the client went away: the line is
// reported with what was read, and does not run.
func (s *shellSession) readHeredocs(line string) bool {
	e := s.env
	e.heredocs = e.heredocs[:0]
	lines, size := 0, 0
	for _, d := range shellHeredocs(line) {
		var body strings.Builder
		ended := false
		for {
			if lines >= shellMaxHeredocLines || size >= shellMaxPipe {
				break
			}
			l, err := s.more("> ")
			if errors.Is(err, errShellInterrupt) || e.gone() {
				e.heredocs = append(e.heredocs, shellHeredocBody{delim: d.delim, body: body.String()})
				return false
			}
			if err != nil {
				fmt.Fprintf(s.errw, "%swarning: here-document at line %d delimited by end-of-file (wanted `%s')\n", e.errPrefix(), e.line, d.delim)
				break
			}
			l = truncateUTF8(l, shellMaxLine)
			if d.strip {
				l = strings.TrimLeft(l, "\t")
			}
			if l == d.delim {
				ended = true
				break
			}
			lines++
			e.spendLine()
			l = truncateUTF8(l, shellMaxPipe-size-1)
			size += len(l) + 1
			body.WriteString(l)
			body.WriteByte('\n')
		}
		e.heredocs = append(e.heredocs, shellHeredocBody{delim: d.delim, body: body.String(), ended: ended})
	}
	return true
}

// heredoc answers the body of the line's first unread here-document with
// delimiter delim (empty when there is none), and marks it read.
func (e *shellEnv) heredoc(delim string) string {
	for i, h := range e.heredocs {
		if h.delim == delim {
			e.heredocs = append(e.heredocs[:i:i], e.heredocs[i+1:]...)
			return h.body
		}
	}
	return ""
}

// wait pauses as a command would, for at most what is left of the
// session's delay budget, and returns at once when the session ends.
func (e *shellEnv) wait(d time.Duration) {
	if d <= 0 || e.delayLeft <= 0 || e.gone() {
		return
	}
	d = min(d, e.delayLeft)
	e.delayLeft -= d
	t := time.NewTimer(d)
	defer t.Stop()
	e.idle(func() {
		if e.Ctx == nil {
			<-t.C
			return
		}
		select {
		case <-t.C:
		case <-e.Ctx.Done():
		}
	})
}

// gone reports whether the session has ended: its client went away, or it
// spent its work budget.
func (e *shellEnv) gone() bool { return e.dropped || e.Ctx != nil && e.Ctx.Err() != nil }

// shellWidth is a terminal's width as the shell takes it: 80 when it is
// not one a terminal has.
func shellWidth(w int) int {
	if w < 20 || w > 500 {
		return 80
	}
	return w
}

// shellInputTap sees a session's input on its way to the shell; Task 11
// records through it.
var shellInputTap = func(r io.Reader) io.Reader { return r }

// runShell is the SSH server's session handler: it builds the session's
// shellEnv, runs it, and ends the session with its status.
func runShell(s glssh.Session, cfg sshConfig, report Reporter) {
	env := newShellEnv(s.User(), cfg.Host)
	env.FS = cfg.FS
	env.Seed = cfg.Seed
	env.RemoteIP = addrIP(s.RemoteAddr())
	env.RemotePort = addrPort(s.RemoteAddr())
	env.LocalPort = cfg.LocalPort
	env.Stderr = s.Stderr()
	env.Ctx = s.Context()
	pty, _, isPty := s.Pty()
	env.PTY = isPty
	if isPty {
		env.Term = shellTerm(pty.Term)
		env.Width = shellWidth(pty.Window.Width)
		// The width window-change requests set (sshFilterSessionRequests
		// keeps it: the library's own channel for them is not read).
		if live := sshSessionWidth(s); live != nil {
			live.CompareAndSwap(0, int64(pty.Window.Width))
			env.LiveWidth = live
		}
	}
	script := s.RawCommand()
	env.Exec = script != ""
	env.PIDs = cfg.PIDs
	env.Gate = cfg.Lines
	if isPty && cfg.Logins != nil {
		at := env.Now().UTC()
		prev := cfg.Logins.record(env.User, at, shellLastFrom(env.Seed, env.RemoteIP))
		env.LastLogin, env.LastFrom, env.LastEnd = prev.at, prev.from, prev.end
		defer cfg.Logins.end(env.User, at, time.Now().UTC)
	}
	login := reportName(s.User())
	status := runShellIO(env, script, shellInputTap(s), s, func(ev shellEvent) {
		detail := map[string]interface{}{"event": ev.Event}
		for k, v := range ev.Detail {
			detail[k] = v
		}
		detail["user"] = login
		severity := "high"
		switch ev.Event {
		case "session_truncated":
			severity = "medium"
			log.Printf("[ssh] session %s of user=%q from %s: %v past its limit, no longer reported", env.Session, login, env.RemoteIP, ev.Detail["reason"])
		case "sudo_password":
			pw, _ := ev.Detail["password"].(string)
			log.Printf("[ssh] sudo password user=%q pass_len=%d from %s", login, len(pw), env.RemoteIP)
		case "file_read":
			log.Printf("[ssh] file read file=%q user=%q seq=%v from %s", ev.Detail["file"], login, ev.Detail["seq"], env.RemoteIP)
		default:
			log.Printf("[ssh] command user=%q seq=%v %q from %s", login, ev.Detail["seq"], ev.logged, env.RemoteIP)
		}
		report(Trigger{
			Sensor:   "ssh",
			TokenID:  cfg.TokenID,
			Severity: severity,
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
	})
	if env.dropped {
		// Past its work budget: the connection drops, with no exit status.
		if c := sshConnOf(s.Context()); c != nil && c.raw != nil {
			_ = c.raw.Close()
		}
		_ = s.Close()
		return
	}
	_ = s.Exit(status)
}

// shellLogins is a sensor's record of the last login of each user, so a
// second login shows the first one's time and address, as sshd shows it.
// It lives as long as the sensor and holds at most shellMaxLogins users.
type shellLogins struct {
	mu   sync.Mutex
	last map[string]shellLogin
}

type shellLogin struct {
	at, end time.Time
	from    string
}

const shellMaxLogins = 64

func newShellLogins() *shellLogins { return &shellLogins{last: map[string]shellLogin{}} }

// swap records a login of user at from (an address shellLastFrom made), and
// answers the one before it (zero when there was none).
func (l *shellLogins) swap(user string, at time.Time, from string) (time.Time, string) {
	prev := l.record(user, at, from)
	return prev.at, prev.from
}

// record is swap, answering the previous login whole.
func (l *shellLogins) record(user string, at time.Time, from string) shellLogin {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev, seen := l.last[user]
	if seen || len(l.last) < shellMaxLogins {
		l.last[user] = shellLogin{at: at, from: from}
	}
	return prev
}

// end records when user's login made at ended, unless a later one has
// taken its place.
func (l *shellLogins) end(user string, at time.Time, now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if rec, ok := l.last[user]; ok && rec.at.Equal(at) {
		rec.end = now()
		l.last[user] = rec
	}
}

// shellPIDs hands out a sensor's process ids. Each is above the last one
// given and above what the host's own activity since boot would have
// reached by now, so ids rise between logins as on a real host and none
// repeats within a run. With a key store they also go on rising across a
// restart: when the ids reserved there run out, a new reservation is
// written ahead of the last id by twice the ids handed out per second
// (from shellPIDBlock to shellPIDMaxBlock), at most once a second and
// never while the lock is held; a restart starts above the last
// reservation for the same boot. Ids handed out past a reservation in the
// second before the next write may repeat after a restart.
type shellPIDs struct {
	mu       sync.Mutex
	boot     time.Time
	last     int
	ks       KeyStore // nil: none, ids start again at a restart
	name     string   // the reservation's name in ks
	reserved int      // ids up to this are reserved in ks for boot
	// What ks held at the start: the reservation's boot and top.
	storedBoot int64
	storedTop  int
	writing    bool             // a write to ks is under way
	wroteAt    time.Time        // when the last one began
	wroteLast  int              // the last id then
	clock      func() time.Time // time.Now; tests set it
}

// shellPIDMax is the kernel's pid_max on a 64-bit Ubuntu.
const shellPIDMax = 4194304

// The ids one reservation covers, at least and at most.
const (
	shellPIDBlock    = 4096
	shellPIDMaxBlock = 1 << 18
)

func newShellPIDs() *shellPIDs { return &shellPIDs{clock: time.Now} }

// newStoredPIDs keeps its reservations in ks under name, reading the last
// one now.
func newStoredPIDs(ks KeyStore, name string) *shellPIDs {
	p := &shellPIDs{ks: ks, name: name, clock: time.Now}
	raw, _, err := ks.LoadOrCreate(name, func() ([]byte, error) { return []byte("0 0"), nil })
	if err == nil {
		var boot int64
		var top int
		if n, _ := fmt.Sscanf(string(raw), "%d %d", &boot, &top); n == 2 && top >= 0 && top <= shellPIDMax {
			p.storedBoot, p.storedTop = boot, top
		}
	}
	return p
}

// take answers the next id for e, gap ids after the last one.
func (p *shellPIDs) take(e *shellEnv, gap int) int {
	p.mu.Lock()
	if boot := e.boot(); !boot.Equal(p.boot) {
		p.boot, p.last, p.reserved = boot, 0, 0
		if p.storedBoot == boot.Unix() {
			p.last = p.storedTop
		}
	}
	p.last = max(p.last, e.pidFloor())
	p.last += max(gap, 1)
	if p.last > shellPIDMax {
		p.last = 300 + gap // the kernel starts over above its own
		p.reserved = 0
	}
	id := p.last
	var write []byte
	if now := p.clock(); p.ks != nil && !p.writing && p.last >= p.reserved && (p.wroteAt.IsZero() || now.Sub(p.wroteAt) >= time.Second) {
		block := shellPIDBlock
		if !p.wroteAt.IsZero() {
			rate := float64(p.last-p.wroteLast) / now.Sub(p.wroteAt).Seconds()
			block = int(min(max(2*rate, shellPIDBlock), shellPIDMaxBlock))
		}
		p.reserved = p.last + block
		p.writing, p.wroteAt, p.wroteLast = true, now, p.last
		write = []byte(fmt.Sprintf("%d %d", p.boot.Unix(), p.reserved))
	}
	p.mu.Unlock()
	if write != nil {
		// A failed write costs only the continuity across a restart.
		_ = p.ks.Replace(p.name, write)
		p.mu.Lock()
		p.writing = false
		p.mu.Unlock()
	}
	return id
}

// startProcesses gives the session its processes: sshd's privileged
// child (not for root), the user's systemd and sshd's child, and bash.
func (e *shellEnv) startProcesses() {
	if e.PIDs == nil {
		e.PIDs = newShellPIDs()
	}
	gap := 3 + e.seedN(fmt.Sprintf("session-gap/%d", e.PIDs.peek()), 40)
	if e.UID != 0 {
		e.pid.priv = e.PIDs.take(e, gap)
		gap = 2 + e.seedN("manager-gap", 3)
	}
	e.pid.manager = e.PIDs.take(e, gap)
	e.pid.sdpam = e.PIDs.take(e, 1)
	e.pid.child = e.PIDs.take(e, 1+e.seedN("child-gap", 3))
	e.pid.bash = e.PIDs.take(e, 1)
	e.lastPID = e.pid.bash
}

// peek answers the last id given.
func (p *shellPIDs) peek() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// fork answers the id of a new process of the session.
func (e *shellEnv) fork() int {
	e.lastPID = e.PIDs.take(e, 1)
	return e.lastPID
}
