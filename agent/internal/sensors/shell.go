// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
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
	shellMaxLine      = 512       // bytes of one line, and of a reported command
	shellMaxCommands  = 64        // reports per session (command and sudo_password together)
	shellMaxOutput    = 256 << 10 // bytes written to the client per session
	shellMaxPerLine   = 16        // commands split from one line
	shellMaxSudoTries = 3
	// shellMaxSudoReports is how many sudo passwords one session reports:
	// three runs of sudo. Each is a captured credential; past these, sudo
	// still asks and still refuses.
	shellMaxSudoReports = 9
	// shellMaxHistory is how many lines `history` keeps, oldest dropped
	// first; their numbers go on counting.
	shellMaxHistory = 128
	// shellMaxPassword is the most bytes of a sudo password reported.
	shellMaxPassword = 128
)

// shellSudoDelay is how long sudo waits after a wrong password, as
// pam_unix does. Tests shorten it.
var shellSudoDelay = 2 * time.Second

// The persona the shell answers as. Ubuntu 24.04 ships OpenSSH 9.6, the
// default banner's version.
const (
	shellDistro  = "Ubuntu 24.04.1 LTS"
	shellKernel  = "6.8.0-45-generic"
	shellBuild   = "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"
	shellArch    = "x86_64"
	shellPath    = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
	shellDefHost = "ubuntu"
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
	// LastLogin and LastFrom are the previous login the banner shows;
	// zero: the last of the logins the seed places (lastLogin).
	LastLogin time.Time
	LastFrom  string
	// PIDs hands out the sensor's process ids; nil: the session's own.
	PIDs *shellPIDs
	// Stderr is where an exec, or a shell without a PTY, writes its
	// errors; nil: with the output. With a PTY both are the terminal.
	Stderr io.Writer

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
	read        DecoyFile // the configured file cat read, if hasRead
	hasRead     bool
	depth       int // the groups the command being run is in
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
	h := sha256.New()
	h.Write(e.Seed[:])
	h.Write([]byte(label))
	return int(binary.BigEndian.Uint32(h.Sum(nil)) % uint32(n))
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
	sudoReports int
	pending     *shellEvent // the command being run, until it is reported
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
	if env.Session == "" {
		var b [4]byte
		_, _ = rand.Read(b[:])
		env.Session = hex.EncodeToString(b[:])
	}
	if env.Width < 20 || env.Width > 500 {
		env.Width = 80
	}
	budget := &shellBudget{left: shellMaxOutput}
	s := &shellSession{env: env, out: &shellOutput{w: out, pty: env.PTY, budget: budget}, emit: emit}
	s.errw = s.out
	if env.Stderr != nil && !env.PTY {
		s.errw = &shellOutput{w: env.Stderr, budget: budget}
	}
	s.in = newLineReader(in, s.out, env.PTY)
	env.startProcesses()

	if script != "" {
		env.Exec = true
		env.script = reportText(script, shellMaxLine)
		commands := 0
		for _, line := range strings.Split(script, "\n") {
			if commands += len(splitCommands(truncateUTF8(line, shellMaxLine))); commands > 1 {
				env.execMany = true
				break
			}
		}
		for i, line := range strings.Split(script, "\n") {
			env.line = i + 1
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
			shellDistro, shellKernel, shellArch, env.motd(), at.UTC().Format("Mon Jan _2 15:04:05 2006"), from)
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
// (said once, then) or the client is gone.
func (s *shellSession) cut() bool {
	if s.out.budget.full {
		s.emit(s.event("session_truncated", map[string]interface{}{"reason": "output"}))
		return true
	}
	return s.out.err != nil || s.errw.err != nil
}

// runLine runs the commands of one line and answers the status of the
// last, whether one ran, and whether the session ends. Each command is
// reported, run or not (a command after && or || may not run).
func (s *shellSession) runLine(line string) (status int, ran, end bool) {
	e := s.env
	line = truncateUTF8(line, shellMaxLine)
	if strings.TrimSpace(line) != "" {
		e.History = append(e.History, line)
		if len(e.History) > shellMaxHistory {
			e.History = append(e.History[:0], e.History[1:]...)
			e.historyBase++
		}
	}
	status = e.status
	for _, item := range splitCommandList(line) {
		s.seq++
		ev := s.event("command", map[string]interface{}{
			"command": reportText(shellMaskPasswords(item.text), shellMaxLine),
			"seq":     s.seq,
			"pty":     e.PTY,
		})
		s.pending = &ev
		e.command = ev.Detail["command"].(string)
		if !(item.op == "&&" && status != 0 || item.op == "||" && status == 0) {
			e.hasRead = false
			status = s.runPipeline(item.text, nil, false, s.out, s.errw)
			e.status, ran = status, true
			if e.hasRead && s.pending != nil {
				s.pending.Detail["file"] = e.read.Name
				if e.read.ArtifactOf != "" {
					s.pending.Detail["artifact_of"] = e.read.ArtifactOf
				}
			}
		}
		s.flush()
		if s.cut() {
			return 1, true, true
		}
		if e.exitReq {
			return e.exitStatus, true, true
		}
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
func (s *shellSession) report(ev shellEvent) {
	if ev.Event == "sudo_password" {
		s.flush()
		if s.sudoReports >= shellMaxSudoReports {
			return
		}
		s.sudoReports++
		for k, v := range s.event("", map[string]interface{}{}).Detail {
			ev.Detail[k] = v
		}
	}
	if s.reported < shellMaxCommands {
		s.reported++
		s.emit(ev)
		return
	}
	if !s.cutCommands {
		s.cutCommands = true
		s.emit(s.event("session_truncated", map[string]interface{}{"reason": "commands"}))
	}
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
	pty, _, isPty := s.Pty()
	env.PTY = isPty
	if isPty {
		env.Term = shellTerm(pty.Term)
		env.Width = pty.Window.Width
	}
	script := s.RawCommand()
	env.Exec = script != ""
	env.PIDs = cfg.PIDs
	if isPty && cfg.Logins != nil {
		env.LastLogin, env.LastFrom = cfg.Logins.swap(env.User, env.Now().UTC(), shellLastFrom(env.Seed, env.RemoteIP))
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
		default:
			log.Printf("[ssh] command user=%q seq=%v %q from %s", login, ev.Detail["seq"], ev.Detail["command"], env.RemoteIP)
		}
		report(Trigger{
			Sensor:   "ssh",
			TokenID:  cfg.TokenID,
			Severity: severity,
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
	})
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
	at   time.Time
	from string
}

const shellMaxLogins = 64

func newShellLogins() *shellLogins { return &shellLogins{last: map[string]shellLogin{}} }

// swap records a login of user at from (an address shellLastFrom made), and
// answers the one before it (zero when there was none).
func (l *shellLogins) swap(user string, at time.Time, from string) (time.Time, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev, seen := l.last[user]
	if seen || len(l.last) < shellMaxLogins {
		l.last[user] = shellLogin{at: at, from: from}
	}
	return prev.at, prev.from
}

// shellPIDs hands out a sensor's process ids. Each is above the last one
// given and above what the host's own activity since boot would have
// reached by now, so ids rise between logins as on a real host and none
// repeats within a run.
type shellPIDs struct {
	mu   sync.Mutex
	boot time.Time
	last int
}

// shellPIDMax is the kernel's pid_max on a 64-bit Ubuntu.
const shellPIDMax = 4194304

func newShellPIDs() *shellPIDs { return &shellPIDs{} }

// take answers the next id for e, gap ids after the last one.
func (p *shellPIDs) take(e *shellEnv, gap int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if boot := e.boot(); !boot.Equal(p.boot) {
		p.boot, p.last = boot, 0
	}
	p.last = max(p.last, e.pidFloor())
	p.last += max(gap, 1)
	if p.last > shellPIDMax {
		p.last = 300 + gap // the kernel starts over above its own
	}
	return p.last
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
