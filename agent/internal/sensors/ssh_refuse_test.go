// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	glssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// refusals answers the forward_refused triggers reported so far.
func refusals(l *triggerLog) []Trigger {
	var out []Trigger
	for _, tr := range l.all() {
		if tr.Detail["event"] == "forward_refused" {
			out = append(out, tr)
		}
	}
	return out
}

func directTCPIPPayload(host string, port uint32) []byte {
	return gossh.Marshal(struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}{host, port, "127.0.0.1", 40000})
}

func TestSSHForwardingIsRefusedAndReported(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)

	// L stands for somewhere the intruder wants to reach.
	l := listenLoopback(t)
	if _, err := client.Dial("tcp", l.Addr().String()); err == nil || !strings.Contains(err.Error(), "prohibited") {
		t.Fatalf("direct-tcpip: %v, want administratively prohibited", err)
	}
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(300 * time.Millisecond))
	if c, err := l.Accept(); err == nil {
		_ = c.Close()
		t.Fatal("the sensor dialled the target")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("accept: %v", err)
	}

	if _, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("tcpip-forward was granted")
	}

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if ok, err := session.SendRequest("auth-agent-req@openssh.com", true, nil); ok || err != nil {
		t.Fatalf("agent forwarding: %v, %v; want false, nil", ok, err)
	}
	x11 := gossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		ScreenNumber     uint32
	}{false, "MIT-MAGIC-COOKIE-1", strings.Repeat("0", 32), 0})
	if ok, err := session.SendRequest("x11-req", true, x11); ok || err != nil {
		t.Fatalf("x11: %v, %v; want false, nil", ok, err)
	}
	if err := session.RequestSubsystem("sftp"); err == nil {
		t.Fatal("the sftp subsystem was granted")
	}
	if _, _, err := client.OpenChannel("tun@openssh.com", nil); err == nil {
		t.Fatal("a tun channel was opened")
	} else {
		var open *gossh.OpenChannelError
		if !errors.As(err, &open) || open.Reason != gossh.Prohibited || open.Message != "open failed" {
			t.Fatalf("tun@openssh.com: %v, want prohibited, open failed", err)
		}
	}

	want := []struct{ kind, target string }{
		{"direct-tcpip", l.Addr().String()},
		{"tcpip-forward", "127.0.0.1:0"},
		{"agent", ""},
		{"x11", ""},
		{"subsystem", "sftp"},
		{"tun@openssh.com", ""},
	}
	got := refusals(triggers)
	if len(got) != len(want) {
		t.Fatalf("%d refusals reported, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		d := got[i].Detail
		target, _ := d["target"].(string)
		if d["kind"] != w.kind || target != w.target || d["user"] != "alice" || d["source_ip"] != "127.0.0.1" ||
			got[i].Severity != "high" || got[i].Sensor != "ssh" || got[i].TokenID != "tok" {
			t.Errorf("refusal %d = %+v, want kind %q target %q", i, got[i], w.kind, w.target)
		}
		if d["x11"] != nil || strings.Contains(target, "MIT-MAGIC") {
			t.Errorf("refusal %d carries the X11 cookie: %+v", i, d)
		}
	}
}

// Refusals are reported up to sshMaxRefusalReports a connection; all are
// refused.
func TestSSHRefusalReportsAreCappedPerConnection(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	for i := 0; i < 20; i++ {
		if _, _, err := client.OpenChannel("direct-tcpip", directTCPIPPayload("192.0.2.10", 3389)); err == nil {
			t.Fatalf("open %d was accepted", i)
		}
	}
	if got := refusals(triggers); len(got) != sshMaxRefusalReports {
		t.Fatalf("%d reported, want %d", len(got), sshMaxRefusalReports)
	}
	// A new connection has its own count.
	other := sshLogin(t, addr)
	if _, _, err := other.OpenChannel("direct-tcpip", directTCPIPPayload("192.0.2.10", 22)); err == nil {
		t.Fatal("accepted")
	}
	if got := refusals(triggers); len(got) != sshMaxRefusalReports+1 {
		t.Fatalf("%d reported after a second connection, want %d", len(got), sshMaxRefusalReports+1)
	}
}

// A target is client text: reported cleaned and at most 300 bytes.
func TestSSHRefusedTargetIsCleanAndCapped(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	if _, _, err := client.OpenChannel("direct-tcpip", directTCPIPPayload("h\x01"+strings.Repeat("a", 400), 22)); err == nil {
		t.Fatal("accepted")
	}
	if _, _, err := client.OpenChannel("direct-tcpip", []byte{0, 0, 0, 9, 'x'}); err == nil {
		t.Fatal("a malformed open was accepted")
	}
	got := refusals(triggers)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	target, _ := got[0].Detail["target"].(string)
	if len(target) != sshMaxTarget || !strings.HasPrefix(target, "h?aaa") {
		t.Errorf("target %q (%d bytes)", target, len(target))
	}
	if got[1].Detail["kind"] != "direct-tcpip" || got[1].Detail["target"] != nil {
		t.Errorf("a malformed open: %+v", got[1].Detail)
	}
}

func TestSSHAKeepaliveGetsAReplyAndNoReport(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	ok, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
	if ok || err != nil {
		t.Fatalf("keepalive: %v, %v; want false, nil", ok, err)
	}
	for _, tr := range triggers.all() {
		if tr.Detail["event"] != "credential_attempt" {
			t.Fatalf("a keepalive was reported: %+v", tr)
		}
	}
}

func TestSSHEnvRequestsAreCapped(t *testing.T) {
	addr, _ := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for i := 1; i <= 20; i++ {
		err := session.Setenv("V", "x")
		if i <= sshMaxEnvRequests && err != nil {
			t.Fatalf("env %d refused: %v", i, err)
		}
		if i > sshMaxEnvRequests && err == nil {
			t.Fatalf("env %d accepted", i)
		}
	}
	if err := session.Shell(); err != nil {
		t.Fatalf("the session no longer opens: %v", err)
	}
}

// A client that resizes its terminal again and again keeps its session:
// the library would wait on the second new size until the sensor stops.
// Refusals between the resizes are answered in turn.
func TestSSHWindowChangesDoNotStallTheSession(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 40; i++ {
			size := gossh.Marshal(struct{ Cols, Rows, Width, Height uint32 }{uint32(80 + i), 24, 0, 0})
			if ok, err := session.SendRequest("window-change", true, size); !ok || err != nil {
				done <- fmt.Errorf("window-change %d: %v, %v", i, ok, err)
				return
			}
			if i%10 == 0 {
				if ok, err := session.SendRequest("auth-agent-req@openssh.com", true, nil); ok || err != nil {
					done <- fmt.Errorf("agent request after window-change %d: %v, %v", i, ok, err)
					return
				}
			}
		}
		done <- session.Shell()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session stopped answering after a window change")
	}
	if n := len(refusals(triggers)); n != 4 {
		t.Errorf("%d refusals reported, want the 4 agent requests", n)
	}
}

// filterTestContext is the connection context the request filter sees in
// a unit test: it ends with ctx and holds no connection state, so nothing
// is reported.
type filterTestContext struct {
	glssh.Context
	ctx context.Context
}

func (c filterTestContext) Done() <-chan struct{}         { return c.ctx.Done() }
func (c filterTestContext) Value(interface{}) interface{} { return nil }

// The filter answers nothing ahead of the library: what it refuses goes
// on, in its place, under a type the library answers false; a window
// change is preceded by a no-op the library must take first.
func TestSSHFilterPassesRefusalsOnInOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan *gossh.Request, 32)
	out := make(chan *gossh.Request)
	pty := &gossh.Request{Type: "pty-req"}
	x11 := &gossh.Request{Type: "x11-req"}
	agent := &gossh.Request{Type: "auth-agent-req@openssh.com"}
	in <- pty
	in <- x11
	in <- agent
	var envs []*gossh.Request
	for i := 0; i < sshMaxEnvRequests+1; i++ {
		envs = append(envs, &gossh.Request{Type: "env"})
		in <- envs[i]
	}
	in <- &gossh.Request{Type: "window-change"}
	shell := &gossh.Request{Type: "shell"}
	in <- shell
	close(in)
	go sshFilterSessionRequests(filterTestContext{ctx: ctx}, in, out)

	var got []*gossh.Request
	for req := range out {
		got = append(got, req)
	}
	want := append([]*gossh.Request{pty, x11, agent}, envs...)
	if len(got) != len(want)+2 {
		t.Fatalf("passed on %d requests, want %d", len(got), len(want)+2)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("request %d is %q, not the one sent in that place", i, got[i].Type)
		}
	}
	for i, typ := range []string{"pty-req", sshInternalRequest, sshInternalRequest} {
		if got[i].Type != typ {
			t.Errorf("request %d passed on as %q, want %q", i, got[i].Type, typ)
		}
	}
	for i, req := range envs {
		want := "env"
		if i >= sshMaxEnvRequests {
			want = sshInternalRequest
		}
		if req.Type != want {
			t.Errorf("env %d passed on as %q, want %q", i+1, req.Type, want)
		}
	}
	if b := got[len(want)]; b.Type != sshInternalRequest || b.WantReply {
		t.Errorf("before the window change: %+v, want a no-op", b)
	}
	if got[len(want)+1] != shell {
		t.Errorf("the shell request is not last")
	}
}

// When the connection ends while the library is not taking requests, the
// filter stops, closing what it hands the library, though its own input
// stays open.
func TestSSHFilterStopsWhenTheConnectionEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan *gossh.Request, 1)
	out := make(chan *gossh.Request)
	in <- &gossh.Request{Type: "pty-req"}
	cancel()
	go sshFilterSessionRequests(filterTestContext{ctx: ctx}, in, out)
	time.Sleep(50 * time.Millisecond) // the filter finds no taker and the connection gone
	select {
	case req, ok := <-out:
		if ok {
			t.Fatalf("passed on %q after the connection ended", req.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the filter is still running")
	}
}

// A connection holds at most sshMaxSessions sessions; one more is
// refused as OpenSSH refuses it, reported once, and further attempts hold
// nothing.
func TestSSHSessionsAreCappedPerConnection(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	var open []*gossh.Session
	for i := 0; i < sshMaxSessions; i++ {
		s, err := client.NewSession()
		if err != nil {
			t.Fatalf("session %d: %v", i+1, err)
		}
		open = append(open, s)
	}
	_, err := client.NewSession()
	var refused *gossh.OpenChannelError
	if !errors.As(err, &refused) || refused.Reason != gossh.Prohibited || refused.Message != "open failed" {
		t.Fatalf("session %d: %v, want prohibited, open failed", sshMaxSessions+1, err)
	}

	runtime.GC()
	before := runtime.NumGoroutine()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for i := 0; i < 300; i++ {
		if _, err := client.NewSession(); err == nil {
			t.Fatalf("attempt %d opened a session", i)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if after := runtime.NumGoroutine(); after > before+4 {
		t.Errorf("goroutines %d before 300 refused sessions, %d after", before, after)
	}
	if grew := int64(m1.HeapInuse) - int64(m0.HeapInuse); grew > 2<<20 {
		t.Errorf("the heap grew %d bytes over 300 refused sessions", grew)
	}
	got := refusals(triggers)
	if len(got) != 1 || got[0].Detail["kind"] != "session" {
		t.Fatalf("want one session refusal reported, got %+v", got)
	}

	// The cap is on sessions open at once: one closed makes room.
	_ = open[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s, err := client.NewSession()
		if err == nil {
			_ = s.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no room after a session closed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeSessionChannel is a channel whose input is data, then EOF.
type fakeSessionChannel struct {
	gossh.Channel
	in io.Reader
}

func (c fakeSessionChannel) Read(p []byte) (int, error) { return c.in.Read(p) }
func (c fakeSessionChannel) Stderr() io.ReadWriter      { return &bytes.Buffer{} }

// At most sshMaxSessionInput bytes of a session's input wait to be read;
// the rest is dropped, and the end of the input still arrives.
func TestSSHUnreadSessionInputIsBounded(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	b := newSSHBoundedChannel(fakeSessionChannel{in: bytes.NewReader(data)}, func(fn func()) { fn() })
	time.Sleep(100 * time.Millisecond) // the whole input arrives before anything is read
	got, err := io.ReadAll(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data[:sshMaxSessionInput]) {
		t.Fatalf("read %d bytes, want the first %d", len(got), sshMaxSessionInput)
	}
}

// A client may send far more than the library's 2 MiB window into a
// session nothing reads: it is taken and dropped, not held.
func TestSSHSessionInputIsTakenWhenUnread(t *testing.T) {
	addr, _ := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := stdin.Write(make([]byte, 8<<20))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("8 MiB into an unread session did not go through: the server holds it")
	}
}

// Client text in a refusal: an unknown channel type is reported cleaned
// and capped; a direct-streamlocal channel reports its socket path.
func TestSSHRefusalKindsAndSocketPathsAreClean(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	if _, _, err := client.OpenChannel("t\x01un"+strings.Repeat("x", 100), nil); err == nil {
		t.Fatal("accepted")
	}
	path := gossh.Marshal(struct {
		Path     string
		Reserved string
		Port     uint32
	}{"/run/do\x01cker.sock", "", 0})
	if _, _, err := client.OpenChannel("direct-streamlocal@openssh.com", path); err == nil {
		t.Fatal("accepted")
	}
	got := refusals(triggers)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if kind, _ := got[0].Detail["kind"].(string); len(kind) != maxReportName || !strings.HasPrefix(kind, "t?unxx") {
		t.Errorf("kind %q (%d bytes)", kind, len(kind))
	}
	if d := got[1].Detail; d["kind"] != "direct-streamlocal@openssh.com" || d["target"] != "/run/do?cker.sock" {
		t.Errorf("direct-streamlocal: %+v", d)
	}
}

// command_execution carries the command and the environment cleaned and
// capped.
func TestSSHCommandAndEnvAreReportedCleanAndCapped(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	client := sshLogin(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for i := 0; i < sshMaxEnvRequests; i++ {
		if err := session.Setenv(fmt.Sprintf("V%d", i), "\x1b"+strings.Repeat("e", 300)); err != nil {
			t.Fatal(err)
		}
	}
	_ = session.Run("echo \x1b[31m" + strings.Repeat("c", 600))
	var d map[string]interface{}
	for _, tr := range triggers.all() {
		if tr.Detail["event"] == "command_execution" {
			d = tr.Detail
		}
	}
	if d == nil {
		t.Fatal("no command_execution reported")
	}
	if cmd, _ := d["command"].(string); len(cmd) != sshMaxReportedCommand || !strings.HasPrefix(cmd, "echo ?[31mccc") {
		t.Errorf("command %q (%d bytes)", cmd, len(cmd))
	}
	env, _ := d["env"].([]string)
	if len(env) != sshMaxEnvRequests {
		t.Fatalf("env %q", env)
	}
	for _, kv := range env {
		if len(kv) != sshMaxReportedEnvVar || !strings.Contains(kv, "=?eee") {
			t.Errorf("env entry %q (%d bytes)", kv, len(kv))
		}
	}
	many := make([]string, 40)
	for i := range many {
		many[i] = "A=b"
	}
	if n := len(sshReportedEnv(many)); n != sshMaxReportedEnv {
		t.Errorf("%d env entries reported, want %d", n, sshMaxReportedEnv)
	}
}
