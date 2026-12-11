// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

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
func TestSSHWindowChangesDoNotStallTheSession(t *testing.T) {
	addr, _ := sshTestServer(t, sshConfig{})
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
}
