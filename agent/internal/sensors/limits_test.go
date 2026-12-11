// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestTheLimitsAreTheSpecifiedOnes(t *testing.T) {
	if maxSensorConns != 128 {
		t.Errorf("maxSensorConns = %d, want 128", maxSensorConns)
	}
	if defaultConnTotal != 60*time.Second {
		t.Errorf("defaultConnTotal = %s, want 60s", defaultConnTotal)
	}
	if connTotal != defaultConnTotal {
		t.Errorf("connTotal = %s, want the default", connTotal)
	}
	if sshIdleTimeout != 30*time.Second || sshMaxTimeout != 300*time.Second {
		t.Errorf("ssh timeouts = %s idle, %s max; want 30s, 300s", sshIdleTimeout, sshMaxTimeout)
	}
}

func TestLimitListenerHoldsTheLineAtN(t *testing.T) {
	raw := listenLoopback(t)
	ln := limitListener(raw, 2)
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- c
		}
	}()
	next := func(within time.Duration) net.Conn {
		select {
		case c := <-accepted:
			return c
		case <-time.After(within):
			return nil
		}
	}

	for i := 0; i < 4; i++ {
		dial(t, raw.Addr().String())
	}
	first, second := next(2*time.Second), next(2*time.Second)
	if first == nil || second == nil {
		t.Fatal("the first two connections were not handed out")
	}
	if c := next(200 * time.Millisecond); c != nil {
		t.Fatal("a third connection was handed out while two slots are taken")
	}

	_ = first.Close()
	_ = first.Close() // a second Close must not free a second slot
	third := next(2 * time.Second)
	if third == nil {
		t.Fatal("closing a connection did not free its slot")
	}
	if c := next(200 * time.Millisecond); c != nil {
		t.Fatal("closing one connection twice freed two slots")
	}

	_ = second.Close()
	if next(2*time.Second) == nil {
		t.Fatal("the fourth connection was not handed out after a second slot freed")
	}
}

// Closing the listener must release an Accept that waits for a slot, or a
// sensor at its connection cap could never stop.
func TestLimitListenerCloseReleasesAWaitingAccept(t *testing.T) {
	raw := listenLoopback(t)
	ln := limitListener(raw, 1)
	dial(t, raw.Addr().String())
	if _, err := ln.Accept(); err != nil {
		t.Fatalf("accept: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = ln.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Accept on a closed listener returned no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept still waiting after Close")
	}
}

func TestCapConnClampsEveryDeadline(t *testing.T) {
	raw := listenLoopback(t)
	client := dial(t, raw.Addr().String())
	server, err := raw.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	c := capConn(server, time.Now().Add(100*time.Millisecond))
	defer c.Close()
	_ = c.SetDeadline(time.Time{})
	_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("read after a zero deadline: err %v after %s", err, time.Since(start))
	}
	_ = client
}

func TestAConnectionCannotOutliveItsTotal(t *testing.T) {
	saved := connTotal
	connTotal = 100 * time.Millisecond
	t.Cleanup(func() { connTotal = saved })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln := listenLoopback(t)
	ended := make(chan error, 1)
	handle := func(conn net.Conn, _ string, _ Reporter) {
		defer conn.Close()
		buf := make([]byte, 16)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(time.Hour))
			if _, err := conn.Read(buf); err != nil {
				ended <- err
				return
			}
		}
	}
	go func() { _ = serveListener(ctx, "test", ln, "", handle, func(Trigger) {}) }()

	c := dial(t, ln.Addr().String())
	// Keep the connection busy: activity must not extend its life.
	go func() {
		for i := 0; i < 50; i++ {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("handler ended without an error")
		}
	case <-time.After(time.Second):
		t.Fatal("the connection outlived its total by more than 900 ms")
	}
}

func TestSSHDropsASilentConnection(t *testing.T) {
	saved := sshIdleTimeout
	sshIdleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sshIdleTimeout = saved })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln := listenLoopback(t)
	signer := mustSSHHostSigner(t, keystore.Memory())
	go func() { _ = serveSSH(ctx, ln, sshConfig{Banner: "OpenSSH_9.6", Signer: signer}, func(Trigger) {}) }()

	c := dial(t, ln.Addr().String())
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	banner, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Fatalf("no SSH banner: %q, %v", banner, err)
	}
	// From here the client says nothing.
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = io.Copy(io.Discard, r)
	if err != nil {
		t.Fatalf("the server did not close a silent connection within 2s (%v after %s)", err, time.Since(start))
	}
}

func TestHTTPLoginReadsAtMost64KiBOfForm(t *testing.T) {
	var log triggerLog
	h := httpLoginHandler("tok", "Router Admin", false, log.report)

	post := func(form url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	post(url.Values{"username": {"admin"}, "password": {strings.Repeat("p", 1<<20)}})
	post(url.Values{"username": {"admin"}, "password": {"hunter2"}})

	triggers := log.all()
	if len(triggers) != 2 {
		t.Fatalf("want two reported attempts, got %d", len(triggers))
	}
	if n, _ := triggers[0].Detail["password_len"].(int); n >= 65536 {
		t.Fatalf("over-long form: password_len %d, want below 65536", n)
	}
	if u := triggers[1].Detail["username"]; u != "admin" {
		t.Fatalf("small form: username %v, want admin", u)
	}
	if n := triggers[1].Detail["password_len"]; n != 7 {
		t.Fatalf("small form: password_len %v, want 7", n)
	}
}
