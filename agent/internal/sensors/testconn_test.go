// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"flag"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// scriptConnWriteCap bounds what a scriptConn keeps of the handler's
// writes, so a handler that loops on Write cannot exhaust memory in a fuzz
// run.
const scriptConnWriteCap = 1 << 20

// scriptConn is a net.Conn that plays a fixed client script: reads return
// the input and then io.EOF, writes are kept for inspection, deadlines do
// nothing. It lets a protocol handler run without a socket.
type scriptConn struct {
	mu      sync.Mutex
	in      []byte
	written []byte
	closed  bool
}

func newScriptConn(input []byte) *scriptConn {
	return &scriptConn{in: append([]byte(nil), input...)}
}

func (c *scriptConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if len(c.in) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.in)
	c.in = c.in[n:]
	return n, nil
}

func (c *scriptConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if room := scriptConnWriteCap - len(c.written); room > 0 {
		keep := p
		if len(keep) > room {
			keep = keep[:room]
		}
		c.written = append(c.written, keep...)
	}
	return len(p), nil
}

// Written returns a copy of everything the handler wrote, up to 1 MiB.
func (c *scriptConn) Written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.written...)
}

func (c *scriptConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *scriptConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 445}
}

func (c *scriptConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000}
}

func (c *scriptConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptConn) SetWriteDeadline(time.Time) error { return nil }

// updateFixtures makes the real-client tests rewrite their testdata from
// what the client sent.
var updateFixtures = flag.Bool("update-fixtures", false, "rewrite testdata from the real clients")

// teeRecordCap bounds what a teeConn keeps of what it read.
const teeRecordCap = 1 << 20

// teeConn is a net.Conn that keeps a copy of everything Read returned, up
// to 1 MiB, so a test can save what a real client sent.
type teeConn struct {
	net.Conn
	mu       sync.Mutex
	recorded []byte
}

func newTeeConn(c net.Conn) *teeConn { return &teeConn{Conn: c} }

func (c *teeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if room := teeRecordCap - len(c.recorded); room > 0 {
			keep := p[:n]
			if len(keep) > room {
				keep = keep[:room]
			}
			c.recorded = append(c.recorded, keep...)
		}
		c.mu.Unlock()
	}
	return n, err
}

// Recorded returns a copy of what Read returned, up to 1 MiB.
func (c *teeConn) Recorded() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.recorded...)
}

// triggerLog collects what a handler reports.
type triggerLog struct {
	mu       sync.Mutex
	triggers []Trigger
}

func (l *triggerLog) report(t Trigger) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.triggers = append(l.triggers, t)
}

func (l *triggerLog) all() []Trigger {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Trigger(nil), l.triggers...)
}

// funcSensor is a test sensor whose Start is a closure.
type funcSensor struct {
	name  string
	start func(ctx context.Context, cfg map[string]interface{}, report Reporter) error
}

func (s funcSensor) Name() string { return s.name }

func (s funcSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	return s.start(ctx, cfg, report)
}

// registerFunc installs a test sensor under name for the duration of the
// test. Unlike Register it tolerates a name left over from an earlier run
// of the same test (go test -count=N), and it stops the generation and
// removes the sensor when the test ends.
func registerFunc(t *testing.T, name string, start func(ctx context.Context, cfg map[string]interface{}, report Reporter) error) {
	t.Helper()
	mu.Lock()
	registry[name] = funcSensor{name: name, start: start}
	mu.Unlock()
	t.Cleanup(func() {
		StopAll()
		mu.Lock()
		delete(registry, name)
		mu.Unlock()
	})
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
