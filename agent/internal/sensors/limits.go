// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"net"
	"sync"
	"time"
)

// Limits on what one client can hold. Without them a scanner that opens
// connections and says nothing ties up a goroutine and a descriptor per
// connection, for as long as it likes.

// maxSensorConns is how many connections one TCP sensor serves at once.
// Further clients wait in the kernel's accept queue.
const maxSensorConns = 128

// defaultConnTotal is how long a connection may last in total, however
// active it is.
const defaultConnTotal = 60 * time.Second

// connTotal is defaultConnTotal; tests shorten it.
var connTotal = defaultConnTotal

// limitListener hands out at most n connections at a time: Accept waits
// for a free slot, and a connection frees its slot once, on Close. Closing
// the listener releases an Accept that is waiting for a slot.
func limitListener(ln net.Listener, n int) net.Listener {
	return &limitedListener{Listener: ln, slots: make(chan struct{}, n), done: make(chan struct{})}
}

type limitedListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}

func (l *limitedListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// capConn bounds c's life at hard: every Set*Deadline is clamped to hard
// (a zero time, meaning none, becomes hard), and the connection is closed
// at hard whatever it is doing.
func capConn(c net.Conn, hard time.Time) net.Conn {
	_ = c.SetDeadline(hard)
	return &cappedConn{
		Conn:  c,
		hard:  hard,
		timer: time.AfterFunc(time.Until(hard), func() { _ = c.Close() }),
	}
}

type cappedConn struct {
	net.Conn
	hard  time.Time
	timer *time.Timer
}

func (c *cappedConn) clamp(t time.Time) time.Time {
	if t.IsZero() || t.After(c.hard) {
		return c.hard
	}
	return t
}

func (c *cappedConn) SetDeadline(t time.Time) error { return c.Conn.SetDeadline(c.clamp(t)) }

func (c *cappedConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(c.clamp(t))
}

func (c *cappedConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(c.clamp(t))
}

func (c *cappedConn) Close() error {
	c.timer.Stop()
	return c.Conn.Close()
}

// cappedListener gives each connection it accepts connTotal to live, for
// servers (net/http) that run their own accept loop.
type cappedListener struct{ net.Listener }

func (l cappedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return capConn(c, time.Now().Add(connTotal)), nil
}
