// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	glssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// The SSH sensor is not a stepping stone: it opens no connection for a
// client, listens on nothing for one, and forwards no agent, X11 display or
// subsystem. Each such request is refused as an OpenSSH server that does
// not allow it refuses it, and reported as forward_refused.

const (
	// sshMaxRefusalReports is how many refusals one connection reports;
	// every one after them is refused all the same.
	sshMaxRefusalReports = 16
	// sshMaxEnvRequests is how many env requests one session takes; the
	// library keeps every one it accepts.
	sshMaxEnvRequests = 16
	// sshMaxTarget is the most bytes of a refused target reported.
	sshMaxTarget = 300
	// sshMaxSensorSessions is how many session channels one sensor holds
	// open, its connections together.
	sshMaxSensorSessions = 128
	// sshMaxSessions is how many session channels one connection holds
	// open at once, as OpenSSH's MaxSessions.
	sshMaxSessions = 10
	// sshMaxSessionInput is how much of a session's input waits to be
	// read; what arrives past it is dropped.
	sshMaxSessionInput = 64 << 10
	// sshInternalRequest is the type a request the filter refuses is
	// passed on to the library under: one it does not know, so it answers
	// false in turn.
	sshInternalRequest = "refused"
	// sshWidthEnv is the name of the variable the filter sets in a
	// session's environment (through the library's own env request,
	// before any of the client's) to name the width its window-change
	// requests keep: not a name a client can send, and shown nowhere.
	sshWidthEnv = "\x00window"
)

// sshWidths are the widths of a connection's sessions, by the name the
// filter gave each.
type sshWidths struct {
	mu   sync.Mutex
	next int
	by   map[string]*atomic.Int64
}

// add makes a session's width, and answers its name.
func (w *sshWidths) add() (string, *atomic.Int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.by == nil {
		w.by = map[string]*atomic.Int64{}
	}
	w.next++
	name := strconv.Itoa(w.next)
	v := &atomic.Int64{}
	w.by[name] = v
	return name, v
}

func (w *sshWidths) get(name string) *atomic.Int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.by[name]
}

func (w *sshWidths) drop(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.by, name)
}

// sshSessionWidth answers the width the filter keeps for a session, or
// nil.
func sshSessionWidth(s glssh.Session) *atomic.Int64 {
	c := sshConnOf(s.Context())
	if c == nil {
		return nil
	}
	for _, kv := range s.Environ() {
		if name, ok := strings.CutPrefix(kv, sshWidthEnv+"="); ok {
			return c.widths.get(name)
		}
	}
	return nil
}

// sshRefuseChannel refuses a channel the sensor does not serve (a
// direct-tcpip connection to somewhere, a tunnel, anything but a session)
// and reports it. Nothing is dialled.
func sshRefuseChannel(srv *glssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx glssh.Context) {
	guardSSH(ctx, func() {
		kind := newChan.ChannelType()
		sshReportRefusal(ctx, kind, sshForwardTarget(kind, newChan.ExtraData()))
	})
	_ = newChan.Reject(gossh.Prohibited, "open failed")
}

// sshRefuseGlobal refuses a forwarding request (a port or a socket to
// listen on for the client, or its cancellation) and reports it.
func sshRefuseGlobal(ctx glssh.Context, srv *glssh.Server, req *gossh.Request) (bool, []byte) {
	guardSSH(ctx, func() {
		sshReportRefusal(ctx, req.Type, sshForwardTarget(req.Type, req.Payload))
	})
	return false, nil
}

// sshForwardTarget is the place a forwarding request names, as host:port
// or a socket path, or "" when its payload does not parse or kind names
// none: the destination of a direct-tcpip channel (RFC 4254 section 7.2),
// the bind address of a tcpip-forward or its cancellation (section 7.1),
// the socket path of a streamlocal-forward@openssh.com or a
// direct-streamlocal@openssh.com channel (OpenSSH's PROTOCOL, 2.4 and
// 2.5: the path, then fields that are not read).
func sshForwardTarget(kind string, payload []byte) string {
	switch kind {
	case "direct-tcpip":
		var p struct {
			Host     string
			Port     uint32
			OrigHost string
			OrigPort uint32
		}
		if gossh.Unmarshal(payload, &p) != nil {
			return ""
		}
		return net.JoinHostPort(p.Host, strconv.FormatUint(uint64(p.Port), 10))
	case "tcpip-forward", "cancel-tcpip-forward":
		var p struct {
			Addr string
			Port uint32
		}
		if gossh.Unmarshal(payload, &p) != nil {
			return ""
		}
		return net.JoinHostPort(p.Addr, strconv.FormatUint(uint64(p.Port), 10))
	case "streamlocal-forward@openssh.com", "direct-streamlocal@openssh.com":
		var p struct {
			Path string
			Rest []byte `ssh:"rest"`
		}
		if gossh.Unmarshal(payload, &p) != nil {
			return ""
		}
		return p.Path
	}
	return ""
}

// sshSessionChannel serves a session as the library does, through a
// filter on its requests (sshFilterSessionRequests) and with its input
// bounded (sshBoundedChannel). A connection holds at most sshMaxSessions
// sessions open, and the sensor sshMaxSensorSessions; one more is
// refused (prohibited past the connection's, as OpenSSH at MaxSessions;
// resource shortage past the sensor's, as a server out of them), and
// reported once a connection.
func sshSessionChannel(srv *glssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx glssh.Context) {
	c := sshConnOf(ctx)
	if c != nil {
		if c.sessions.Add(1) > sshMaxSessions {
			c.sessions.Add(-1)
			if c.sessionsRefused.CompareAndSwap(false, true) {
				guardSSH(ctx, func() { sshReportRefusal(ctx, "session", "") })
			}
			_ = newChan.Reject(gossh.Prohibited, "open failed")
			return
		}
		defer c.sessions.Add(-1)
		if c.sensorSessions != nil {
			if c.sensorSessions.Add(1) > sshMaxSensorSessions {
				c.sensorSessions.Add(-1)
				if c.sessionsRefused.CompareAndSwap(false, true) {
					guardSSH(ctx, func() { sshReportRefusal(ctx, "session", "") })
				}
				_ = newChan.Reject(gossh.ResourceShortage, "open failed")
				return
			}
			defer c.sensorSessions.Add(-1)
		}
	}
	fc := &sshFilteredChannel{NewChannel: newChan, ctx: ctx}
	if c != nil {
		fc.widthName, fc.width = c.widths.add()
		defer c.widths.drop(fc.widthName)
	}
	guardSSH(ctx, func() {
		glssh.DefaultSessionHandler(srv, conn, fc, ctx)
	})
}

// sshFilteredChannel is a session channel request whose Accept hands the
// library the channel, its input bounded, and the filtered requests.
type sshFilteredChannel struct {
	gossh.NewChannel
	ctx       glssh.Context
	widthName string        // the session's name for its width; "": none
	width     *atomic.Int64 // the columns the last window-change gave
}

func (c *sshFilteredChannel) Accept() (gossh.Channel, <-chan *gossh.Request, error) {
	ch, in, err := c.NewChannel.Accept()
	if err != nil {
		return nil, nil, err
	}
	out := make(chan *gossh.Request)
	go guardSSH(c.ctx, func() {
		if c.width != nil {
			// The session's environment names its width first.
			name := gossh.Marshal(struct{ Key, Value string }{sshWidthEnv, c.widthName})
			select {
			case out <- &gossh.Request{Type: "env", Payload: name}:
			case <-c.ctx.Done():
				close(out)
				return
			}
		}
		sshFilterSessionRequests(c.ctx, in, out, c.width)
	})
	return newSSHBoundedChannel(ch, func(fn func()) { guardSSH(c.ctx, fn) }), out, nil
}

// sshFilterSessionRequests passes the requests of in to out, in order,
// and closes out when in closes or the connection ends.
//
//   - Agent and X11 forwarding are reported, and passed on as
//     sshInternalRequest: the library answers false, after its answers to
//     the requests before them. (Replies carry no id: answered here, a
//     refusal could overtake the library's answer to an earlier request,
//     and OpenSSH sends pty-req and x11-req back to back.) The library
//     would accept an agent request, and has no hook for X11.
//   - An env request past sshMaxEnvRequests is passed on the same way.
//   - A window-change is answered here, true, as OpenSSH answers it, and
//     not passed on: the library hands a new size to a channel of one that
//     no handler here reads, and waits, which would stop the session's
//     requests for good. To keep the order, a no-op request (one that
//     wants no reply) goes to the library first: once it takes that one,
//     it has answered every request before it.
func sshFilterSessionRequests(ctx glssh.Context, in <-chan *gossh.Request, out chan<- *gossh.Request, width *atomic.Int64) {
	defer close(out)
	pass := func(req *gossh.Request) bool {
		select {
		case out <- req:
			return true
		case <-ctx.Done():
			return false
		}
	}
	envs := 0
	for req := range in {
		switch req.Type {
		case "auth-agent-req@openssh.com":
			sshReportRefusal(ctx, "agent", "")
			req.Type = sshInternalRequest
		case "x11-req":
			// The payload holds the client's X11 cookie: not reported.
			sshReportRefusal(ctx, "x11", "")
			req.Type = sshInternalRequest
		case "env":
			if envs++; envs > sshMaxEnvRequests {
				req.Type = sshInternalRequest
			}
		case "window-change":
			var size struct{ Cols, Rows, Width, Height uint32 }
			if width != nil && gossh.Unmarshal(req.Payload, &size) == nil && size.Cols > 0 && size.Cols < 1<<16 {
				width.Store(int64(size.Cols))
			}
			if !pass(&gossh.Request{Type: sshInternalRequest}) {
				return
			}
			_ = req.Reply(true, nil)
			continue
		}
		if !pass(req) {
			return
		}
	}
}

// sshBoundedChannel is a session channel whose input is read as it
// arrives, so the library's buffer for it (up to its 2 MiB window, which
// it does not let a server change) stays near empty: at most
// sshMaxSessionInput bytes wait here to be read, and what arrives past
// that is dropped. Extended input, which nothing reads, is dropped.
type sshBoundedChannel struct {
	gossh.Channel
	mu   sync.Mutex
	more *sync.Cond
	buf  []byte
	err  error // why the input ended
}

func newSSHBoundedChannel(ch gossh.Channel, guard func(func())) *sshBoundedChannel {
	b := &sshBoundedChannel{Channel: ch}
	b.more = sync.NewCond(&b.mu)
	go guard(b.fill)
	go guard(func() { _, _ = io.Copy(io.Discard, ch.Stderr()) })
	return b
}

// fill reads the channel's input until it ends. If it ends early (a
// panic in a read), Read answers io.EOF.
func (b *sshBoundedChannel) fill() {
	var err error
	defer func() {
		if err == nil {
			err = io.EOF
		}
		b.mu.Lock()
		b.err = err
		b.more.Broadcast()
		b.mu.Unlock()
	}()
	p := make([]byte, 32<<10)
	for {
		var n int
		n, err = b.Channel.Read(p)
		if n > 0 {
			b.mu.Lock()
			if room := sshMaxSessionInput - len(b.buf); room > 0 {
				b.buf = append(b.buf, p[:min(n, room)]...)
				b.more.Broadcast()
			}
			b.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// Read answers the input that is waiting, or waits for some.
func (b *sshBoundedChannel) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.buf) == 0 && b.err == nil {
		b.more.Wait()
	}
	if len(b.buf) == 0 {
		return 0, b.err
	}
	n := copy(p, b.buf)
	b.buf = append(b.buf[:0], b.buf[n:]...)
	return n, nil
}

// sshReportRefusal reports one refused request of the connection of ctx,
// unless it has reported sshMaxRefusalReports already. kind and target
// are client text, reported cleaned and capped. Callers hold guardSSH.
func sshReportRefusal(ctx glssh.Context, kind, target string) {
	c := sshConnOf(ctx)
	if c == nil || c.refusals.Add(1) > sshMaxRefusalReports {
		return
	}
	user := reportName(ctx.User())
	kind = reportName(kind)
	detail := map[string]interface{}{
		"event":     "forward_refused",
		"kind":      kind,
		"user":      user,
		"source_ip": addrIP(ctx.RemoteAddr()),
	}
	if target != "" {
		target = reportText(target, sshMaxTarget)
		detail["target"] = target
	}
	log.Printf("[ssh] refused %s %q user=%q from %s", kind, target, user, detail["source_ip"])
	c.report(Trigger{
		Sensor:   "ssh",
		TokenID:  c.tokenID,
		Severity: "high",
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})
}
