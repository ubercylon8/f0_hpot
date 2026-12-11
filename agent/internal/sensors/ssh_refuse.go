// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"log"
	"net"
	"strconv"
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
)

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
// the socket path of a streamlocal-forward@openssh.com.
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
	case "streamlocal-forward@openssh.com":
		var p struct{ Path string }
		if gossh.Unmarshal(payload, &p) != nil {
			return ""
		}
		return p.Path
	}
	return ""
}

// sshSessionChannel serves a session as the library does, through a
// filter on its requests: agent and X11 forwarding are refused and
// reported there, env requests past sshMaxEnvRequests are refused, and
// window changes are answered there. The library would accept an agent
// request, and has no hook for X11.
func sshSessionChannel(srv *glssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx glssh.Context) {
	guardSSH(ctx, func() {
		glssh.DefaultSessionHandler(srv, conn, sshFilteredChannel{NewChannel: newChan, ctx: ctx}, ctx)
	})
}

// sshFilteredChannel is a session channel request whose Accept hands the
// library the channel and the filtered requests.
type sshFilteredChannel struct {
	gossh.NewChannel
	ctx glssh.Context
}

func (c sshFilteredChannel) Accept() (gossh.Channel, <-chan *gossh.Request, error) {
	ch, in, err := c.NewChannel.Accept()
	if err != nil {
		return nil, nil, err
	}
	out := make(chan *gossh.Request)
	go guardSSH(c.ctx, func() { sshFilterSessionRequests(c.ctx, in, out) })
	return ch, out, nil
}

// sshFilterSessionRequests passes the requests of in to out but those it
// refuses itself, and closes out when in closes or the connection ends.
func sshFilterSessionRequests(ctx glssh.Context, in <-chan *gossh.Request, out chan<- *gossh.Request) {
	defer close(out)
	envs := 0
	for req := range in {
		switch req.Type {
		case "auth-agent-req@openssh.com":
			sshReportRefusal(ctx, "agent", "")
			_ = req.Reply(false, nil)
			continue
		case "x11-req":
			// The payload holds the client's X11 cookie: not reported.
			sshReportRefusal(ctx, "x11", "")
			_ = req.Reply(false, nil)
			continue
		case "env":
			if envs++; envs > sshMaxEnvRequests {
				_ = req.Reply(false, nil)
				continue
			}
		case "window-change":
			// The library hands each new size to a channel of one that no
			// handler here reads, and waits: the second would stop the
			// session's requests, then the connection's, holding its slot
			// until the sensor stops. Answered as OpenSSH answers it.
			_ = req.Reply(true, nil)
			continue
		}
		select {
		case out <- req:
		case <-ctx.Done():
			return
		}
	}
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
