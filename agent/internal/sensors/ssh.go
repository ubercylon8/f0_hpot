package sensors

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	glssh "github.com/gliderlabs/ssh"
)

// SSHSensor runs a low-interaction SSH honeypot: accepts any
// password-authenticated login, captures credentials and commands, and
// answers every command with a plausible empty result.
type SSHSensor struct{}

func (SSHSensor) Name() string { return "ssh" }

// SSH connections are held to these instead of connTotal: an interactive
// attacker typing commands is what the sensor wants to keep, so a session
// may run longer than a handshake honeypot's connection, but not idle and
// not forever. Tests shorten them.
var (
	sshIdleTimeout = 30 * time.Second
	sshMaxTimeout  = 300 * time.Second
)

func (SSHSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	port := intVal(cfg, "port", 2222)
	tokenID := str(cfg, "token_id", "")
	// The full identification line, as docs/AGENT-GUIDE.md documents it.
	banner := sshBanner(str(cfg, "banner", defaultSSHBanner))

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	log.Printf("[ssh] listening on :%d (accepts all credentials)", port)
	return serveSSH(ctx, ln, tokenID, banner, report)
}

// sshNetConnKey holds a connection's net.Conn in its gliderlabs context,
// so a handler that panics can close the connection it was serving.
type sshNetConnKey struct{}

// guardSSH runs one SSH handler under guardConn and, if it panicked,
// closes that connection.
func guardSSH(ctx context.Context, sctx glssh.Context, fn func()) {
	completed := false
	guardConn(ctx, "ssh", func() {
		fn()
		completed = true
	})
	if completed {
		return
	}
	if c, ok := sctx.Value(sshNetConnKey{}).(net.Conn); ok {
		_ = c.Close()
	}
}

// sshProtocolPrefix starts every SSH-2 identification line. The SSH
// library writes it itself before the server's version.
const sshProtocolPrefix = "SSH-2.0-"

// defaultSSHBanner is the identification line sent when none is
// configured, or when the configured one cannot be sent.
const defaultSSHBanner = "SSH-2.0-OpenSSH_9.6"

// maxSSHBanner is the longest configured banner taken. RFC 4253 allows an
// identification line of 255 bytes with its line ending.
const maxSSHBanner = 200

// sshBanner answers the banner to send: the configured one, or the default
// when the configured one holds a control byte (below 0x20, or 0x7f), is
// over maxSSHBanner bytes, or has nothing in it after the protocol prefix.
// Such a line is not one a client accepts as an identification line, so the
// sensor would listen, report "running" and complete no handshake. The
// reason is logged here, once for each start of the sensor.
func sshBanner(configured string) string {
	reason := ""
	switch {
	case len(configured) > maxSSHBanner:
		reason = fmt.Sprintf("is %d bytes, over %d", len(configured), maxSSHBanner)
	case strings.TrimSpace(sshServerVersion(strings.TrimSpace(configured))) == "":
		reason = "is empty"
	default:
		for i := 0; i < len(configured); i++ {
			if b := configured[i]; b < 0x20 || b == 0x7f {
				reason = fmt.Sprintf("holds the control byte 0x%02x", b)
				break
			}
		}
	}
	if reason == "" {
		return configured
	}
	shown := configured
	if len(shown) > 64 {
		shown = shown[:64]
	}
	log.Printf("[ssh] the configured banner %q %s: sending the default %s instead", shown, reason, defaultSSHBanner)
	return defaultSSHBanner
}

// sshServerVersion is the part of the identification line after the
// protocol prefix. `banner` may be the full line (the documented form,
// e.g. "SSH-2.0-OpenSSH_9.6") or the software version alone; either way
// exactly one prefix goes on the wire, as a real server sends it. A
// doubled prefix would mark the sensor as a honeypot in one packet.
func sshServerVersion(banner string) string {
	return strings.TrimPrefix(banner, sshProtocolPrefix)
}

// serveSSH serves the honeypot on ln until ctx is cancelled. `banner` is
// the identification line or its version part (sshServerVersion).
func serveSSH(ctx context.Context, ln net.Listener, tokenID, banner string, report Reporter) error {
	reporter := func(session glssh.Session) {
		cmd := session.Command()
		detail := map[string]interface{}{
			"event":     "command_execution",
			"user":      session.User(),
			"command":   cmd,
			"source_ip": addrIP(session.RemoteAddr()),
			"env":       session.Environ(),
		}
		log.Printf("[ssh] user=%q cmd=%q from %s", session.User(), cmd, detail["source_ip"])
		report(Trigger{
			Sensor:   "ssh",
			TokenID:  tokenID,
			Severity: "high",
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
		// Plausible no-op output so interactive attackers keep typing.
		if len(cmd) > 0 {
			fmt.Fprintln(session, "")
		}
	}

	server := &glssh.Server{
		Handler: func(session glssh.Session) {
			guardSSH(ctx, session.Context(), func() { reporter(session) })
		},
		Version: sshServerVersion(banner),
		PasswordHandler: func(sctx glssh.Context, password string) bool {
			accepted := false
			guardSSH(ctx, sctx, func() {
				recordSSHPassword(sctx.User(), password, sctx.RemoteAddr(), sctx.ClientVersion(), tokenID, report)
				accepted = true // accept everyone; this IS the honeypot
			})
			return accepted
		},
		ConnCallback: func(sctx glssh.Context, conn net.Conn) net.Conn {
			sctx.SetValue(sshNetConnKey{}, conn)
			return conn
		},
		IdleTimeout: sshIdleTimeout,
		MaxTimeout:  sshMaxTimeout,
	}

	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	err := server.Serve(limitListener(ln, maxSensorConns))
	if ctx.Err() != nil {
		log.Printf("[ssh] stopped")
		return nil
	}
	return err
}

// recordSSHPassword reports one password attempt. The trigger carries the
// password: the console seals it and shows it only to those allowed to
// reveal it. The agent's own log, a plain file on this host, gets its
// length only.
func recordSSHPassword(user, password string, remote net.Addr, clientVersion, tokenID string, report Reporter) {
	detail := map[string]interface{}{
		"event":          "credential_attempt",
		"user":           user,
		"password":       password,
		"source_ip":      addrIP(remote),
		"auth":           "password",
		"client_version": clientVersion,
	}
	log.Printf("[ssh] cred attempt user=%q pass_len=%d from %s", user, len(password), remote)
	report(Trigger{
		Sensor:   "ssh",
		TokenID:  tokenID,
		Severity: "high",
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})
}
