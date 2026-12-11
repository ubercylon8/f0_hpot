package sensors

import (
	"context"
	"fmt"
	"log"
	"net"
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
	banner := str(cfg, "banner", "SSH-2.0-OpenSSH_9.6")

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

// serveSSH serves the honeypot on ln until ctx is cancelled.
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

	passwordHandler := func(ctx glssh.Context, password string) bool {
		detail := map[string]interface{}{
			"event":          "credential_attempt",
			"user":           ctx.User(),
			"password":       password,
			"source_ip":      addrIP(ctx.RemoteAddr()),
			"auth":           "password",
			"client_version": ctx.ClientVersion(),
		}
		log.Printf("[ssh] cred attempt user=%q pass=%q from %s", ctx.User(), password, ctx.RemoteAddr())
		report(Trigger{
			Sensor:   "ssh",
			TokenID:  tokenID,
			Severity: "high",
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
		return true // accept everyone; this IS the honeypot
	}

	server := &glssh.Server{
		Handler: func(session glssh.Session) {
			guardSSH(ctx, session.Context(), func() { reporter(session) })
		},
		Version: banner,
		PasswordHandler: func(sctx glssh.Context, password string) bool {
			accepted := false
			guardSSH(ctx, sctx, func() { accepted = passwordHandler(sctx, password) })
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
