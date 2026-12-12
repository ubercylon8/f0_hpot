// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	glssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// SSHSensor runs a low-interaction SSH honeypot: accepts any
// password-authenticated login, captures credentials, and gives the
// session an emulated shell (runShell) that reports every command and runs
// none.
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
	// The host keys come from the agent's store, never from the library,
	// which would make a new one at every start.
	signers, err := sshHostSigners(sensorKeys(), port)
	if err != nil {
		return fmt.Errorf("ssh host key: %w", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	log.Printf("[ssh] listening on :%d (accepts all credentials)", port)
	return serveSSH(ctx, ln, sshConfig{
		TokenID:   tokenID,
		Banner:    banner,
		Signers:   signers,
		Host:      shellHostName(str(cfg, "hostname", str(cfg, "agent_hostname", ""))),
		FS:        ParseDecoyFiles(cfg),
		Seed:      sshSeed(sensorKeys(), port),
		LocalPort: port,
	}, report)
}

// sshSeed is the seed of the SSH sensor on port: 32 random bytes kept in ks
// under ssh-<port>.seed (loadSeed). The shell derives from it everything
// that differs between honeypots.
func sshSeed(ks KeyStore, port int) [32]byte {
	return loadSeed("ssh", ks, sensorKeyName("ssh", port, "seed"))
}

// sshConfig is what one SSH sensor serves with.
type sshConfig struct {
	TokenID string
	// Banner is the identification line or its version part
	// (sshServerVersion).
	Banner string
	// Signers are the host keys, in the order they are offered
	// (sshHostSigners).
	Signers []gossh.Signer
	Host    string   // the shell's host name
	FS      *DecoyFS // the shell's files
	// Seed is what makes this honeypot's shell differ from another's
	// (sshSeed).
	Seed [32]byte
	// LocalPort is the port the sensor listens on, as SSH_CLIENT shows it.
	LocalPort int
	// Logins is the last login of each user; serveSSH makes one.
	Logins *shellLogins
	// PIDs hands out the shell's process ids; serveSSH makes it.
	PIDs *shellPIDs
	// Lines limits the shell lines running at once across the sensor's
	// sessions; serveSSH makes one of a quarter of the host's processors.
	Lines *shellGate
}

// sshConnKey holds a connection's sshConn in its gliderlabs context.
type sshConnKey struct{}

// sshConn is what the handlers of one SSH connection share.
type sshConn struct {
	sensor  context.Context // the sensor's: guardConn counts a panic against it
	raw     net.Conn        // closed when a handler panics
	tokenID string
	report  Reporter
	// widths are its sessions' terminal widths (sshSessionWidth).
	widths sshWidths
	// refusals counts the forward_refused reports of the connection.
	refusals atomic.Int64
	// sessions counts the connection's open session channels.
	sessions atomic.Int64
	// sessionsRefused records that a session over sshMaxSessions (or over
	// sshMaxSensorSessions) was reported.
	sessionsRefused atomic.Bool
	// sensorSessions counts the open session channels of all the
	// sensor's connections.
	sensorSessions *atomic.Int64
}

func sshConnOf(sctx glssh.Context) *sshConn {
	c, _ := sctx.Value(sshConnKey{}).(*sshConn)
	return c
}

// guardSSH runs one SSH handler of the connection of sctx under guardConn
// and, if it panicked, closes that connection.
func guardSSH(sctx glssh.Context, fn func()) {
	c := sshConnOf(sctx)
	sensor := context.Background()
	if c != nil {
		sensor = c.sensor
	}
	completed := false
	guardConn(sensor, "ssh", func() {
		fn()
		completed = true
	})
	if !completed && c != nil {
		_ = c.raw.Close()
	}
}

// sshProtocolPrefix starts every SSH-2 identification line. The SSH
// library writes it itself before the server's version.
const sshProtocolPrefix = "SSH-2.0-"

// defaultSSHBanner is the identification line sent when none is
// configured, or when the configured one cannot be sent: the line Ubuntu
// 24.04's OpenSSH package sends, as the shell's persona is that server
// (its ssh -V names the same package). The package suffix is written
// from memory, not checked against the archive.
const defaultSSHBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"

// maxSSHBanner is the longest configured banner taken. RFC 4253 allows an
// identification line of 255 bytes with its line ending.
const maxSSHBanner = 200

// sshBanner answers the banner to send: the configured one, or the default
// when the configured one holds a control byte (below 0x20, or 0x7f) or a
// byte of 0x80 or more (RFC 4253 asks for printable US-ASCII, and the
// console refuses the rest), is over maxSSHBanner bytes, or has nothing
// in it after the protocol prefix.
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
			} else if b >= 0x80 {
				reason = fmt.Sprintf("holds the byte 0x%02x, not US-ASCII", b)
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

// serveSSH serves the honeypot on ln until ctx is cancelled. Every login
// is refused a public key and accepted with any password; forwarding,
// agent and X11 forwarding and subsystems are refused and reported.
func serveSSH(ctx context.Context, ln net.Listener, cfg sshConfig, report Reporter) error {
	if len(cfg.Signers) == 0 {
		// The library would make a key of its own, a new one each start.
		_ = ln.Close()
		return errors.New("ssh: no host key")
	}
	hostSigners := make([]glssh.Signer, 0, len(cfg.Signers))
	for _, s := range cfg.Signers {
		hostSigners = append(hostSigners, s)
	}
	tokenID := cfg.TokenID
	if cfg.Logins == nil {
		cfg.Logins = newShellLogins()
	}
	if cfg.Lines == nil {
		cfg.Lines = newShellGate(runtime.NumCPU() / 4)
	}
	if cfg.PIDs == nil {
		cfg.PIDs = newShellPIDs()
		if ks := sensorKeys(); ks != nil {
			cfg.PIDs = newStoredPIDs(ks, sensorKeyName("ssh", cfg.LocalPort, "pids"))
		}
	}

	sensorSessions := new(atomic.Int64)
	server := &glssh.Server{
		Handler: func(session glssh.Session) {
			guardSSH(session.Context(), func() { runShell(session, cfg, report) })
		},
		Version:     sshServerVersion(cfg.Banner),
		HostSigners: hostSigners,
		// The key exchange, cipher and MAC lists of the persona's OpenSSH.
		ServerConfigCallback: func(glssh.Context) *gossh.ServerConfig { return sshServerConfig() },
		PasswordHandler: func(sctx glssh.Context, password string) bool {
			accepted := false
			guardSSH(sctx, func() {
				recordSSHPassword(sctx.User(), password, sctx.RemoteAddr(), sctx.ClientVersion(), tokenID, report)
				accepted = true // accept everyone; this IS the honeypot
			})
			return accepted
		},
		// The library asks once for each key a client offers, and ends a
		// connection at its sixth failed attempt, as OpenSSH's MaxAuthTries.
		PublicKeyHandler: func(sctx glssh.Context, key glssh.PublicKey) bool {
			guardSSH(sctx, func() {
				recordSSHPublicKey(sctx.User(), key, sctx.RemoteAddr(), sctx.ClientVersion(), tokenID, report)
			})
			return false
		},
		// Called for shell, exec and subsystem requests, under the guard
		// sshSessionChannel holds over the session's requests.
		SessionRequestCallback: func(s glssh.Session, requestType string) bool {
			if requestType != "subsystem" {
				return true
			}
			sshReportRefusal(s.Context(), "subsystem", s.Subsystem())
			return false
		},
		SubsystemHandlers: map[string]glssh.SubsystemHandler{},
		ChannelHandlers: map[string]glssh.ChannelHandler{
			"session":      sshSessionChannel,
			"direct-tcpip": sshRefuseChannel,
			"default":      sshRefuseChannel,
		},
		RequestHandlers: map[string]glssh.RequestHandler{
			"tcpip-forward":                   sshRefuseGlobal,
			"cancel-tcpip-forward":            sshRefuseGlobal,
			"streamlocal-forward@openssh.com": sshRefuseGlobal,
			// Anything else (a client's keepalive@openssh.com wants a
			// reply of some kind) is refused and not reported.
			"default": func(glssh.Context, *glssh.Server, *gossh.Request) (bool, []byte) { return false, nil },
		},
		ConnCallback: func(sctx glssh.Context, conn net.Conn) net.Conn {
			sctx.SetValue(sshConnKey{}, &sshConn{sensor: ctx, raw: conn, tokenID: tokenID, report: report, sensorSessions: sensorSessions})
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
// length only. A password over shellMaxPassword bytes is cut there, as the
// shell cuts one, its length in password_len: a report over the spool's
// 64 KiB would be dropped whole.
func recordSSHPassword(user, password string, remote net.Addr, clientVersion, tokenID string, report Reporter) {
	user = reportName(user)
	detail := map[string]interface{}{
		"event":          "credential_attempt",
		"user":           user,
		"password":       truncateUTF8(password, shellMaxPassword),
		"source_ip":      addrIP(remote),
		"auth":           "password",
		"client_version": reportName(clientVersion),
	}
	if len(password) > shellMaxPassword {
		detail["password_len"] = len(password)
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

// recordSSHPublicKey reports one public key a client offered: its type and
// SHA-256 fingerprint, which identify it; the key itself is not reported.
func recordSSHPublicKey(user string, key gossh.PublicKey, remote net.Addr, clientVersion, tokenID string, report Reporter) {
	user = reportName(user)
	fingerprint := gossh.FingerprintSHA256(key)
	detail := map[string]interface{}{
		"event":          "publickey_attempt",
		"user":           user,
		"algorithm":      key.Type(),
		"fingerprint":    fingerprint,
		"client_version": reportName(clientVersion),
		"source_ip":      addrIP(remote),
	}
	log.Printf("[ssh] public key attempt user=%q %s %s from %s", user, key.Type(), fingerprint, remote)
	report(Trigger{
		Sensor:   "ssh",
		TokenID:  tokenID,
		Severity: "medium",
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})
}
