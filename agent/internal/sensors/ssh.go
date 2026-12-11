package sensors

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	glssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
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
	// The host key comes from the agent's store, never from the library,
	// which would make a new one at every start.
	signer, err := sshHostSigner(sensorKeys(), sensorKeyName("ssh", port, "key"))
	if err != nil {
		return fmt.Errorf("ssh host key: %w", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	log.Printf("[ssh] listening on :%d (accepts all credentials)", port)
	return serveSSH(ctx, ln, sshConfig{TokenID: tokenID, Banner: banner, Signer: signer}, report)
}

// sshConfig is what one SSH sensor serves with.
type sshConfig struct {
	TokenID string
	// Banner is the identification line or its version part
	// (sshServerVersion).
	Banner string
	Signer gossh.Signer
	Host   string   // the shell's host name
	FS     *DecoyFS // the shell's files
}

var (
	// sshFallbackKeys holds the host key of a sensor whose key store
	// cannot give or keep it (a read-only or full state directory), so the
	// sensor still runs, on one key for the life of the process.
	sshFallbackKeys = keystore.Memory()
	// sshFallbackLogged records the names whose fallback has been logged.
	sshFallbackLogged sync.Map
)

// errSSHStore marks a key store failure, as distinct from a key that
// cannot be made.
var errSSHStore = errors.New("key store")

// sshHostSigner returns the SSH sensor's host key, kept in ks under name:
// an Ed25519 key, as one PKCS#8 "PRIVATE KEY" PEM block, with no comment.
// The first call makes it. A stored value that does not parse, or holds
// another kind of key, is logged and replaced by a new key. When ks
// cannot give or keep the key, it is kept in memory for this process
// instead, and that is logged once.
func sshHostSigner(ks KeyStore, name string) (gossh.Signer, error) {
	signer, err := sshHostSignerFrom(ks, name)
	if err == nil || !errors.Is(err, errSSHStore) || ks == KeyStore(sshFallbackKeys) {
		return signer, err
	}
	if _, logged := sshFallbackLogged.LoadOrStore(name, true); !logged {
		log.Printf("[ssh] %s: %v; the host key is kept in memory until the agent restarts", name, err)
	}
	return sshHostSignerFrom(sshFallbackKeys, name)
}

func sshHostSignerFrom(ks KeyStore, name string) (gossh.Signer, error) {
	raw, _, err := ks.LoadOrCreate(name, newSSHHostKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSSHStore, err)
	}
	signer, err := parseSSHHostKey(raw)
	if err == nil {
		return signer, nil
	}
	log.Printf("[ssh] %s holds no usable host key (%v); making a new one", name, err)
	if raw, err = newSSHHostKeyPEM(); err != nil {
		return nil, err
	}
	if err := ks.Replace(name, raw); err != nil {
		log.Printf("[ssh] %s: the new host key cannot be stored (%v); it is used until the agent restarts", name, err)
	}
	return parseSSHHostKey(raw)
}

// newSSHHostKeyPEM makes an Ed25519 host key as a PKCS#8 PEM block.
func newSSHHostKeyPEM() ([]byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// parseSSHHostKey reads what newSSHHostKeyPEM writes. A key that parses
// but is not Ed25519 is an error, and the caller makes a new one.
func parseSSHHostKey(raw []byte) (gossh.Signer, error) {
	signer, err := gossh.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	if t := signer.PublicKey().Type(); t != gossh.KeyAlgoED25519 {
		return nil, fmt.Errorf("the key is %s, not %s", t, gossh.KeyAlgoED25519)
	}
	return signer, nil
}

// sshConnKey holds a connection's sshConn in its gliderlabs context.
type sshConnKey struct{}

// sshConn is what the handlers of one SSH connection share.
type sshConn struct {
	sensor  context.Context // the sensor's: guardConn counts a panic against it
	raw     net.Conn        // closed when a handler panics
	tokenID string
	report  Reporter
	// refusals counts the forward_refused reports of the connection.
	refusals atomic.Int64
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

// serveSSH serves the honeypot on ln until ctx is cancelled. Every login
// is refused a public key and accepted with any password; forwarding,
// agent and X11 forwarding and subsystems are refused and reported.
func serveSSH(ctx context.Context, ln net.Listener, cfg sshConfig, report Reporter) error {
	if cfg.Signer == nil {
		// The library would make a key of its own, a new one each start.
		_ = ln.Close()
		return errors.New("ssh: no host key")
	}
	tokenID := cfg.TokenID
	reporter := func(session glssh.Session) {
		cmd := session.Command()
		detail := map[string]interface{}{
			"event":     "command_execution",
			"user":      reportName(session.User()),
			"command":   cmd,
			"source_ip": addrIP(session.RemoteAddr()),
			"env":       session.Environ(),
		}
		log.Printf("[ssh] user=%q cmd=%q from %s", detail["user"], cmd, detail["source_ip"])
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
			guardSSH(session.Context(), func() { reporter(session) })
		},
		Version:     sshServerVersion(cfg.Banner),
		HostSigners: []glssh.Signer{cfg.Signer},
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
			sctx.SetValue(sshConnKey{}, &sshConn{sensor: ctx, raw: conn, tokenID: tokenID, report: report})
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
	user = reportName(user)
	detail := map[string]interface{}{
		"event":          "credential_attempt",
		"user":           user,
		"password":       password,
		"source_ip":      addrIP(remote),
		"auth":           "password",
		"client_version": reportName(clientVersion),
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
