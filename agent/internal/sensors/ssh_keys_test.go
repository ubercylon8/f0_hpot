// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	gossh "golang.org/x/crypto/ssh"
)

const sshTestKeyName = "ssh-2222.key"

// sshTestServer serves the SSH honeypot with cfg on 127.0.0.1 until the
// test ends, on a host key of its own when cfg has none, and answers its
// address and the triggers it reports.
func sshTestServer(t *testing.T, cfg sshConfig) (string, *triggerLog) {
	t.Helper()
	if cfg.Signer == nil {
		cfg.Signer = mustSSHHostSigner(t, keystore.Memory())
	}
	if cfg.Banner == "" {
		cfg.Banner = "OpenSSH_9.6"
	}
	if cfg.TokenID == "" {
		cfg.TokenID = "tok"
	}
	triggers := &triggerLog{}
	ctx, cancel := context.WithCancel(context.Background())
	ln := listenLoopback(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSSH(ctx, ln, cfg, triggers.report)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return ln.Addr().String(), triggers
}

func mustSSHHostSigner(t *testing.T, ks KeyStore) gossh.Signer {
	t.Helper()
	s, err := sshHostSigner(ks, sshTestKeyName)
	if err != nil {
		t.Fatalf("sshHostSigner: %v", err)
	}
	return s
}

// sshTestClientConfig logs in as alice with the given methods and records
// the host key the server presents.
func sshTestClientConfig(hostKey *gossh.PublicKey, auth ...gossh.AuthMethod) *gossh.ClientConfig {
	return &gossh.ClientConfig{
		User: "alice",
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key gossh.PublicKey) error {
			if hostKey != nil {
				*hostKey = key
			}
			return nil
		},
		Timeout: 5 * time.Second,
	}
}

// sshLogin connects to addr as alice with the password x.
func sshLogin(t *testing.T, addr string) *gossh.Client {
	t.Helper()
	c, err := gossh.Dial("tcp", addr, sshTestClientConfig(nil, gossh.Password("x")))
	if err != nil {
		t.Fatalf("ssh login: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// hostKeyOf serves once with signer and answers the host key a client sees.
func hostKeyOf(t *testing.T, signer gossh.Signer) gossh.PublicKey {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln := listenLoopback(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSSH(ctx, ln, sshConfig{TokenID: "tok", Banner: "OpenSSH_9.6", Signer: signer}, func(Trigger) {})
	}()
	var key gossh.PublicKey
	c, err := gossh.Dial("tcp", ln.Addr().String(), sshTestClientConfig(&key, gossh.Password("x")))
	if err != nil {
		t.Fatalf("ssh login: %v", err)
	}
	_ = c.Close()
	cancel()
	<-done
	return key
}

func TestSSHHostKeyIsTheSameAfterARestart(t *testing.T) {
	ks := keystore.Memory()
	a := hostKeyOf(t, mustSSHHostSigner(t, ks))
	b := hostKeyOf(t, mustSSHHostSigner(t, ks))
	if a.Type() != gossh.KeyAlgoED25519 || b.Type() != gossh.KeyAlgoED25519 {
		t.Fatalf("host keys of type %q and %q, want %q", a.Type(), b.Type(), gossh.KeyAlgoED25519)
	}
	if !bytes.Equal(a.Marshal(), b.Marshal()) {
		t.Fatal("the host key changed across a restart")
	}
	other := hostKeyOf(t, mustSSHHostSigner(t, keystore.Memory()))
	if bytes.Equal(a.Marshal(), other.Marshal()) {
		t.Fatal("two key stores gave the same host key")
	}

	raw, _, err := ks.LoadOrCreate(sshTestKeyName, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("the store holds %q, want one PRIVATE KEY block", raw)
	}
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		t.Fatalf("the stored key is not PKCS#8: %v", err)
	}
}

// The SSH sensor keeps its key under its kind and port in the agent's
// store, so a restart of the sensor serves the same one.
func TestSSHSensorKeepsItsKeyInTheAgentStore(t *testing.T) {
	ks := keystore.Memory()
	SetKeyStore(ks)
	t.Cleanup(func() { SetKeyStore(nil) })
	cfg := map[string]interface{}{}
	firstSSHLine(t, cfg) // picks the port and puts it in cfg
	port := int(cfg["port"].(float64))
	raw, created, err := ks.LoadOrCreate(sensorKeyName("ssh", port, "key"), func() ([]byte, error) { return []byte("x"), nil })
	if err != nil || created {
		t.Fatalf("the sensor stored no key under ssh-%d.key (created now: %v, %v)", port, created, err)
	}
	if _, err := gossh.ParsePrivateKey(raw); err != nil {
		t.Fatalf("the stored key does not parse: %v", err)
	}
}

func TestSSHAStoredHostKeyThatDoesNotParseIsReplaced(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"garbage":            []byte("garbage"),
		"an RSA key":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}),
		"a truncated block":  []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----\n"),
		"an empty value":     {},
		"a certificate only": []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"),
	}
	for name, stored := range cases {
		t.Run(name, func(t *testing.T) {
			ks := keystore.Memory()
			if err := ks.Replace(sshTestKeyName, stored); err != nil {
				t.Fatal(err)
			}
			s := mustSSHHostSigner(t, ks)
			if s.PublicKey().Type() != gossh.KeyAlgoED25519 {
				t.Fatalf("signer of type %q", s.PublicKey().Type())
			}
			raw, _, err := ks.LoadOrCreate(sshTestKeyName, nil)
			if err != nil {
				t.Fatal(err)
			}
			again, err := gossh.ParsePrivateKey(raw)
			if err != nil {
				t.Fatalf("the store now holds %q, which does not parse: %v", raw, err)
			}
			if !bytes.Equal(again.PublicKey().Marshal(), s.PublicKey().Marshal()) {
				t.Fatal("the store holds another key than the one served")
			}
		})
	}
}

// A store that cannot give or keep the key does not keep the sensor down:
// it runs this process on a key held in memory, the same one each start,
// and says so once.
func TestSSHHostKeyFallsBackToMemoryWhenTheStoreFails(t *testing.T) {
	logged := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	const name = "ssh-2299.key"
	a, err := sshHostSigner(failingStore{}, name)
	if err != nil {
		t.Fatalf("a failing store keeps the sensor down: %v", err)
	}
	b, err := sshHostSigner(failingStore{}, name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) {
		t.Fatal("each start made a new key")
	}
	if n := strings.Count(logged.String(), name); n != 1 {
		t.Fatalf("logged the fallback %d times, want once:\n%s", n, logged.String())
	}
}

func TestSSHAPublicKeyIsReportedAndNeverAccepted(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	_, err = gossh.Dial("tcp", addr, sshTestClientConfig(nil, gossh.PublicKeys(signer)))
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("a public key alone: %v, want unable to authenticate", err)
	}
	got := triggers.all()
	if len(got) != 1 {
		t.Fatalf("%d triggers, want 1: %+v", len(got), got)
	}
	tr := got[0]
	d := tr.Detail
	if d["event"] != "publickey_attempt" || d["user"] != "alice" || d["algorithm"] != gossh.KeyAlgoED25519 ||
		d["fingerprint"] != gossh.FingerprintSHA256(signer.PublicKey()) || tr.Severity != "medium" ||
		tr.Sensor != "ssh" || tr.TokenID != "tok" || d["source_ip"] != "127.0.0.1" {
		t.Fatalf("trigger %+v", tr)
	}
	if v, _ := d["client_version"].(string); !strings.HasPrefix(v, "SSH-2.0-Go") {
		t.Fatalf("client_version %q", v)
	}
	blob := base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
	for k, v := range d {
		if strings.Contains(fmt.Sprint(v), blob) || strings.Contains(fmt.Sprint(v), blob[20:40]) {
			t.Fatalf("detail %q carries the public key", k)
		}
	}

	c, err := gossh.Dial("tcp", addr, sshTestClientConfig(nil, gossh.PublicKeys(signer), gossh.Password("x")))
	if err != nil {
		t.Fatalf("public key then password: %v", err)
	}
	_ = c.Close()
	got = triggers.all()[1:]
	if len(got) != 2 || got[0].Detail["event"] != "publickey_attempt" || got[1].Detail["event"] != "credential_attempt" {
		t.Fatalf("want publickey_attempt then credential_attempt, got %+v", got)
	}
}

// A user name and a client version are reported as RDP's names are:
// control and format characters as '?', at most 64 bytes.
func TestSSHReportsClientNamesCleanAndCapped(t *testing.T) {
	addr, triggers := sshTestServer(t, sshConfig{})
	cfg := sshTestClientConfig(nil, gossh.Password("x"))
	cfg.User = "al\x1bice‮" + strings.Repeat("u", 100)
	cfg.ClientVersion = "SSH-2.0-" + strings.Repeat("v", 100)
	c, err := gossh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	got := triggers.all()
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	user, _ := got[0].Detail["user"].(string)
	if !strings.HasPrefix(user, "al?ice?u") || len(user) != maxReportName {
		t.Errorf("user %q (%d bytes)", user, len(user))
	}
	if v, _ := got[0].Detail["client_version"].(string); len(v) != maxReportName {
		t.Errorf("client_version %q (%d bytes)", v, len(v))
	}
}

// lockedLog.String is the whole log so far.
func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
