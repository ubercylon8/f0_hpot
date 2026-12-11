// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	gossh "golang.org/x/crypto/ssh"
)

const sshTestPort = 2222

// The host keys most tests serve with, made once: an RSA-3072 key takes
// a while.
var (
	sshTestKeysOnce sync.Once
	sshTestKeys     []gossh.Signer
	sshTestKeysErr  error
)

func sshTestSigners(t *testing.T) []gossh.Signer {
	t.Helper()
	sshTestKeysOnce.Do(func() { sshTestKeys, sshTestKeysErr = sshHostSigners(keystore.Memory(), sshTestPort) })
	if sshTestKeysErr != nil {
		t.Fatal(sshTestKeysErr)
	}
	return sshTestKeys
}

// sshTestServer serves the SSH honeypot with cfg on 127.0.0.1 until the
// test ends, on the shared test host keys when cfg has none, and answers
// its address and the triggers it reports.
func sshTestServer(t *testing.T, cfg sshConfig) (string, *triggerLog) {
	t.Helper()
	if len(cfg.Signers) == 0 {
		cfg.Signers = sshTestSigners(t)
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

// sshTestHostKeyAlgs are the host key algorithms the sensor offers, in
// OpenSSH's order.
var sshTestHostKeyAlgs = []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoECDSA256, gossh.KeyAlgoED25519}

// hostKeysOf serves once with signers and answers the host key a client
// sees for each algorithm it asks for alone.
func hostKeysOf(t *testing.T, signers []gossh.Signer) map[string]gossh.PublicKey {
	t.Helper()
	addr, _ := sshTestServer(t, sshConfig{Signers: signers})
	keys := map[string]gossh.PublicKey{}
	for _, algo := range sshTestHostKeyAlgs {
		var key gossh.PublicKey
		cfg := sshTestClientConfig(&key, gossh.Password("x"))
		cfg.HostKeyAlgorithms = []string{algo}
		c, err := gossh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("ssh login asking for %s: %v", algo, err)
		}
		_ = c.Close()
		keys[algo] = key
	}
	return keys
}

func mustSSHHostSigners(t *testing.T, ks KeyStore) []gossh.Signer {
	t.Helper()
	s, err := sshHostSigners(ks, sshTestPort)
	if err != nil {
		t.Fatalf("sshHostSigners: %v", err)
	}
	return s
}

func TestSSHHostKeysAreTheSameAfterARestart(t *testing.T) { // Review Focus 5
	ks := keystore.Memory()
	a := hostKeysOf(t, mustSSHHostSigners(t, ks))
	b := hostKeysOf(t, mustSSHHostSigners(t, ks))
	wantType := map[string]string{
		gossh.KeyAlgoRSASHA512: gossh.KeyAlgoRSA, gossh.KeyAlgoRSASHA256: gossh.KeyAlgoRSA,
		gossh.KeyAlgoECDSA256: gossh.KeyAlgoECDSA256, gossh.KeyAlgoED25519: gossh.KeyAlgoED25519,
	}
	for algo, typ := range wantType {
		if a[algo].Type() != typ || b[algo].Type() != typ {
			t.Errorf("%s: host keys of type %q and %q, want %q", algo, a[algo].Type(), b[algo].Type(), typ)
		}
		if !bytes.Equal(a[algo].Marshal(), b[algo].Marshal()) {
			t.Errorf("%s: the host key changed across a restart", algo)
		}
	}
	if !bytes.Equal(a[gossh.KeyAlgoRSASHA512].Marshal(), a[gossh.KeyAlgoRSASHA256].Marshal()) {
		t.Error("rsa-sha2-512 and rsa-sha2-256 are not the one RSA key")
	}
	rsaPub, _ := a[gossh.KeyAlgoRSASHA256].(gossh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey)
	if rsaPub == nil || rsaPub.N.BitLen() != 3072 {
		t.Errorf("the RSA host key is not RSA-3072: %v", rsaPub)
	}
	other := hostKeysOf(t, sshTestSigners(t))
	for algo := range wantType {
		if bytes.Equal(a[algo].Marshal(), other[algo].Marshal()) {
			t.Errorf("%s: two key stores gave the same host key", algo)
		}
	}

	for _, name := range []string{"ssh-2222-rsa.key", "ssh-2222-ecdsa.key", "ssh-2222.key"} {
		raw, _, err := ks.LoadOrCreate(name, nil)
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatalf("%s holds %q, want one PRIVATE KEY block", name, raw)
		}
		if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			t.Fatalf("%s is not PKCS#8: %v", name, err)
		}
	}
}

// The RSA key signs with SHA-2 only, as OpenSSH 8.8 and later offer it.
func TestSSHRSAHostKeyIsNotOfferedWithSHA1(t *testing.T) {
	addr, _ := sshTestServer(t, sshConfig{})
	cfg := sshTestClientConfig(nil, gossh.Password("x"))
	cfg.HostKeyAlgorithms = []string{gossh.KeyAlgoRSA}
	if c, err := gossh.Dial("tcp", addr, cfg); err == nil {
		_ = c.Close()
		t.Fatal("a client asking for ssh-rsa got it")
	}
}

// sshServerKexInit connects to addr and answers the name-lists of the
// server's first key exchange message: kex, host key, ciphers and MACs
// (server to client), compression.
func sshServerKexInit(t *testing.T, addr string) map[string][]string {
	t.Helper()
	c := dial(t, addr)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, binary.BigEndian.Uint32(head[:4])-1)
	if _, err := io.ReadFull(r, packet); err != nil {
		t.Fatal(err)
	}
	payload := packet[:len(packet)-int(head[4])]
	if payload[0] != 20 {
		t.Fatalf("first message %d, want KEXINIT", payload[0])
	}
	rest := payload[17:]
	var lists [][]string
	for i := 0; i < 10; i++ {
		n := binary.BigEndian.Uint32(rest)
		lists = append(lists, strings.Split(string(rest[4:4+n]), ","))
		rest = rest[4+n:]
	}
	return map[string][]string{"kex": lists[0], "hostkey": lists[1], "cipher": lists[3], "mac": lists[5], "compression": lists[7]}
}

// What the sensor offers is an OpenSSH 9.6 server's lists, in its order,
// less what the library does not implement.
func TestSSHOffersOpenSSHAlgorithmsInItsOrder(t *testing.T) {
	addr, _ := sshTestServer(t, sshConfig{})
	got := sshServerKexInit(t, addr)
	want := map[string][]string{
		"kex": {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
			"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"},
		"hostkey":     {"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		"cipher":      {"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		"mac":         {"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"},
		"compression": {"none"},
	}
	for k, w := range want {
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("%s:\n got %v\nwant %v", k, got[k], w)
		}
	}
	if got := sshServerConfig().PublicKeyAuthAlgorithms; !reflect.DeepEqual(got, sshPublicKeyAuthAlgorithms) || len(got) != 9 {
		t.Errorf("server-sig-algs %v", got)
	}
	// And a client completes each key exchange it names.
	for _, kex := range want["kex"][:len(want["kex"])-1] {
		cfg := sshTestClientConfig(nil, gossh.Password("x"))
		cfg.KeyExchanges = []string{kex}
		c, err := gossh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Errorf("%s: %v", kex, err)
			continue
		}
		_ = c.Close()
	}
}

// The SSH sensor keeps its keys under its kind and port in the agent's
// store, so a restart of the sensor serves the same ones.
func TestSSHSensorKeepsItsKeysInTheAgentStore(t *testing.T) {
	ks := keystore.Memory()
	SetKeyStore(ks)
	t.Cleanup(func() { SetKeyStore(nil) })
	cfg := map[string]interface{}{}
	firstSSHLine(t, cfg) // picks the port and puts it in cfg
	port := int(cfg["port"].(float64))
	for _, alg := range []sshHostKeyAlg{sshHostKeyRSA, sshHostKeyECDSA, sshHostKeyEd25519} {
		name := sshHostKeyName(port, alg)
		raw, created, err := ks.LoadOrCreate(name, func() ([]byte, error) { return []byte("x"), nil })
		if err != nil || created {
			t.Fatalf("the sensor stored no key under %s (created now: %v, %v)", name, created, err)
		}
		if _, err := parseSSHHostKey(raw, alg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if sshHostKeyName(port, sshHostKeyEd25519) != sensorKeyName("ssh", port, "key") {
		t.Errorf("the Ed25519 key moved from %s", sensorKeyName("ssh", port, "key"))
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
	rsa2048 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER})
	cases := []struct {
		name   string
		alg    sshHostKeyAlg
		stored []byte
	}{
		{"garbage", sshHostKeyEd25519, []byte("garbage")},
		{"an RSA key for Ed25519", sshHostKeyEd25519, rsa2048},
		{"a truncated block", sshHostKeyEd25519, []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----\n")},
		{"an empty value", sshHostKeyEd25519, []byte{}},
		{"a certificate only", sshHostKeyEd25519, []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n")},
		{"RSA-2048 for RSA-3072", sshHostKeyRSA, rsa2048},
		{"an Ed25519 key for ECDSA", sshHostKeyECDSA, mustSSHKeyPEM(t, sshHostKeyEd25519)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := keystore.Memory()
			const name = "ssh-2222-x.key"
			if err := ks.Replace(name, tc.stored); err != nil {
				t.Fatal(err)
			}
			s, err := sshHostKey(ks, name, tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			if s.PublicKey().Type() != tc.alg.keyType {
				t.Fatalf("signer of type %q", s.PublicKey().Type())
			}
			raw, _, err := ks.LoadOrCreate(name, nil)
			if err != nil {
				t.Fatal(err)
			}
			again, err := parseSSHHostKey(raw, tc.alg)
			if err != nil {
				t.Fatalf("the store now holds %q, which is not usable: %v", raw, err)
			}
			if !bytes.Equal(again.PublicKey().Marshal(), s.PublicKey().Marshal()) {
				t.Fatal("the store holds another key than the one served")
			}
		})
	}
}

func mustSSHKeyPEM(t *testing.T, alg sshHostKeyAlg) []byte {
	t.Helper()
	raw, err := newSSHHostKeyPEM(alg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A store that cannot give or keep the key does not keep the sensor down:
// it runs this process on a key held in memory, the same one each start,
// and says so once.
func TestSSHHostKeyFallsBackToMemoryWhenTheStoreFails(t *testing.T) {
	logged := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	name := uniqueSSHKeyName()
	a, err := sshHostKey(failingStore{}, name, sshHostKeyEd25519)
	if err != nil {
		t.Fatalf("a failing store keeps the sensor down: %v", err)
	}
	b, err := sshHostKey(failingStore{}, name, sshHostKeyEd25519)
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

var sshKeyNames atomic.Int64

// uniqueSSHKeyName is a key name no other test, or run of a test, uses:
// the fallback is logged once per name for the life of the process.
func uniqueSSHKeyName() string {
	return fmt.Sprintf("ssh-%d.key", 40000+sshKeyNames.Add(1))
}

// noReplaceStore gives what it holds and keeps nothing new, as a state
// directory that turned read-only does.
type noReplaceStore struct{ *keystore.Store }

func (noReplaceStore) Replace(string, []byte) error { return errors.New("read-only file system") }

// A stored key that is not usable and cannot be replaced: the key made
// for it is kept in memory for the run, the same one at each start, and
// the log says so once and truly.
func TestSSHUnusableKeyThatCannotBeReplacedIsKeptInMemory(t *testing.T) {
	logged := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	name := uniqueSSHKeyName()
	ks := noReplaceStore{keystore.Memory()}
	if err := ks.Store.Replace(name, []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	a, err := sshHostKey(ks, name, sshHostKeyEd25519)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sshHostKey(ks, name, sshHostKeyEd25519)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) {
		t.Fatal("each start made a new key")
	}
	text := logged.String()
	if n := strings.Count(text, name); n != 1 || !strings.Contains(text, "cannot be replaced") || !strings.Contains(text, "kept in memory") {
		t.Fatalf("want one line saying the key cannot be replaced and is kept in memory, got:\n%s", text)
	}
	if strings.Contains(text, "now holds") {
		t.Fatalf("the log says the store holds a new key:\n%s", text)
	}
}

// slowStore records how long each create callback ran, which is how long
// the store's lock was held for it.
type slowStore struct {
	*keystore.Store
	mu      sync.Mutex
	longest time.Duration
}

func (s *slowStore) LoadOrCreate(name string, create func() ([]byte, error)) ([]byte, bool, error) {
	return s.Store.LoadOrCreate(name, func() ([]byte, error) {
		start := time.Now()
		defer func() {
			s.mu.Lock()
			s.longest = max(s.longest, time.Since(start))
			s.mu.Unlock()
		}()
		return create()
	})
}

// An RSA key is made outside the store's lock, so other sensors starting
// at the same time are not held up by it.
func TestSSHHostKeysAreMadeOutsideTheStoreLock(t *testing.T) {
	ks := &slowStore{Store: keystore.Memory()}
	start := time.Now()
	mustSSHHostSigners(t, ks)
	total := time.Since(start)
	if ks.longest > 50*time.Millisecond {
		t.Fatalf("the store's lock was held %s while making keys that took %s", ks.longest, total)
	}
	t.Logf("three host keys made in %s; the store's lock held at most %s at a time", total, ks.longest)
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

	// The same in a public key attempt.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg = sshTestClientConfig(nil, gossh.PublicKeys(signer))
	cfg.User = "b\x07ob"
	// The Go client sends no byte below 0x20 in its version.
	cfg.ClientVersion = "SSH-2.0-Go\x7fX\u202e" + strings.Repeat("v", 100)
	_, err = gossh.Dial("tcp", addr, cfg)
	got = triggers.all()
	if len(got) != 2 || got[1].Detail["event"] != "publickey_attempt" {
		t.Fatalf("dial: %v; %+v", err, got)
	}
	if u := got[1].Detail["user"]; u != "b?ob" {
		t.Errorf("publickey_attempt user %q", u)
	}
	if v, _ := got[1].Detail["client_version"].(string); len(v) != maxReportName || !strings.HasPrefix(v, "SSH-2.0-Go?X?vvv") {
		t.Errorf("publickey_attempt client_version %q (%d bytes)", v, len(v))
	}
}

// lockedLog.String is the whole log so far.
func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
