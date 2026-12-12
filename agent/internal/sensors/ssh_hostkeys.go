// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	gossh "golang.org/x/crypto/ssh"
)

// The SSH sensor presents the host keys a stock OpenSSH server has: an
// RSA-3072, an ECDSA P-256 and an Ed25519 key, each kept in the agent's
// key store as one PKCS#8 "PRIVATE KEY" PEM block, with no comment.

// sshHostKeyAlg is one kind of host key.
type sshHostKeyAlg struct {
	// suffix follows "ssh-<port>" in the key's name. The Ed25519 key keeps
	// the name it had when it was the only one, ssh-<port>.key.
	suffix  string
	keyType string // its gossh type
	rsaBits int    // RSA only
	newKey  func() (crypto.Signer, error)
}

const sshRSABits = 3072

var (
	sshHostKeyRSA = sshHostKeyAlg{suffix: "-rsa", keyType: gossh.KeyAlgoRSA, rsaBits: sshRSABits,
		newKey: func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, sshRSABits) }}
	sshHostKeyECDSA = sshHostKeyAlg{suffix: "-ecdsa", keyType: gossh.KeyAlgoECDSA256,
		newKey: func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }}
	sshHostKeyEd25519 = sshHostKeyAlg{suffix: "", keyType: gossh.KeyAlgoED25519,
		newKey: func() (crypto.Signer, error) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			return key, err
		}}
)

// sshHostKeyName names a sensor's host key of alg: ssh-2222-rsa.key,
// ssh-2222-ecdsa.key, ssh-2222.key.
func sshHostKeyName(port int, alg sshHostKeyAlg) string {
	return fmt.Sprintf("ssh-%d%s.key", port, alg.suffix)
}

// sshHostSigners loads (or makes) the sensor's three host keys and
// answers them as the server offers them, in the order sshd sends a stock
// host key set: rsa-sha2-512, rsa-sha2-256, ecdsa-sha2-nistp256,
// ssh-ed25519. The RSA key is offered with the two SHA-2 signatures
// only, as OpenSSH 8.8 and later do.
func sshHostSigners(ks KeyStore, port int) ([]gossh.Signer, error) {
	var out []gossh.Signer
	for _, alg := range []sshHostKeyAlg{sshHostKeyRSA, sshHostKeyECDSA, sshHostKeyEd25519} {
		s, err := sshHostKey(ks, sshHostKeyName(port, alg), alg)
		if err != nil {
			return nil, err
		}
		if alg.keyType != gossh.KeyAlgoRSA {
			out = append(out, s)
			continue
		}
		as, ok := s.(gossh.AlgorithmSigner)
		if !ok {
			return nil, fmt.Errorf("ssh: the RSA host key cannot sign with SHA-2")
		}
		out = append(out, sshAlgorithmSigner{as, gossh.KeyAlgoRSASHA512}, sshAlgorithmSigner{as, gossh.KeyAlgoRSASHA256})
	}
	return out, nil
}

// sshAlgorithmSigner offers an RSA key under one signature algorithm.
// The library lists an RSA key's algorithms as rsa-sha2-256 first; one
// signer for each, in OpenSSH's order, puts rsa-sha2-512 first. Its
// public key reports the algorithm as its type, which is how the library
// names what a host key offers; the key it sends is the RSA key's own.
type sshAlgorithmSigner struct {
	gossh.AlgorithmSigner
	algo string
}

func (s sshAlgorithmSigner) PublicKey() gossh.PublicKey {
	return sshAlgorithmPublicKey{s.AlgorithmSigner.PublicKey(), s.algo}
}

func (s sshAlgorithmSigner) Sign(r io.Reader, data []byte) (*gossh.Signature, error) {
	return s.AlgorithmSigner.SignWithAlgorithm(r, data, s.algo)
}

func (s sshAlgorithmSigner) SignWithAlgorithm(r io.Reader, data []byte, algo string) (*gossh.Signature, error) {
	if algo != "" && algo != s.algo {
		return nil, fmt.Errorf("ssh: this host key signs with %s, not %s", s.algo, algo)
	}
	return s.AlgorithmSigner.SignWithAlgorithm(r, data, s.algo)
}

type sshAlgorithmPublicKey struct {
	gossh.PublicKey
	algo string
}

func (k sshAlgorithmPublicKey) Type() string { return k.algo }

var (
	// sshFallbackKeys holds the host keys of a sensor whose key store
	// cannot give or keep them (a read-only or full state directory), so
	// the sensor still runs, on the same keys for the life of the process.
	sshFallbackKeys = keystore.Memory()
	// sshFallbackLogged records the names whose fallback has been logged.
	sshFallbackLogged sync.Map
)

// errSSHStore marks a key store failure, as distinct from a key that
// cannot be made.
var errSSHStore = errors.New("key store")

// errSSHNoKey answers a load that finds nothing, so the key is made
// outside the store's lock: an RSA key takes a while.
var errSSHNoKey = errors.New("no host key stored")

// sshHostKey returns the host key of alg kept in ks under name. The first
// call makes it. A stored value that does not parse, or holds another kind
// of key, is replaced by a new key. When ks cannot give or keep the key,
// it is kept in memory for this process instead (the key just made, if
// one was), and that is logged once.
func sshHostKey(ks KeyStore, name string, alg sshHostKeyAlg) (gossh.Signer, error) {
	if ks != KeyStore(sshFallbackKeys) {
		signer, made, err := sshHostKeyFrom(ks, name, alg)
		if err == nil || !errors.Is(err, errSSHStore) {
			return signer, err
		}
		if _, logged := sshFallbackLogged.LoadOrStore(name, true); !logged {
			log.Printf("[ssh] %s: %v; the host key is kept in memory until the agent restarts", name, err)
		}
		if made != nil {
			_, _, _ = sshFallbackKeys.LoadOrCreate(name, func() ([]byte, error) { return made, nil })
		}
	}
	signer, _, err := sshHostKeyFrom(sshFallbackKeys, name, alg)
	return signer, err
}

// sshHostKeyFrom loads the key under name, making and storing it when
// there is none or the stored one is unusable. A store failure is an
// errSSHStore, with the key made for it, if any.
func sshHostKeyFrom(ks KeyStore, name string, alg sshHostKeyAlg) (signer gossh.Signer, made []byte, err error) {
	raw, _, err := ks.LoadOrCreate(name, func() ([]byte, error) { return nil, errSSHNoKey })
	if errors.Is(err, errSSHNoKey) {
		if made, err = newSSHHostKeyPEM(alg); err != nil {
			return nil, nil, err
		}
		// Another start may have stored one meanwhile: that one is used.
		raw, _, err = ks.LoadOrCreate(name, func() ([]byte, error) { return made, nil })
	}
	if err != nil {
		return nil, made, fmt.Errorf("%w: %v", errSSHStore, err)
	}
	signer, bad := parseSSHHostKey(raw, alg)
	if bad == nil {
		return signer, nil, nil
	}
	if made, err = newSSHHostKeyPEM(alg); err != nil {
		return nil, nil, err
	}
	if err := ks.Replace(name, made); err != nil {
		return nil, made, fmt.Errorf("%w: it holds no usable host key (%v) and cannot be replaced: %v", errSSHStore, bad, err)
	}
	log.Printf("[ssh] %s held no usable host key (%v); it now holds a new one", name, bad)
	signer, err = parseSSHHostKey(made, alg)
	return signer, nil, err
}

// newSSHHostKeyPEM makes a host key of alg as a PKCS#8 PEM block.
func newSSHHostKeyPEM(alg sshHostKeyAlg) ([]byte, error) {
	key, err := alg.newKey()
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
// but is not of alg (another type, or RSA of another size) is an error,
// and the caller makes a new one.
func parseSSHHostKey(raw []byte, alg sshHostKeyAlg) (gossh.Signer, error) {
	signer, err := gossh.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	if t := signer.PublicKey().Type(); t != alg.keyType {
		return nil, fmt.Errorf("the key is %s, not %s", t, alg.keyType)
	}
	if alg.rsaBits != 0 {
		var rsaPub *rsa.PublicKey
		if pub, ok := signer.PublicKey().(gossh.CryptoPublicKey); ok {
			rsaPub, _ = pub.CryptoPublicKey().(*rsa.PublicKey)
		}
		if rsaPub == nil || rsaPub.N.BitLen() != alg.rsaBits {
			return nil, fmt.Errorf("the key is not RSA-%d", alg.rsaBits)
		}
	}
	return signer, nil
}

// sshServerAlgorithms are the key exchange, cipher and MAC lists of an
// OpenSSH 9.6 server, in its order, less what the library does not
// implement: sntrup761x25519-sha512@openssh.com and
// diffie-hellman-group18-sha512 among the key exchanges, the umac MACs
// and hmac-sha1-etm@openssh.com. The library drops a name it does not
// know, so the lists are written as OpenSSH sends them.
var sshServerAlgorithms = gossh.Config{
	KeyExchanges: []string{
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256",
	},
	Ciphers: []string{
		"chacha20-poly1305@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
	},
	MACs: []string{
		"umac-64-etm@openssh.com",
		"umac-128-etm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha1-etm@openssh.com",
		"umac-64@openssh.com",
		"umac-128@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512",
		"hmac-sha1",
	},
}

// sshPublicKeyAuthAlgorithms is the server-sig-algs list of an OpenSSH
// 9.6 server (every key type it knows, unfiltered, in its own order),
// less ssh-dss and webauthn-sk-ecdsa-sha2-nistp256@openssh.com, which the
// library does not implement. The library's default would add its ML-DSA
// algorithms, which no OpenSSH server lists. It is also what a client may
// offer a public key with: every one is refused and reported.
var sshPublicKeyAuthAlgorithms = []string{
	"ssh-ed25519",
	"sk-ssh-ed25519@openssh.com",
	"ssh-rsa",
	"rsa-sha2-256",
	"rsa-sha2-512",
	"ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521",
	"sk-ecdsa-sha2-nistp256@openssh.com",
}

// sshServerConfig is a connection's server configuration with
// sshServerAlgorithms and sshPublicKeyAuthAlgorithms; the host keys are
// added by the library.
func sshServerConfig() *gossh.ServerConfig {
	c := sshServerAlgorithms
	c.KeyExchanges = append([]string(nil), c.KeyExchanges...)
	c.Ciphers = append([]string(nil), c.Ciphers...)
	c.MACs = append([]string(nil), c.MACs...)
	return &gossh.ServerConfig{Config: c, PublicKeyAuthAlgorithms: append([]string(nil), sshPublicKeyAuthAlgorithms...)}
}
