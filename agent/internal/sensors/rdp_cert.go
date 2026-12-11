// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sync"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// The RDP certificate's lifetime, and how long before its end the sensor
// issues a new one for the same key. A real host's self-signed RDP
// certificate is renewed the same way, keeping its key, so a client that
// pinned the key sees no change.
const (
	rdpCertValidity = 180 * 24 * time.Hour
	rdpCertBackdate = 24 * time.Hour
	rdpCertRenewal  = 7 * 24 * time.Hour
)

var (
	// rdpFallbackKeys holds the certificate of a sensor whose key store
	// cannot give or keep it (a read-only or full state directory), so the
	// sensor still runs, on one key for the life of the process.
	rdpFallbackKeys = keystore.Memory()
	// rdpFallbackLogged records the names whose fallback has been logged.
	rdpFallbackLogged sync.Map
)

// rdpCertificate returns the RDP sensor's key and certificate, kept in ks
// under name as PEM: a PKCS#8 "PRIVATE KEY" block, then a "CERTIFICATE"
// block. The first call makes them. A stored value that does not parse is
// replaced by a new pair; a certificate for another host name, or with
// less than a week left, is reissued for the same key and stored again.
// When ks cannot give or keep the value, the pair is kept in memory for
// this process instead, and that is logged once.
func rdpCertificate(ks KeyStore, name string, id Identity, now time.Time) (*tls.Certificate, error) {
	pair, err := rdpCertificateFrom(ks, name, id, now)
	if err == nil || !errors.Is(err, errRDPStore) || ks == KeyStore(rdpFallbackKeys) {
		return pair, err
	}
	if _, logged := rdpFallbackLogged.LoadOrStore(name, true); !logged {
		log.Printf("[rdp] %s: %v; the certificate is kept in memory until the agent restarts", name, err)
	}
	return rdpCertificateFrom(rdpFallbackKeys, name, id, now)
}

// errRDPStore marks a key store failure, as distinct from a key that
// cannot be made.
var errRDPStore = errors.New("key store")

func rdpCertificateFrom(ks KeyStore, name string, id Identity, now time.Time) (*tls.Certificate, error) {
	raw, _, err := ks.LoadOrCreate(name, func() ([]byte, error) { return newRDPCertPEM(nil, id, now) })
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRDPStore, err)
	}
	key, cert, err := parseRDPCertPEM(raw)
	if err != nil {
		log.Printf("[rdp] %s holds no usable certificate (%v); making a new key", name, err)
		return rdpReplaceCert(ks, name, nil, id, now)
	}
	if cert.Subject.CommonName != id.DNSHostname || cert.NotAfter.Sub(now) < rdpCertRenewal {
		return rdpReplaceCert(ks, name, key, id, now)
	}
	return rdpTLSPair(key, cert), nil
}

// rdpReplaceCert issues a certificate for key (a new key when nil) and
// stores it under name. A pair that cannot be stored is still returned:
// the sensor serves it for this process and issues it again next start.
func rdpReplaceCert(ks KeyStore, name string, key *rsa.PrivateKey, id Identity, now time.Time) (*tls.Certificate, error) {
	raw, err := newRDPCertPEM(key, id, now)
	if err != nil {
		return nil, err
	}
	if err := ks.Replace(name, raw); err != nil {
		log.Printf("[rdp] %s: the reissued certificate cannot be stored (%v); it is used until the agent restarts", name, err)
	}
	key, cert, err := parseRDPCertPEM(raw)
	if err != nil {
		return nil, err
	}
	return rdpTLSPair(key, cert), nil
}

// newRDPCertPEM issues a self-signed certificate for key, making an
// RSA-2048 key when key is nil, and renders both as PEM.
func newRDPCertPEM(key *rsa.PrivateKey, id Identity, now time.Time) ([]byte, error) {
	if key == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return nil, err
		}
	}
	// A random 16-byte serial, positive and with its top byte non-zero
	// so it encodes in exactly 16 bytes.
	serial := make([]byte, 16)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	serial[0] = serial[0]&0x7f | 0x40
	tmpl := x509.Certificate{
		SerialNumber:       new(big.Int).SetBytes(serial),
		Subject:            pkix.Name{CommonName: id.DNSHostname},
		NotBefore:          now.Add(-rdpCertBackdate),
		NotAfter:           now.Add(rdpCertValidity),
		KeyUsage:           x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	if id.DNSHostname != "" {
		tmpl.DNSNames = []string{id.DNSHostname}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), nil
}

// parseRDPCertPEM reads what newRDPCertPEM writes: an RSA key and a
// certificate for it, in that order.
func parseRDPCertPEM(raw []byte) (*rsa.PrivateKey, *x509.Certificate, error) {
	keyBlock, rest := pem.Decode(raw)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, nil, errors.New("no PRIVATE KEY block first")
	}
	certBlock, _ := pem.Decode(rest)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("no CERTIFICATE block after the key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("the key is %T, not RSA", parsed)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("the certificate is not for the key")
	}
	return key, cert, nil
}

func rdpTLSPair(key *rsa.PrivateKey, cert *x509.Certificate) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}
