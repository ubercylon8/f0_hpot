// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sync"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// The RDP certificate has the shape of the one a Windows host makes for
// itself: valid from a day before it was made for exactly 183 days
// (15,811,200 seconds, as a Windows host's own), and reissued for the
// same key in its last week, so a client that pinned the key sees no
// change.
//
// A certificate stored before the validity was 183 days (six calendar
// months, 181 to 184 days) is served as it is until its own last week:
// renewal looks at its NotAfter alone, so an upgrade changes nothing a
// client that pinned it would see.
const (
	rdpCertValidity = 183 * 24 * time.Hour
	rdpCertBackdate = 24 * time.Hour
	rdpCertRenewal  = 7 * 24 * time.Hour
	rdpCertKeyBits  = 2048
)

// rdpCertName is the CN a Windows host gives its own RDP certificate. Not
// in a domain (the workgroup), the computer name as NetBIOS has it: upper
// case, at most 15 characters. In a domain, the host's DNS name.
func rdpCertName(id Identity) string {
	if id.NBDomain == "WORKGROUP" && id.NBComputer != "" {
		return id.NBComputer
	}
	// Not compared with a domain-joined Windows host's certificate.
	return id.DNSHostname
}

// The two extensions of a Windows RDP certificate, in its order and both
// not critical: extended key usage serverAuth, then key usage
// keyEncipherment and dataEncipherment. Go marks a key usage it renders
// itself as critical, so both are written here.
var (
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidServerAuth     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidCommonName     = asn1.ObjectIdentifier{2, 5, 4, 3}
	rdpCertExtensions = mustRDPCertExtensions()
)

func mustRDPCertExtensions() []pkix.Extension {
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{oidServerAuth})
	if err != nil {
		panic(err)
	}
	// keyEncipherment is bit 2, dataEncipherment bit 3: 0011 in the top
	// nibble, four unused bits.
	ku, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x30}, BitLength: 4})
	if err != nil {
		panic(err)
	}
	return []pkix.Extension{{Id: oidExtKeyUsage, Value: eku}, {Id: oidKeyUsage, Value: ku}}
}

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
// block. The first call makes them. A stored value that does not parse,
// or is not the shape the sensor makes (an RSA-2048 key, a SHA-256 RSA
// signature, a subject of the CN alone), is replaced by a new pair; a
// certificate for another host name, or with less than a week left, is
// reissued for the same key and stored again. When ks cannot give or keep
// the value, the pair is kept in memory for this process instead, and
// that is logged once.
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
	if rdpCertDue(cert, id, now) {
		return rdpReplaceCert(ks, name, key, id, now)
	}
	return rdpTLSPair(key, cert), nil
}

// rdpCertDue reports whether cert must be reissued: it names another host,
// or it has less than a week left (or none). The name a certificate
// stored before rdpCertName had (the DNS host name, lower case, for a
// host not in a domain) is this host's too: such a certificate is kept
// until its last week, and then reissued under rdpCertName.
func rdpCertDue(cert *x509.Certificate, id Identity, now time.Time) bool {
	cn := cert.Subject.CommonName
	return cn != rdpCertName(id) && cn != id.DNSHostname || cert.NotAfter.Sub(now) < rdpCertRenewal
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
// RSA-2048 key when key is nil, and renders both as PEM. The certificate
// is a Windows host's own: subject and issuer rdpCertName as CN alone, no
// subject alternative name, no basic constraints.
func newRDPCertPEM(key *rsa.PrivateKey, id Identity, now time.Time) ([]byte, error) {
	if key == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, rdpCertKeyBits); err != nil {
			return nil, err
		}
	}
	serial, err := rdpCertSerial()
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-rdpCertBackdate)
	tmpl := x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{CommonName: rdpCertName(id)},
		NotBefore:          notBefore,
		NotAfter:           notBefore.Add(rdpCertValidity),
		ExtraExtensions:    rdpCertExtensions,
		SignatureAlgorithm: x509.SHA256WithRSA,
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

// rdpCertSerial is a random 16-byte serial: the top bit clear so it is
// positive, the next one set so it takes all 16 bytes.
func rdpCertSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] = b[0]&0x7f | 0x40
	return new(big.Int).SetBytes(b), nil
}

// parseRDPCertPEM reads what newRDPCertPEM writes: an RSA-2048 key and a
// certificate for it, signed SHA-256 with RSA, whose subject is a CN and
// nothing else. Anything else is an error, and the caller makes a new
// pair.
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
	if bits := key.N.BitLen(); bits != rdpCertKeyBits {
		return nil, nil, fmt.Errorf("the key is RSA-%d, not RSA-%d", bits, rdpCertKeyBits)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("the certificate is not for the key")
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return nil, nil, fmt.Errorf("the certificate is signed %v, not SHA-256 with RSA", cert.SignatureAlgorithm)
	}
	if names := cert.Subject.Names; len(names) != 1 || !names[0].Type.Equal(oidCommonName) {
		return nil, nil, fmt.Errorf("the subject %q is not a CN alone", cert.Subject.String())
	}
	return key, cert, nil
}

func rdpTLSPair(key *rsa.PrivateKey, cert *x509.Certificate) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}

// rdpCert is the certificate an RDP sensor serves. It is checked again at
// each handshake, so a sensor that runs for months never serves one past
// its end: in its last week it is reissued for the same key and stored.
type rdpCert struct {
	ks   KeyStore
	name string
	id   Identity
	now  func() time.Time

	mu   sync.Mutex
	pair *tls.Certificate
}

// newRDPCert loads the sensor's certificate (rdpCertificate) and keeps it
// for the handshakes to come.
func newRDPCert(ks KeyStore, name string, id Identity, now func() time.Time) (*rdpCert, error) {
	pair, err := rdpCertificate(ks, name, id, now())
	if err != nil {
		return nil, err
	}
	return &rdpCert{ks: ks, name: name, id: id, now: now, pair: pair}, nil
}

// getCertificate serves as tls.Config.GetCertificate. When the store
// cannot give the certificate at reissue, the one in use is reissued in
// memory for the key it already has, so the key a client saw stays put.
func (c *rdpCert) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !rdpCertDue(c.pair.Leaf, c.id, now) {
		return c.pair, nil
	}
	pair, err := rdpCertificateFrom(c.ks, c.name, c.id, now)
	if errors.Is(err, errRDPStore) {
		if _, logged := rdpFallbackLogged.LoadOrStore(c.name, true); !logged {
			log.Printf("[rdp] %s: %v; the certificate is reissued in memory until the agent restarts", c.name, err)
		}
		pair, err = rdpReissueInMemory(c.pair, c.id, now)
	}
	if err != nil {
		log.Printf("[rdp] %s: reissue failed (%v); serving the certificate it has", c.name, err)
		return c.pair, nil
	}
	c.pair = pair
	return c.pair, nil
}

// rdpReissueInMemory issues a certificate for the key of pair, kept
// nowhere but in the pair it returns.
func rdpReissueInMemory(pair *tls.Certificate, id Identity, now time.Time) (*tls.Certificate, error) {
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the key in use is %T, not RSA", pair.PrivateKey)
	}
	raw, err := newRDPCertPEM(key, id, now)
	if err != nil {
		return nil, err
	}
	key, cert, err := parseRDPCertPEM(raw)
	if err != nil {
		return nil, err
	}
	return rdpTLSPair(key, cert), nil
}
