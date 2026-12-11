// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

const rdpTestCertName = "rdp-3389.pem"

func rdpTestIdentity(host string) Identity {
	return Resolve(map[string]interface{}{"agent_hostname": host, "domain": "CORP"}, "rdp")
}

func mustRDPCertificate(t *testing.T, ks KeyStore, id Identity, now time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	pair, err := rdpCertificate(ks, rdpTestCertName, id, now)
	if err != nil || pair == nil || len(pair.Certificate) == 0 {
		t.Fatalf("rdpCertificate: %v %v", pair, err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("private key is %T", pair.PrivateKey)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("the certificate is not for the key")
	}
	return cert, key
}

// storedRDPCertificate parses the certificate the store holds now.
func storedRDPCertificate(t *testing.T, ks KeyStore) *x509.Certificate {
	t.Helper()
	raw, _, err := ks.LoadOrCreate(rdpTestCertName, func() ([]byte, error) { return nil, errors.New("nothing stored") })
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := parseRDPCertPEM(raw)
	if err != nil {
		t.Fatalf("the stored value does not parse: %v", err)
	}
	return cert
}

func TestRDPCertificateSurvivesARestart(t *testing.T) {
	ks := keystore.Memory()
	id := rdpTestIdentity("fs-win-02")
	now := time.Now()
	first, _ := mustRDPCertificate(t, ks, id, now)
	second, _ := mustRDPCertificate(t, ks, id, now.Add(time.Hour))
	if !bytes.Equal(first.Raw, second.Raw) {
		t.Fatal("a second start an hour later made another certificate")
	}
}

func TestRDPCertificateIsReissuedForANewHostNameWithTheSameKey(t *testing.T) {
	ks := keystore.Memory()
	now := time.Now()
	before, keyBefore := mustRDPCertificate(t, ks, rdpTestIdentity("fs-win-02"), now)
	renamed := rdpTestIdentity("fs-win-03")
	after, keyAfter := mustRDPCertificate(t, ks, renamed, now.Add(time.Minute))
	if after.Subject.CommonName != renamed.DNSHostname {
		t.Fatalf("CN = %q, want %q", after.Subject.CommonName, renamed.DNSHostname)
	}
	if !keyBefore.Equal(keyAfter) {
		t.Fatal("the key changed with the host name")
	}
	if bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("the certificate did not change")
	}
	if stored := storedRDPCertificate(t, ks); !bytes.Equal(stored.Raw, after.Raw) {
		t.Fatal("the store does not hold the reissued certificate")
	}
}

func TestRDPCertificateIsReissuedInItsLastWeek(t *testing.T) {
	ks := keystore.Memory()
	id := rdpTestIdentity("fs-win-02")
	first, key := mustRDPCertificate(t, ks, id, time.Now())

	same, _ := mustRDPCertificate(t, ks, id, first.NotAfter.Add(-8*24*time.Hour))
	if !bytes.Equal(first.Raw, same.Raw) {
		t.Fatal("reissued with eight days left")
	}

	renewed, renewedKey := mustRDPCertificate(t, ks, id, first.NotAfter.Add(-6*24*time.Hour))
	if !renewed.NotAfter.After(first.NotAfter) {
		t.Fatalf("NotAfter %v is not later than %v", renewed.NotAfter, first.NotAfter)
	}
	if !key.Equal(renewedKey) {
		t.Fatal("the key changed on renewal")
	}
	if stored := storedRDPCertificate(t, ks); !bytes.Equal(stored.Raw, renewed.Raw) {
		t.Fatal("the store does not hold the renewed certificate")
	}
}

func TestRDPCertificateRecoversFromAValueThatDoesNotParse(t *testing.T) {
	ks := keystore.Memory()
	if err := ks.Replace(rdpTestCertName, []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	cert, _ := mustRDPCertificate(t, ks, rdpTestIdentity("fs-win-02"), time.Now())
	if stored := storedRDPCertificate(t, ks); !bytes.Equal(stored.Raw, cert.Raw) {
		t.Fatal("the new pair was not stored")
	}
}

// otherRDPPEM is a stored value in the sensor's layout whose key or
// certificate is not the shape the sensor makes.
func otherRDPPEM(t *testing.T, bits int, sig x509.SignatureAlgorithm, subject pkix.Name, certKey *rsa.PrivateKey) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	if certKey == nil {
		certKey = key
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: subject,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 6, 0),
		SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), key
}

// A stored pair that is not the sensor's shape is replaced like one that
// does not parse: a new key, and the new pair stored.
func TestRDPCertificateReplacesAStoredPairOfAnotherShape(t *testing.T) {
	id := rdpTestIdentity("fs-win-02")
	cn := pkix.Name{CommonName: id.DNSHostname}
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		bits    int
		sig     x509.SignatureAlgorithm
		subject pkix.Name
		certKey *rsa.PrivateKey
	}{
		{"an RSA-1024 key", 1024, x509.SHA256WithRSA, cn, nil},
		{"an RSA-3072 key", 3072, x509.SHA256WithRSA, cn, nil},
		{"a SHA-384 signature", 2048, x509.SHA384WithRSA, cn, nil},
		{"a subject with an organization", 2048, x509.SHA256WithRSA, pkix.Name{CommonName: id.DNSHostname, Organization: []string{"x"}}, nil},
		{"a subject of two CNs", 2048, x509.SHA256WithRSA, pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: oidCommonName, Value: id.DNSHostname}, {Type: oidCommonName, Value: "other"},
		}}, nil},
		{"a CN followed by another attribute", 2048, x509.SHA256WithRSA, pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: oidCommonName, Value: id.DNSHostname}, {Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "x"},
		}}, nil},
		{"a certificate for another key", 2048, x509.SHA256WithRSA, cn, stranger},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, oldKey := otherRDPPEM(t, tc.bits, tc.sig, tc.subject, tc.certKey)
			if _, _, err := parseRDPCertPEM(raw); err == nil {
				t.Fatal("parseRDPCertPEM accepted it")
			}
			ks := keystore.Memory()
			if err := ks.Replace(rdpTestCertName, raw); err != nil {
				t.Fatal(err)
			}
			cert, key := mustRDPCertificate(t, ks, id, time.Now())
			if key.Equal(oldKey) || key.N.BitLen() != 2048 {
				t.Fatalf("kept the stored key (%d bits)", key.N.BitLen())
			}
			if stored := storedRDPCertificate(t, ks); !bytes.Equal(stored.Raw, cert.Raw) {
				t.Fatal("the new pair was not stored")
			}
		})
	}
}

// The certificate has the shape of the one a Windows host makes for RDP.
func TestRDPCertificateLooksLikeTheHostsOwn(t *testing.T) {
	id := rdpTestIdentity("fs-win-02")
	now := time.Now().Truncate(time.Second)
	a, key := mustRDPCertificate(t, keystore.Memory(), id, now)
	b, _ := mustRDPCertificate(t, keystore.Memory(), id, now)

	if a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Error("two certificates have the same serial")
	}
	for _, c := range []*x509.Certificate{a, b} {
		serial := c.SerialNumber.Bytes()
		if c.SerialNumber.Sign() <= 0 || len(serial) != 16 || serial[0]&0x80 != 0 {
			t.Errorf("serial % x: want 16 bytes, top bit clear", serial)
		}
	}
	want := "CN=" + id.DNSHostname
	if a.Subject.String() != want || a.Issuer.String() != want {
		t.Errorf("subject %q issuer %q, want %q", a.Subject, a.Issuer, want)
	}
	if !a.NotBefore.Equal(now.Add(-24*time.Hour)) || !a.NotAfter.Equal(a.NotBefore.AddDate(0, 6, 0)) {
		t.Errorf("valid %v to %v; want from %v for six months", a.NotBefore, a.NotAfter, now.Add(-24*time.Hour))
	}
	if key.N.BitLen() != 2048 || a.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("RSA-%d, %v", key.N.BitLen(), a.SignatureAlgorithm)
	}
	if len(a.DNSNames) != 0 || len(a.IPAddresses) != 0 || a.BasicConstraintsValid {
		t.Errorf("SAN %v %v, basic constraints %v", a.DNSNames, a.IPAddresses, a.BasicConstraintsValid)
	}

	// The extensions: extended key usage serverAuth, then key usage
	// keyEncipherment and dataEncipherment, neither critical, nothing else.
	wantExt := []struct {
		id    asn1.ObjectIdentifier
		value []byte
	}{
		{asn1.ObjectIdentifier{2, 5, 29, 37}, []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}},
		{asn1.ObjectIdentifier{2, 5, 29, 15}, []byte{0x03, 0x02, 0x04, 0x30}},
	}
	if len(a.Extensions) != len(wantExt) {
		t.Fatalf("extensions %+v", a.Extensions)
	}
	for i, w := range wantExt {
		e := a.Extensions[i]
		if !e.Id.Equal(w.id) || e.Critical || !bytes.Equal(e.Value, w.value) {
			t.Errorf("extension %d: %v critical=%v % x; want %v not critical % x", i, e.Id, e.Critical, e.Value, w.id, w.value)
		}
	}
	if a.KeyUsage != x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment {
		t.Errorf("key usage %#x", a.KeyUsage)
	}
	if len(a.ExtKeyUsage) != 1 || a.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("extended key usage %v", a.ExtKeyUsage)
	}

	text := strings.ToLower(a.Subject.String() + " " + a.Issuer.String())
	for _, word := range []string{"hpot", "deception", "honey", "canary", "decoy"} {
		if strings.Contains(text, word) {
			t.Errorf("the certificate names %q: %s", word, text)
		}
	}
}

// failingStore gives nothing and keeps nothing, as a read-only or full
// state directory does.
type failingStore struct{}

func (failingStore) LoadOrCreate(string, func() ([]byte, error)) ([]byte, bool, error) {
	return nil, false, errors.New("read-only file system")
}
func (failingStore) Replace(string, []byte) error { return errors.New("read-only file system") }

// A store that cannot give or keep the key does not keep the sensor down:
// it runs this process on a key held in memory, the same one each start.
func TestRDPCertificateFallsBackToMemoryWhenTheStoreFails(t *testing.T) {
	id := rdpTestIdentity("fs-win-02")
	now := time.Now()
	first, key := mustRDPCertificate(t, failingStore{}, id, now)
	_, again := mustRDPCertificate(t, failingStore{}, id, now.Add(time.Minute))
	if first.Subject.CommonName != id.DNSHostname {
		t.Errorf("CN = %q", first.Subject.CommonName)
	}
	if !key.Equal(again) {
		t.Error("each start made a new key")
	}
}

// A stored pair the store cannot replace when it is reissued is still
// served, reissued in memory.
func TestRDPCertificateIsServedWhenAReissueCannotBeStored(t *testing.T) {
	ks := keystore.Memory()
	_, key := mustRDPCertificate(t, ks, rdpTestIdentity("fs-win-02"), time.Now())
	raw, _, err := ks.LoadOrCreate(rdpTestCertName, nil)
	if err != nil {
		t.Fatal(err)
	}
	ro := readOnlyStore{raw}
	renamed := rdpTestIdentity("fs-win-03")
	cert, roKey := mustRDPCertificate(t, ro, renamed, time.Now())
	if cert.Subject.CommonName != renamed.DNSHostname || !key.Equal(roKey) {
		t.Fatalf("CN %q, same key %v", cert.Subject.CommonName, key.Equal(roKey))
	}
}

type readOnlyStore struct{ raw []byte }

func (s readOnlyStore) LoadOrCreate(string, func() ([]byte, error)) ([]byte, bool, error) {
	return append([]byte(nil), s.raw...), false, nil
}
func (readOnlyStore) Replace(string, []byte) error { return errors.New("read-only file system") }

// handshakeRDPCert runs one TLS handshake against c and returns the
// certificate it served. The client does not verify it: the sensor's
// certificate names no SAN, as a Windows host's does not.
func handshakeRDPCert(t *testing.T, c *rdpCert) *x509.Certificate {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer server.Close()
		_ = tls.Server(server, &tls.Config{GetCertificate: c.getCertificate}).Handshake()
	}()
	tc := tls.Client(client, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = tc.Close()
	wg.Wait()
	return tc.ConnectionState().PeerCertificates[0]
}

// A sensor that runs past its certificate's end reissues it at the next
// handshake, for the same key, and stores it.
func TestRDPCertificateIsCheckedAtEachHandshake(t *testing.T) {
	ks := keystore.Memory()
	id := rdpTestIdentity("fs-win-02")
	var mu sync.Mutex
	clock := time.Now()
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	c, err := newRDPCert(ks, rdpTestCertName, id, now)
	if err != nil {
		t.Fatal(err)
	}
	first := handshakeRDPCert(t, c)
	if again := handshakeRDPCert(t, c); !bytes.Equal(again.Raw, first.Raw) {
		t.Fatal("a second handshake served another certificate")
	}

	mu.Lock()
	clock = first.NotAfter.Add(time.Hour)
	mu.Unlock()
	served := handshakeRDPCert(t, c)
	if !served.NotAfter.After(clock) {
		t.Fatalf("served a certificate that ended %v at %v", served.NotAfter, clock)
	}
	if !served.PublicKey.(*rsa.PublicKey).Equal(first.PublicKey) {
		t.Fatal("the key changed")
	}
	if stored := storedRDPCertificate(t, ks); !bytes.Equal(stored.Raw, served.Raw) {
		t.Fatal("the reissued certificate was not stored")
	}
}

// switchStore is a working store until fail is set, then one that gives
// and keeps nothing.
type switchStore struct {
	KeyStore
	fail atomic.Bool
}

func (s *switchStore) LoadOrCreate(name string, create func() ([]byte, error)) ([]byte, bool, error) {
	if s.fail.Load() {
		return failingStore{}.LoadOrCreate(name, create)
	}
	return s.KeyStore.LoadOrCreate(name, create)
}

func (s *switchStore) Replace(name string, data []byte) error {
	if s.fail.Load() {
		return failingStore{}.Replace(name, data)
	}
	return s.KeyStore.Replace(name, data)
}

// A store that fails when a handshake needs a reissue does not change
// the key: the certificate in use is reissued in memory for its own key.
func TestRDPCertificateKeepsItsKeyWhenTheStoreFailsAtAHandshake(t *testing.T) {
	ks := &switchStore{KeyStore: keystore.Memory()}
	id := rdpTestIdentity("fs-win-02")
	var mu sync.Mutex
	clock := time.Now()
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	c, err := newRDPCert(ks, "rdp-3390.pem", id, now)
	if err != nil {
		t.Fatal(err)
	}
	first := handshakeRDPCert(t, c)

	ks.fail.Store(true)
	mu.Lock()
	clock = first.NotAfter.Add(time.Hour)
	mu.Unlock()
	served := handshakeRDPCert(t, c)
	if !served.NotAfter.After(clock) {
		t.Fatalf("served a certificate that ended %v at %v", served.NotAfter, clock)
	}
	if !served.PublicKey.(*rsa.PublicKey).Equal(first.PublicKey) {
		t.Fatal("the key changed when the store failed")
	}
	if again := handshakeRDPCert(t, c); !bytes.Equal(again.Raw, served.Raw) {
		t.Fatal("the next handshake reissued again")
	}
}
