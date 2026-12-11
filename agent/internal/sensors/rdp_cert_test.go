// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"strings"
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
	now := time.Now()
	first, key := mustRDPCertificate(t, ks, id, now)

	same, _ := mustRDPCertificate(t, ks, id, now.Add(172*24*time.Hour))
	if !bytes.Equal(first.Raw, same.Raw) {
		t.Fatal("reissued with eight days left")
	}

	renewed, renewedKey := mustRDPCertificate(t, ks, id, now.Add(174*24*time.Hour))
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

func TestRDPCertificateLooksLikeTheHostsOwn(t *testing.T) {
	id := rdpTestIdentity("fs-win-02")
	now := time.Now()
	a, _ := mustRDPCertificate(t, keystore.Memory(), id, now)
	b, _ := mustRDPCertificate(t, keystore.Memory(), id, now)
	if a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Error("two stores gave the same serial")
	}
	if a.SerialNumber.Sign() <= 0 || a.SerialNumber.BitLen() <= 1 {
		t.Errorf("serial %v", a.SerialNumber)
	}
	if got, want := a.Subject.String(), "CN="+id.DNSHostname; got != want {
		t.Errorf("Subject = %q, want %q", got, want)
	}
	if d := a.NotAfter.Sub(a.NotBefore); d != 181*24*time.Hour {
		t.Errorf("validity %v, want 181 days", d)
	}
	if a.KeyUsage != x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment {
		t.Errorf("key usage %#x", a.KeyUsage)
	}
	if len(a.ExtKeyUsage) != 1 || a.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("extended key usage %v", a.ExtKeyUsage)
	}
	if a.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("signature %v", a.SignatureAlgorithm)
	}
	text := strings.ToLower(a.Subject.String() + " " + a.Issuer.String() + " " + strings.Join(a.DNSNames, " "))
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
