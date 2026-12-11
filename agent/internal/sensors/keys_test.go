// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"testing"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

func TestSensorKeyName(t *testing.T) {
	if got := sensorKeyName("rdp", 3389, "pem"); got != "rdp-3389.pem" {
		t.Fatalf("sensorKeyName(rdp, 3389, pem) = %q", got)
	}
	if got := sensorKeyName("ssh", 2222, "key"); got != "ssh-2222.key" {
		t.Fatalf("sensorKeyName(ssh, 2222, key) = %q", got)
	}
}

// fakeKeys is a KeyStore that records it was used.
type fakeKeys struct{ loads int }

func (f *fakeKeys) LoadOrCreate(string, func() ([]byte, error)) ([]byte, bool, error) {
	f.loads++
	return []byte("fake"), false, nil
}
func (f *fakeKeys) Replace(string, []byte) error { return nil }

func TestTheDefaultKeyStoreIsInMemory(t *testing.T) {
	t.Cleanup(func() { SetKeyStore(nil) })
	check := func() {
		t.Helper()
		calls := 0
		gen := func() ([]byte, error) { calls++; return []byte{byte(calls)}, nil }
		a, created, err := sensorKeys().LoadOrCreate("ssh-2222.key", gen)
		if err != nil || !created {
			t.Fatalf("first: %q %v %v", a, created, err)
		}
		b, created, err := sensorKeys().LoadOrCreate("ssh-2222.key", gen)
		if err != nil || created || string(a) != string(b) || calls != 1 {
			t.Fatalf("second: %q %v %v calls=%d", b, created, err, calls)
		}
	}
	SetKeyStore(nil)
	check()

	fake := &fakeKeys{}
	SetKeyStore(fake)
	if _, _, _ = sensorKeys().LoadOrCreate("ssh-2222.key", nil); fake.loads != 1 {
		t.Fatal("SetKeyStore did not take effect")
	}
	SetKeyStore(nil)
	check() // a fresh in-memory store: nothing carried over from the first
	if fake.loads != 1 {
		t.Fatal("SetKeyStore(nil) left the previous store in place")
	}

	var _ KeyStore = keystore.Memory()
	var _ KeyStore = keystore.Open(t.TempDir())
}
