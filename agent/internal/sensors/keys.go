// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"sync"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// KeyStore keeps the keys and certificates a sensor must present the same
// way across restarts. *keystore.Store satisfies it.
type KeyStore interface {
	LoadOrCreate(name string, create func() ([]byte, error)) ([]byte, bool, error)
	Replace(name string, data []byte) error
}

var (
	keysMu sync.Mutex
	// The default keeps keys in memory, so no test or fuzz target writes
	// to disk; main sets the state directory's store before StartAll.
	keys KeyStore = keystore.Memory()
)

// SetKeyStore sets the store sensors keep their keys in. Call it before
// StartAll; nil restores a fresh in-memory store.
func SetKeyStore(ks KeyStore) {
	if ks == nil {
		ks = keystore.Memory()
	}
	keysMu.Lock()
	defer keysMu.Unlock()
	keys = ks
}

func sensorKeys() KeyStore {
	keysMu.Lock()
	defer keysMu.Unlock()
	return keys
}

// sensorKeyName names a sensor's key by kind and port ("rdp-3389.pem"), not
// by the console's sensor id: saving the sensors in the console re-creates
// every row, so an id does not survive a save.
func sensorKeyName(kind string, port int, ext string) string {
	return fmt.Sprintf("%s-%d.%s", kind, port, ext)
}
