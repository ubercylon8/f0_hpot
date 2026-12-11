// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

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

// decoyEpochKey names the stored decoy epoch.
const decoyEpochKey = "decoy-epoch"

// LoadDecoyEpoch returns this agent's decoy epoch (see SetDecoyEpoch): the
// time stored under decoy-epoch in ks, which the first call stores as start,
// the agent process's start time. So the decoy files of each agent are dated
// in the months before it was first set up, and stay put across restarts.
// With no store, or a stored value that is not an RFC 3339 time from 1980
// to 2099, it logs once and returns start; a bad value is replaced by it.
func LoadDecoyEpoch(ks KeyStore, start time.Time) time.Time {
	start = start.UTC().Truncate(time.Second)
	if ks == nil {
		log.Printf("[decoyfs] no key store: decoy files are dated back from this process's start")
		return start
	}
	stamp := []byte(start.Format(time.RFC3339))
	raw, _, err := ks.LoadOrCreate(decoyEpochKey, func() ([]byte, error) { return stamp, nil })
	if err != nil {
		log.Printf("[decoyfs] %s: %v; decoy files are dated back from this process's start", decoyEpochKey, err)
		return start
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err == nil && decoyYear(t) {
		return t.UTC()
	}
	if err := ks.Replace(decoyEpochKey, stamp); err != nil {
		log.Printf("[decoyfs] %s holds no usable time and cannot be replaced (%v); decoy files are dated back from this process's start", decoyEpochKey, err)
	} else {
		log.Printf("[decoyfs] %s held no usable time; it is now this process's start", decoyEpochKey)
	}
	return start
}
