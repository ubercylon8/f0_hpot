// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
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
	// to disk; main sets the state directory's store before Apply.
	keys KeyStore = keystore.Memory()
)

// SetKeyStore sets the store sensors keep their keys in. Call it before
// Apply; nil restores a fresh in-memory store.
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

// noHostWriter is the host writer until main sets one: it refuses every
// write, so no test or fuzz target plants a file on the host.
func noHostWriter() *hostwrite.Writer { return hostwrite.Unavailable("no state directory") }

// hostWrites is the writer every file a sensor plants goes through.
var hostWrites = noHostWriter()

// SetHostWriter sets the writer sensors plant their files through: the
// agent's one writer over the manifest in its key directory. Call it before
// Apply; nil restores the default, which refuses every write
// (hostwrite.Unavailable("no state directory")).
func SetHostWriter(w *hostwrite.Writer) {
	if w == nil {
		w = noHostWriter()
	}
	keysMu.Lock()
	defer keysMu.Unlock()
	hostWrites = w
}

func hostWriter() *hostwrite.Writer {
	keysMu.Lock()
	defer keysMu.Unlock()
	return hostWrites
}

// sensorKeyName names a sensor's key by kind and port ("rdp-3389.pem"), not
// by the console's sensor id: a sensor deleted and added again, or one
// from an older console that re-creates every row on a save, gets a new
// id, and should still present the keys of the honeypot on that port.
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

// A seed is 32 random bytes a sensor derives what it shows from, kept in
// the key store so the values hold across restarts, differ between
// sensors, and follow from nothing a client sees, nor from the agent id.
const seedSize = 32

var (
	// seedFallbackKeys holds the seed of a sensor whose key store cannot
	// give or keep it, so the sensor runs on one seed for the process.
	seedFallbackKeys = keystore.Memory()
	// seedFallbackLogged records the names whose fallback has been logged.
	seedFallbackLogged sync.Map
)

// errSeedStore marks a key store failure.
var errSeedStore = errors.New("key store")

// loadSeed returns the seed kept in ks under name; the first call makes
// it. A stored value of another size is replaced by a new seed. When ks
// cannot give or keep the seed, it is kept in memory for this process
// instead (the one just made, if one was), and that is logged once. kind
// starts the log lines.
func loadSeed(kind string, ks KeyStore, name string) [seedSize]byte {
	if ks != KeyStore(seedFallbackKeys) {
		seed, made, err := seedFrom(kind, ks, name)
		if err == nil {
			return seed
		}
		if _, logged := seedFallbackLogged.LoadOrStore(name, true); !logged {
			log.Printf("[%s] %s: %v; the seed is kept in memory until the agent restarts", kind, name, err)
		}
		if made != nil {
			_, _, _ = seedFallbackKeys.LoadOrCreate(name, func() ([]byte, error) { return made, nil })
		}
	}
	seed, _, err := seedFrom(kind, seedFallbackKeys, name)
	if err != nil {
		// A memory store keeps whatever it is given; this is not reached.
		panic(fmt.Sprintf("[%s] %s: %v", kind, name, err))
	}
	return seed
}

// seedFrom loads the seed under name, making and storing it when there is
// none or the stored one has another size. A store failure is an
// errSeedStore, with the seed made for it, if any.
func seedFrom(kind string, ks KeyStore, name string) (seed [seedSize]byte, made []byte, err error) {
	fresh := func() ([]byte, error) {
		made = make([]byte, seedSize)
		_, err := rand.Read(made)
		return made, err
	}
	raw, _, err := ks.LoadOrCreate(name, fresh)
	if err != nil {
		return seed, made, fmt.Errorf("%w: %v", errSeedStore, err)
	}
	if len(raw) != seedSize {
		if raw, err = fresh(); err != nil {
			return seed, nil, err
		}
		if err := ks.Replace(name, raw); err != nil {
			return seed, made, fmt.Errorf("%w: it holds no usable seed and cannot be replaced: %v", errSeedStore, err)
		}
		log.Printf("[%s] %s held no usable seed; it now holds a new one", kind, name)
	}
	copy(seed[:], raw)
	return seed, nil, nil
}

// decoySeedKey names the stored decoy seed.
const decoySeedKey = "decoy-seed"

// LoadDecoySeed returns this agent's decoy seed (see SetDecoySeed): the 32
// bytes stored under decoy-seed in ks, made at the first call. With no
// store it logs once and returns a seed made for this process, so the
// default file times change at the next start.
func LoadDecoySeed(ks KeyStore) [seedSize]byte {
	if ks == nil {
		log.Printf("[decoyfs] no key store: %s is made for this process; default file times change at the next start", decoySeedKey)
		var seed [seedSize]byte
		_, _ = rand.Read(seed[:])
		return seed
	}
	return loadSeed("decoyfs", ks, decoySeedKey)
}
