// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"sort"
	"sync"
)

// The decoy cache: the bytes of the token files the sensors serve, kept in
// memory by their SHA-256 so the console need not send them on every
// heartbeat. Each heartbeat lists the hashes held (decoy_have); the console
// then sends a held file's sha256 without its data, and the cache puts the
// bytes back before the sensors see the configuration. Nothing is written
// to disk: after a restart the first heartbeat lists nothing and receives
// every file.
const (
	// maxDecoyCacheBytes is DECOY_FILE_LIMITS.maxAgentArtifactBytes in
	// packages/shared/src/agent.ts: the most bytes of token files the
	// console gives one agent.
	maxDecoyCacheBytes = 4 << 20
	// maxDecoyCacheEntries bounds the entries whatever their size; it is
	// within MAX_DECOY_HAVE (1024), the most hashes a heartbeat may list.
	maxDecoyCacheEntries = 64
	// maxDecoyData is DECOY_FILE_LIMITS.maxArtifactBytes: data longer than
	// its base64 is not decoded (the sensors' parser refuses it).
	maxDecoyData = 256 << 10
)

// decoyCache is safe for concurrent use; its zero value is empty.
type decoyCache struct {
	mu      sync.Mutex
	entries map[string][]byte // hex SHA-256 → bytes that hash to it
	total   int               // bytes held
	// logged holds the hashes already logged as mismatched or missing, so
	// each is said once while the configuration names it.
	logged map[string]bool
	// awaited is how many files the last resolve left out because their
	// bytes were not held: they come on a later heartbeat.
	awaited int
}

// awaitedFiles is how many files the last resolve left out until their
// bytes arrive.
func (c *decoyCache) awaitedFiles() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.awaited
}

// have lists the hashes held, sorted.
func (c *decoyCache) have() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.entries))
	for h := range c.entries {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// get returns the bytes held for hash h, checked again against h: bytes
// that no longer hash to it are dropped and never returned.
func (c *decoyCache) get(h string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.entries[h]
	if !ok {
		return nil, false
	}
	if hexSHA256(b) != h {
		c.dropLocked(h)
		c.logOnceLocked(h, "[decoys] held bytes for %s… do not hash to it; dropped", h[:12])
		return nil, false
	}
	return b, true
}

// put keeps b, whose SHA-256 the caller has checked is h, unless it would
// take the cache over its bounds: the console then keeps sending it.
func (c *decoyCache) put(h string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[h]; ok {
		return
	}
	if len(c.entries) >= maxDecoyCacheEntries || c.total+len(b) > maxDecoyCacheBytes {
		return
	}
	if c.entries == nil {
		c.entries = map[string][]byte{}
	}
	c.entries[h] = append([]byte(nil), b...)
	c.total += len(b)
}

// keep drops every entry, and every logged hash, not in referenced.
func (c *decoyCache) keep(referenced map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for h := range c.entries {
		if !referenced[h] {
			c.dropLocked(h)
		}
	}
	for h := range c.logged {
		if !referenced[h] {
			delete(c.logged, h)
		}
	}
}

func (c *decoyCache) dropLocked(h string) {
	c.total -= len(c.entries[h])
	delete(c.entries, h)
}

func (c *decoyCache) logOnceLocked(h, format string, args ...interface{}) {
	if c.logged[h] {
		return
	}
	if c.logged == nil {
		c.logged = map[string]bool{}
	}
	c.logged[h] = true
	log.Printf(format, args...)
}

func (c *decoyCache) logOnce(h, format string, args ...interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logOnceLocked(h, format, args...)
}

// resolve returns the delivered specs with every token file's bytes in
// place, and the cache brought in line with them. A file delivered with
// data and sha256 is checked (bytes that do not hash to it are left out)
// and cached; one with sha256 alone takes its bytes from the cache, or is
// left out for now: its hash is then not listed, so the next answer
// carries the bytes. Entries no delivered file names are dropped first.
// Every other entry, and every other key, is passed on as delivered, for
// the sensors' parser to keep or drop. The specs given are not changed.
func (c *decoyCache) resolve(specs []SensorSpec) []SensorSpec {
	referenced := map[string]bool{}
	for _, s := range specs {
		entries, _ := s.Config["files"].([]interface{})
		for _, e := range entries {
			if h, ok := cacheable(e); ok {
				referenced[h] = true
			}
		}
	}
	c.keep(referenced)
	c.mu.Lock()
	c.awaited = 0
	c.mu.Unlock()

	out := make([]SensorSpec, len(specs))
	for i, s := range specs {
		out[i] = s
		entries, ok := s.Config["files"].([]interface{})
		if !ok {
			continue
		}
		files := make([]interface{}, 0, len(entries))
		for _, e := range entries {
			if f, keep := c.resolveFile(e); keep {
				files = append(files, f)
			}
		}
		cfg := make(map[string]interface{}, len(s.Config))
		for k, v := range s.Config {
			cfg[k] = v
		}
		cfg["files"] = files
		out[i].Config = cfg
	}
	return out
}

// resolveFile is one entry of resolve: the entry to pass on, or false to
// leave it out.
func (c *decoyCache) resolveFile(e interface{}) (interface{}, bool) {
	h, ok := cacheable(e)
	if !ok {
		return e, true
	}
	m := e.(map[string]interface{})
	name, _ := m["name"].(string)
	if data, has := m["data"]; has {
		s, _ := data.(string)
		if len(s) > base64.StdEncoding.EncodedLen(maxDecoyData) {
			return e, true
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return e, true
		}
		if hexSHA256(b) != h {
			c.logOnce(h, "[decoys] file %q: the bytes received do not hash to its sha256; left out", name)
			return nil, false
		}
		c.put(h, b)
		return e, true
	}
	b, held := c.get(h)
	if !held {
		c.mu.Lock()
		c.awaited++
		c.mu.Unlock()
		c.logOnce(h, "[decoys] file %q: bytes not held; left out until a later heartbeat brings them", name)
		return nil, false
	}
	f := make(map[string]interface{}, len(m)+1)
	for k, v := range m {
		f[k] = v
	}
	f["data"] = base64.StdEncoding.EncodeToString(b)
	return f, true
}

// cacheable returns the hash of a token file entry the cache handles: an
// object with a well-formed sha256 and no text. Anything else is the
// parser's to judge.
func cacheable(e interface{}) (string, bool) {
	m, ok := e.(map[string]interface{})
	if !ok {
		return "", false
	}
	if _, text := m["text"]; text {
		return "", false
	}
	h, _ := m["sha256"].(string)
	if !validSHA256(h) {
		return "", false
	}
	return h, true
}

// validSHA256 is the rule of decoySha256Schema: 64 lowercase hex
// characters.
func validSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return true
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
