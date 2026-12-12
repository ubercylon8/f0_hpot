// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"log"
	"sort"
	"sync"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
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
	// maxDecoyCacheEntries is MAX_DECOY_HAVE in packages/shared/src/agent.ts:
	// the most hashes a heartbeat may list, all of which the cache can hold
	// within maxDecoyCacheBytes.
	maxDecoyCacheEntries = 1024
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
	// awaited is, by sensor id, how many files the last resolve left out
	// because their bytes were not held: they come on a later heartbeat.
	awaited map[string]int
}

// awaitedFiles is, by sensor id, how many files the last resolve left out
// until their bytes arrive; sensors with none are not listed.
func (c *decoyCache) awaitedFiles() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.awaited))
	for id, n := range c.awaited {
		out[id] = n
	}
	return out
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
	if decoyhash.Of(b) != h {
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

	// First every received file's bytes, so one sensor's file can take the
	// bytes another sensor's entry for the same hash brought.
	received := map[[2]int]bool{} // spec, entry → its data hashes to its sha256
	for i, s := range specs {
		entries, _ := s.Config["files"].([]interface{})
		for j, e := range entries {
			h, ok := cacheable(e)
			if !ok {
				continue
			}
			m := e.(map[string]interface{})
			data, has := m["data"]
			if !has {
				continue
			}
			b, ok := decodeData(data)
			if !ok {
				continue // the parser's to drop
			}
			if decoyhash.Of(b) != h {
				name, _ := m["name"].(string)
				c.logOnce(h, "[decoys] file %q: the bytes received do not hash to its sha256; left out", name)
				received[[2]int{i, j}] = false
				continue
			}
			received[[2]int{i, j}] = true
			c.put(h, b)
		}
	}

	awaited := map[string]int{}
	out := make([]SensorSpec, len(specs))
	for i, s := range specs {
		out[i] = s
		entries, ok := s.Config["files"].([]interface{})
		if !ok {
			continue
		}
		files := make([]interface{}, 0, len(entries))
		for j, e := range entries {
			h, ok := cacheable(e)
			if !ok {
				files = append(files, e)
				continue
			}
			m := e.(map[string]interface{})
			if _, has := m["data"]; has {
				if match, checked := received[[2]int{i, j}]; !checked || match {
					files = append(files, e)
				}
				continue
			}
			b, held := c.get(h)
			if !held {
				awaited[s.ID]++
				name, _ := m["name"].(string)
				c.logOnce(h, "[decoys] file %q: bytes not held; left out until a later heartbeat brings them", name)
				continue
			}
			f := make(map[string]interface{}, len(m)+1)
			for k, v := range m {
				f[k] = v
			}
			f["data"] = base64.StdEncoding.EncodeToString(b)
			files = append(files, f)
		}
		cfg := make(map[string]interface{}, len(s.Config))
		for k, v := range s.Config {
			cfg[k] = v
		}
		cfg["files"] = files
		out[i].Config = cfg
	}
	c.mu.Lock()
	c.awaited = awaited
	c.mu.Unlock()
	return out
}

// decodeData decodes a delivered data value: standard base64 of at most
// maxDecoyData bytes, its length checked before it is decoded.
func decodeData(data interface{}) ([]byte, bool) {
	s, ok := data.(string)
	if !ok || len(s) > base64.StdEncoding.EncodedLen(maxDecoyData) {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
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
	if !decoyhash.Valid(h) {
		return "", false
	}
	return h, true
}
