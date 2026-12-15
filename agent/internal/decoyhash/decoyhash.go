// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// Package decoyhash names a decoy file's bytes the way the console does:
// the SHA-256 as 64 lowercase hex characters (decoySha256Schema in
// packages/shared/src/agent.ts). The api client's decoy cache and the
// sensors' file parser both use it.
package decoyhash

import (
	"crypto/sha256"
	"encoding/hex"
)

// Of returns the SHA-256 of b as 64 lowercase hex characters.
func Of(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Valid is the rule of decoySha256Schema: 64 lowercase hex characters.
func Valid(s string) bool {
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
