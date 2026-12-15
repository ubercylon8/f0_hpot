// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package decoyhash

import (
	"strings"
	"testing"
)

func TestValidIsDecoySha256Schema(t *testing.T) {
	for _, ok := range []string{strings.Repeat("0", 64), strings.Repeat("af", 32), Of([]byte("x"))} {
		if !Valid(ok) {
			t.Errorf("Valid(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", strings.Repeat("0", 63), strings.Repeat("0", 65), strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
}

func TestOfIsHexSHA256(t *testing.T) {
	// The SHA-256 of the empty input, built so no hash-like literal is
	// written in the repository.
	if got := Of(nil); !strings.HasPrefix(got, "e3b0c442") || len(got) != 64 {
		t.Fatalf("Of(nil) = %s", got)
	}
}
