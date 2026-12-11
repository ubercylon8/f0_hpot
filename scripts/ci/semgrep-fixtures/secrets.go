// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fixture for the credential rule in .semgrep.yml, run by
// scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not
// part of the agent module. The values are words, not credentials.

package fixture

import "os"

// ruleid: no-hardcoded-secrets
const password = "fixture-value"

// ruleid: no-hardcoded-secrets
var secret = "fixture-value"

func use() string {
	// ruleid: no-hardcoded-secrets
	token := "fixture-value"
	// ruleid: no-hardcoded-secrets
	apiKey = "fixture-value"

	// ok: no-hardcoded-secrets
	fromEnv := os.Getenv("F0_ENROLLMENT_TOKEN")
	// ok: no-hardcoded-secrets
	banner := "fixture-value"
	// ok: no-hardcoded-secrets
	token = ""
	return token + fromEnv + banner
}
