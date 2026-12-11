// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fixture for the sensor rule in .semgrep.yml, run by
// scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not
// part of the agent module.

package sensors

import (
	"context"
	"os/exec"
)

func handle(ctx context.Context, name string) {
	// ruleid: sensors-no-exec-in-handler
	_ = exec.Command("sh", "-c", name).Run()
	// ruleid: sensors-no-exec-in-handler
	cmd := exec.CommandContext(ctx, name)
	_ = cmd

	// ok: sensors-no-exec-in-handler
	_, _ = exec.LookPath(name)
	// ok: sensors-no-exec-in-handler
	_ = command(name)
}
