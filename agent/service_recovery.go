// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"slices"
	"time"
)

// The Windows service's recovery actions: after a crash the SCM restarts
// it after 10 s, then 30 s, then 60 s (the last repeats), and forgets the
// count after a day without one; the posture of Restart=always on systemd.
// The one-line installer's --install sets them when it creates the service
// (install_windows.go). An MSI cannot (wixl 0.106 has no
// ServiceConfigFailureActions), so a package-managed agent running as a
// service sets them itself (ensureRecoveryActions, service_windows.go).
var serviceRestartDelays = []time.Duration{10 * time.Second, 30 * time.Second, 60 * time.Second}

const serviceRecoveryResetSeconds = 86400

// recoveryAction is one SCM failure action: a restart or not, after delay.
// It stands for mgr.RecoveryAction, which exists only on Windows.
type recoveryAction struct {
	restart bool
	delay   time.Duration
}

// serviceRecoveryActions are the agent's recovery actions.
func serviceRecoveryActions() []recoveryAction {
	out := make([]recoveryAction, 0, len(serviceRestartDelays))
	for _, d := range serviceRestartDelays {
		out = append(out, recoveryAction{restart: true, delay: d})
	}
	return out
}

// recoveryService is the recovery settings of the agent's service in the
// SCM.
type recoveryService interface {
	// recoveryActions are the actions and the reset period, in seconds.
	recoveryActions() ([]recoveryAction, uint32, error)
	setRecoveryActions(actions []recoveryAction, resetSeconds uint32) error
}

// shouldSyncRecoveryActions reports whether this process sets its service's
// recovery actions: only a package-managed agent the SCM started. The
// one-line installer's service already has them, and a process started
// from a console has no service of its own to change.
func shouldSyncRecoveryActions(packageManaged, asService bool) bool {
	return packageManaged && asService
}

// syncRecoveryActions gives s the agent's recovery actions when it holds
// others, and reports whether it did. An error is for the caller to log:
// the agent runs on without them.
func syncRecoveryActions(s recoveryService) (bool, error) {
	actions, reset, err := s.recoveryActions()
	if err != nil {
		return false, fmt.Errorf("read the recovery actions: %w", err)
	}
	want := serviceRecoveryActions()
	if reset == serviceRecoveryResetSeconds && slices.Equal(actions, want) {
		return false, nil
	}
	if err := s.setRecoveryActions(want, serviceRecoveryResetSeconds); err != nil {
		return false, fmt.Errorf("set the recovery actions: %w", err)
	}
	return true, nil
}
