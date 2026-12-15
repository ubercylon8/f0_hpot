// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "fmt"

// The MSI cannot find the agent's state file before it installs (wixl has
// no file search), but it can read the registry: HKLM\<key>\<name>, a
// DWORD 1, says this host's agent is enrolled. The MSI writes it when it
// enrols the agent, starts the service on an upgrade when it finds it, and
// deletes the key on uninstall (packaging/f0-deception-agent.wxs). An
// enrolled agent run by a package's service writes it too, at every start:
// it is the one authority on being enrolled, so a host enrolled otherwise
// (the one-line installer's agent, migrated) is started by the next
// upgrade as well. One registry value, never a file.
const (
	enrolledMarkerKey  = `Software\f0_hpot\agent`
	enrolledMarkerName = "Enrolled"
)

// enrolledMarkerStore reads and writes the marker (the registry on Windows).
type enrolledMarkerStore interface {
	// enrolledMarker is the value, and whether there is one.
	enrolledMarker() (uint32, bool, error)
	setEnrolledMarker(uint32) error
}

// shouldMarkEnrolled: only an enrolled agent run by a package's service;
// the one-line installer's service and an agent run by hand leave the
// registry alone.
func shouldMarkEnrolled(packageManaged, asService, enrolled bool) bool {
	return packageManaged && asService && enrolled
}

// syncEnrolledMarker sets the marker to 1 unless it is 1 already, and
// reports whether it changed it.
func syncEnrolledMarker(m enrolledMarkerStore) (bool, error) {
	v, found, err := m.enrolledMarker()
	if err != nil {
		return false, fmt.Errorf("read the enrolled marker: %w", err)
	}
	if found && v == 1 {
		return false, nil
	}
	if err := m.setEnrolledMarker(1); err != nil {
		return false, fmt.Errorf("set the enrolled marker: %w", err)
	}
	return true, nil
}
