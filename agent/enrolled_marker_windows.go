// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"log"

	"golang.org/x/sys/windows/registry"
)

// ensureEnrolledMarker sets the registry value an MSI upgrade reads to
// start the service (enrolled_marker.go) when an enrolled agent runs as a
// package's service. It logs once when it sets it, or why it could not,
// and never stops the agent: without it an upgrade leaves the service
// stopped until the next boot.
func ensureEnrolledMarker(enrolled bool) {
	if !shouldMarkEnrolled(packageManaged, isWindowsService(), enrolled) {
		return
	}
	changed, err := syncEnrolledMarker(registryMarker{})
	switch {
	case err != nil:
		log.Printf(`warning: %v (HKLM\%s\%s); an upgrade of the MSI will not start the service`, err, enrolledMarkerKey, enrolledMarkerName)
	case changed:
		log.Printf(`set HKLM\%s\%s: an upgrade of the MSI starts the service`, enrolledMarkerKey, enrolledMarkerName)
	}
}

// registryMarker is the marker in the 64-bit view of HKLM, where the MSI
// (an x64 package) reads it.
type registryMarker struct{}

func (registryMarker) enrolledMarker() (uint32, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, enrolledMarkerKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(enrolledMarkerName)
	switch {
	case errors.Is(err, registry.ErrNotExist), errors.Is(err, registry.ErrUnexpectedType):
		return 0, false, nil
	case err != nil:
		return 0, false, err
	}
	if v != 1 {
		return 0, true, nil // any other value is not the marker
	}
	return 1, true, nil
}

func (registryMarker) setEnrolledMarker(v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, enrolledMarkerKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(enrolledMarkerName, v)
}
