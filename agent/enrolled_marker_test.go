// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"testing"
)

type fakeMarker struct {
	value   uint32
	found   bool
	readErr error
	setErr  error
	sets    []uint32
}

func (f *fakeMarker) enrolledMarker() (uint32, bool, error) { return f.value, f.found, f.readErr }

func (f *fakeMarker) setEnrolledMarker(v uint32) error {
	f.sets = append(f.sets, v)
	if f.setErr != nil {
		return f.setErr
	}
	f.value, f.found = v, true
	return nil
}

// The registry value is the one the MSI's RegistrySearch reads
// (packaging/f0-deception-agent.wxs, inspect-msi.sh): one name, both sides.
func TestTheEnrolledMarkerIsTheOneTheMSIReads(t *testing.T) {
	if enrolledMarkerKey != `Software\f0_hpot\agent` || enrolledMarkerName != "Enrolled" {
		t.Fatalf(`%s\%s`, enrolledMarkerKey, enrolledMarkerName)
	}
}

// Only an enrolled agent run by a package's service marks the host: the
// one-line installer's service and an agent run by hand do not.
func TestOnlyAnEnrolledPackageManagedServiceMarksTheHost(t *testing.T) {
	for _, c := range []struct {
		packageManaged, asService, enrolled, want bool
	}{
		{true, true, true, true},
		{false, true, true, false},
		{true, false, true, false},
		{true, true, false, false},
		{false, false, false, false},
	} {
		if got := shouldMarkEnrolled(c.packageManaged, c.asService, c.enrolled); got != c.want {
			t.Errorf("packageManaged %v, service %v, enrolled %v: %v, want %v", c.packageManaged, c.asService, c.enrolled, got, c.want)
		}
	}
}

func TestTheEnrolledMarkerIsSetOnlyWhenItIsNotOne(t *testing.T) {
	for _, c := range []struct {
		name    string
		marker  fakeMarker
		changed bool
	}{
		{"absent", fakeMarker{}, true},
		{"zero", fakeMarker{value: 0, found: true}, true},
		{"another value", fakeMarker{value: 2, found: true}, true},
		{"set already", fakeMarker{value: 1, found: true}, false},
	} {
		m := c.marker
		changed, err := syncEnrolledMarker(&m)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if changed != c.changed {
			t.Errorf("%s: changed %v, want %v", c.name, changed, c.changed)
		}
		want := 0
		if c.changed {
			want = 1
		}
		if len(m.sets) != want || (want == 1 && m.sets[0] != 1) {
			t.Errorf("%s: set %v", c.name, m.sets)
		}
	}
}

func TestAnEnrolledMarkerErrorIsReturnedNotFatal(t *testing.T) {
	denied := errors.New("access denied")
	m := &fakeMarker{readErr: denied}
	if _, err := syncEnrolledMarker(m); !errors.Is(err, denied) || len(m.sets) != 0 {
		t.Fatalf("read: %v, set %v", err, m.sets)
	}
	m = &fakeMarker{setErr: denied}
	if changed, err := syncEnrolledMarker(m); !errors.Is(err, denied) || changed {
		t.Fatalf("set: %v, changed %v", err, changed)
	}
}
