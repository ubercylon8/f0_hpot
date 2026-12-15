// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// fakeRecoveryService is a service's recovery settings as the SCM holds
// them, and the settings the agent gave it.
type fakeRecoveryService struct {
	actions        []recoveryAction
	reset          uint32
	readErr        error
	setErr         error
	setCalls       int
	setTo          []recoveryAction
	setResetPeriod uint32
}

func (f *fakeRecoveryService) recoveryActions() ([]recoveryAction, uint32, error) {
	return f.actions, f.reset, f.readErr
}

func (f *fakeRecoveryService) setRecoveryActions(actions []recoveryAction, reset uint32) error {
	f.setCalls++
	f.setTo, f.setResetPeriod = actions, reset
	return f.setErr
}

func restartAfter(delays ...time.Duration) []recoveryAction {
	var out []recoveryAction
	for _, d := range delays {
		out = append(out, recoveryAction{restart: true, delay: d})
	}
	return out
}

func TestTheRecoveryActionsAreTheOneLineInstallers(t *testing.T) {
	// install_windows.go gives the one-line installer's service these; a
	// package-installed service gets the same.
	want := restartAfter(10*time.Second, 30*time.Second, 60*time.Second)
	if got := serviceRecoveryActions(); !slices.Equal(got, want) {
		t.Fatalf("serviceRecoveryActions() = %v, want %v", got, want)
	}
	if serviceRecoveryResetSeconds != 86400 {
		t.Fatalf("reset period %d, want 86400 (a day)", serviceRecoveryResetSeconds)
	}
}

func TestRecoveryActionsAreSetOnlyWhenTheyDiffer(t *testing.T) {
	want := serviceRecoveryActions()
	cases := []struct {
		name    string
		actions []recoveryAction
		reset   uint32
		set     bool
	}{
		{"none yet (as the MSI leaves it)", nil, 0, true},
		{"already the agent's", want, serviceRecoveryResetSeconds, false},
		{"another reset period", want, 3600, true},
		{"a delay differs", restartAfter(10*time.Second, 30*time.Second, 120*time.Second), serviceRecoveryResetSeconds, true},
		{"one action fewer", restartAfter(10*time.Second, 30*time.Second), serviceRecoveryResetSeconds, true},
		{"one action more", restartAfter(10*time.Second, 30*time.Second, 60*time.Second, 60*time.Second), serviceRecoveryResetSeconds, true},
		{"no restart", []recoveryAction{{delay: 10 * time.Second}, {restart: true, delay: 30 * time.Second}, {restart: true, delay: 60 * time.Second}}, serviceRecoveryResetSeconds, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := &fakeRecoveryService{actions: c.actions, reset: c.reset}
			changed, err := syncRecoveryActions(s)
			if err != nil {
				t.Fatalf("syncRecoveryActions: %v", err)
			}
			if changed != c.set {
				t.Fatalf("changed = %v, want %v", changed, c.set)
			}
			if !c.set {
				if s.setCalls != 0 {
					t.Fatalf("set %d times, want none", s.setCalls)
				}
				return
			}
			if s.setCalls != 1 || !slices.Equal(s.setTo, want) || s.setResetPeriod != serviceRecoveryResetSeconds {
				t.Fatalf("set %d times to %v, reset %d; want once to %v, reset %d",
					s.setCalls, s.setTo, s.setResetPeriod, want, serviceRecoveryResetSeconds)
			}
		})
	}
}

func TestARecoveryActionsErrorIsReturnedNotFatal(t *testing.T) {
	readErr := errors.New("access denied")
	s := &fakeRecoveryService{readErr: readErr}
	changed, err := syncRecoveryActions(s)
	if changed || !errors.Is(err, readErr) || s.setCalls != 0 {
		t.Fatalf("read error: changed %v, err %v, %d sets; want false, %v, none", changed, err, s.setCalls, readErr)
	}

	setErr := errors.New("access denied")
	s = &fakeRecoveryService{setErr: setErr}
	changed, err = syncRecoveryActions(s)
	if changed || !errors.Is(err, setErr) || s.setCalls != 1 {
		t.Fatalf("set error: changed %v, err %v, %d sets; want false, %v, one", changed, err, s.setCalls, setErr)
	}
}

func TestOnlyAPackageManagedServiceSetsItsRecoveryActions(t *testing.T) {
	// The one-line installer's --install sets them when it creates the
	// service; a service the agent did not run --install for is the
	// package's, which cannot (wixl writes no failure actions).
	for _, c := range []struct {
		managed, service, want bool
	}{
		{true, true, true},
		{true, false, false},
		{false, true, false},
		{false, false, false},
	} {
		if got := shouldSyncRecoveryActions(c.managed, c.service); got != c.want {
			t.Errorf("shouldSyncRecoveryActions(managed %v, service %v) = %v, want %v", c.managed, c.service, got, c.want)
		}
	}
}
