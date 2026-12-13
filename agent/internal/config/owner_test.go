// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Placeholder SIDs of local accounts: the agent's own and a standard user's.
const (
	selfSID  = "S-1-5-21-1000000000-2000000000-3000000000-1001"
	otherSID = "S-1-5-21-1000000000-2000000000-3000000000-1002"
)

func TestOwnerProblemAcceptsSystemAdministratorsAndSelf(t *testing.T) {
	for _, owner := range []string{sidLocalSystem, sidAdministrators, selfSID} {
		if err := ownerProblem("state directory", `C:\ProgramData\f0-deception`, owner, selfSID); err != nil {
			t.Errorf("owner %s: %v", owner, err)
		}
	}
	// The service runs as SYSTEM: SYSTEM is then itself.
	if err := ownerProblem("state directory", `C:\ProgramData\f0-deception`, sidLocalSystem, sidLocalSystem); err != nil {
		t.Errorf("SYSTEM as itself: %v", err)
	}
}

func TestOwnerProblemRefusesEveryOtherOwnerByName(t *testing.T) {
	dir := `C:\ProgramData\f0-deception`
	for _, owner := range []string{
		otherSID,
		"S-1-5-32-545",   // BUILTIN\Users
		"S-1-1-0",        // Everyone
		"S-1-5-11",       // Authenticated Users
		"S-1-5-19",       // LOCAL SERVICE
		"S-1-5-32-544-1", // not Administrators, though it starts like it
		"S-1-5-18-0",     // not SYSTEM, though it starts like it
		"s-1-5-32-544",   // not the form Windows writes
		" S-1-5-32-544",  // nor this
		selfSID + "0",    // not self
		"",               // no owner read
	} {
		err := ownerProblem("state directory", dir, owner, selfSID)
		if err == nil {
			t.Errorf("owner %q was accepted", owner)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, dir) {
			t.Errorf("owner %q: the error does not name the directory: %s", owner, msg)
		}
		if owner != "" && !strings.Contains(msg, "owned by "+owner+",") {
			t.Errorf("owner %q: the error does not name the owner: %s", owner, msg)
		}
		if !strings.Contains(msg, "administrator removes it") {
			t.Errorf("owner %q: the error does not say what to do: %s", owner, msg)
		}
	}
	// An agent with no account read refuses rather than matching "".
	if err := ownerProblem("key directory", dir, "", ""); err == nil {
		t.Error("an empty owner matched an empty self")
	}
}

// A directory whose owner is refused is not used: Load, Save, SpoolDir and
// KeysDir all fail, the access list is never touched, and nothing is
// written into it.
func TestStateDirWithARefusedOwnerIsNotUsed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root
	dir, err := stateDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	origCheck, origRestrict := checkOwner, restrictDir
	t.Cleanup(func() { checkOwner, restrictDir = origCheck, origRestrict })
	checkOwner = func(what, d string) error { return ownerProblem(what, d, otherSID, selfSID) }
	restrictDir = func(d string) error {
		t.Errorf("the access list of %s was set despite its owner", d)
		return nil
	}

	check := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "owned by "+otherSID) || !strings.Contains(err.Error(), dir) {
			t.Fatalf("%s: want the owner refusal naming %s, got %v", name, dir, err)
		}
	}
	_, err = Load()
	check("Load", err)
	check("Save", Save(State{ServerURL: "http://x", AgentID: "a", AgentKey: "k"}))
	_, err = SpoolDir()
	check("SpoolDir", err)
	_, err = KeysDir()
	check("KeysDir", err)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("something was written into a refused directory: %v", entries)
	}
}

// The key directory is checked on its own: an owner refused there stops
// KeysDir after the state directory passed.
func TestKeysDirWithARefusedOwnerIsNotUsed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PROGRAMDATA", home)
	origCheck := checkOwner
	t.Cleanup(func() { checkOwner = origCheck })
	refused := errors.New("refused")
	checkOwner = func(what, d string) error {
		if filepath.Base(d) == "keys" {
			return refused
		}
		return nil
	}
	if _, err := KeysDir(); !errors.Is(err, refused) {
		t.Fatalf("KeysDir: want the key directory's owner refused, got %v", err)
	}
}
