// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"log"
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

func TestOwnerVerdict(t *testing.T) {
	dir := `C:\ProgramData\f0-deception`
	foreign := ownerProblem("state directory", dir, otherSID, selfSID)
	other := errors.New(`the state directory C:\ProgramData\f0-deception is not a plain directory`)
	fix := `icacls "` + dir + `" /setowner *S-1-5-32-544 /T`

	// A good owner: nothing, enrolling or not.
	for _, enrolling := range []bool{true, false} {
		if refuse, warning := ownerVerdict(nil, enrolling); refuse != nil || warning != "" {
			t.Errorf("good owner, enrolling=%v: refuse %v, warning %q", enrolling, refuse, warning)
		}
	}
	// Enrolling: refused, as checked.
	for _, checked := range []error{foreign, other} {
		refuse, warning := ownerVerdict(checked, true)
		if refuse != checked || warning != "" {
			t.Errorf("enrolling with %v: refuse %v, warning %q", checked, refuse, warning)
		}
	}
	if !strings.Contains(foreign.Error(), fix) {
		t.Errorf("the refusal does not give the fix: %s", foreign)
	}
	// Enrolled: never refused; a warning that names the directory, the
	// owner and the fix.
	refuse, warning := ownerVerdict(foreign, false)
	if refuse != nil {
		t.Fatalf("an enrolled agent was refused: %v", refuse)
	}
	for _, want := range []string{"warning: ", dir, "owned by " + otherSID + ",", fix} {
		if !strings.Contains(warning, want) {
			t.Errorf("the warning does not say %q: %s", want, warning)
		}
	}
	if !strings.HasPrefix(warning, "warning: foreign owner: ") {
		t.Errorf("the warning does not say it is a foreign owner: %s", warning)
	}
	refuse, warning = ownerVerdict(other, false)
	if refuse != nil || !strings.Contains(warning, "not a plain directory") {
		t.Errorf("enrolled, other problem: refuse %v, warning %q", refuse, warning)
	}
	// An owner that could not be read: refused at an enrolment, a warning
	// that says so (not "foreign owner") otherwise.
	unreadable := &ownerUnreadable{what: "state directory", dir: dir, err: errors.New("access is denied")}
	if refuse, warning := ownerVerdict(unreadable, true); refuse != unreadable || warning != "" {
		t.Errorf("enrolling, owner unreadable: refuse %v, warning %q", refuse, warning)
	}
	refuse, warning = ownerVerdict(unreadable, false)
	if refuse != nil {
		t.Fatalf("an enrolled agent was refused over an unreadable owner: %v", refuse)
	}
	for _, want := range []string{"warning: owner could not be read: ", dir, "access is denied"} {
		if !strings.Contains(warning, want) {
			t.Errorf("the unreadable-owner warning does not say %q: %s", want, warning)
		}
	}
	if strings.Contains(warning, "foreign owner") {
		t.Errorf("an unreadable owner was called foreign: %s", warning)
	}
}

// ownerTest sets up a state directory root and a checkOwner that answers
// owner for every directory, and resets what the package remembers.
func ownerTest(t *testing.T, check func(what, dir string) error, enrol bool) (dir string, logged *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root
	dir, err := stateDir()
	if err != nil {
		t.Fatal(err)
	}
	origCheck := checkOwner
	checkOwner = check
	enrolling.Store(enrol)
	warnedMu.Lock()
	warned = map[string]bool{}
	warnedMu.Unlock()
	logged = &bytes.Buffer{}
	origOut, origFlags := log.Writer(), log.Flags()
	log.SetOutput(logged)
	log.SetFlags(0)
	t.Cleanup(func() {
		checkOwner = origCheck
		enrolling.Store(false)
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})
	return dir, logged
}

// At an enrolment a directory whose owner is refused is not used: Load,
// Save, SpoolDir and KeysDir all fail, the access list is never touched,
// and nothing is written into it.
func TestEnrollingRefusesADirectoryAnotherAccountOwns(t *testing.T) {
	dir, logged := ownerTest(t, func(what, d string) error { return ownerProblem(what, d, otherSID, selfSID) }, true)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	origRestrict := restrictDir
	t.Cleanup(func() { restrictDir = origRestrict })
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
	_, err := Load()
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
	if logged.Len() != 0 {
		t.Fatalf("a refusal also logged: %s", logged)
	}
}

// An enrolled agent (no enrolment in this process) whose directories
// another account owns keeps working, and warns once per directory.
func TestAnEnrolledAgentWarnsOnceAndGoesOn(t *testing.T) {
	dir, logged := ownerTest(t, func(what, d string) error { return ownerProblem(what, d, otherSID, selfSID) }, false)
	want := State{ServerURL: "https://console.example.test", AgentID: "a", AgentKey: "k"}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for i := 0; i < 2; i++ {
		got, err := Load()
		if err != nil || got != want {
			t.Fatalf("Load: %+v, %v", got, err)
		}
		if _, err := SpoolDir(); err != nil {
			t.Fatalf("SpoolDir: %v", err)
		}
		if _, err := KeysDir(); err != nil {
			t.Fatalf("KeysDir: %v", err)
		}
	}
	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want one warning for the state directory and one for the key directory, got %d lines:\n%s", len(lines), logged)
	}
	for i, d := range []string{dir, filepath.Join(dir, "keys")} {
		if !strings.HasPrefix(lines[i], "warning: foreign owner: ") || !strings.Contains(lines[i], " "+d+" is owned by "+otherSID+",") {
			t.Errorf("line %d does not warn about %s: %s", i, d, lines[i])
		}
	}
}

// Good owners are silent, enrolling or not.
func TestGoodOwnersAreSilent(t *testing.T) {
	for _, enrol := range []bool{true, false} {
		_, logged := ownerTest(t, func(what, d string) error { return ownerProblem(what, d, sidAdministrators, selfSID) }, enrol)
		if err := Save(State{ServerURL: "https://console.example.test", AgentID: "a", AgentKey: "k"}); err != nil {
			t.Fatalf("enrolling=%v: Save: %v", enrol, err)
		}
		if _, err := KeysDir(); err != nil {
			t.Fatalf("enrolling=%v: KeysDir: %v", enrol, err)
		}
		if logged.Len() != 0 {
			t.Fatalf("enrolling=%v: logged %s", enrol, logged)
		}
	}
}

// The key directory is checked on its own: at an enrolment an owner refused
// there stops KeysDir after the state directory passed.
func TestKeysDirWithARefusedOwnerIsNotUsedAtAnEnrolment(t *testing.T) {
	refused := errors.New("refused")
	ownerTest(t, func(what, d string) error {
		if filepath.Base(d) == "keys" {
			return refused
		}
		return nil
	}, true)
	if _, err := KeysDir(); !errors.Is(err, refused) {
		t.Fatalf("KeysDir: want the key directory's owner refused, got %v", err)
	}
}
