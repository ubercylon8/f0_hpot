// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The owner of a home moves the directory that holds the agent's file away
// and puts a link in its place, to another directory holding a file with
// the same bytes. The agent's entry is not that file: it is not removed,
// given new times or written over, whether the other directory is denied
// (the agent's state directory) or not.
func TestALinkedParentDoesNotMakeAnotherFileTheAgents(t *testing.T) {
	for _, kind := range []string{"denied", "not denied"} {
		for _, op := range []string{"Remove", "SetTimes", "Create", "Owns", "Stat"} {
			t.Run(kind+"/"+op, func(t *testing.T) {
				f := setup(t)
				d := f.path("d")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				bait := filepath.Join(d, "bait")
				mustCreate(t, f.w, bait, "bait", Created)
				other := filepath.Join(f.tmp, "other")
				if kind == "denied" {
					other = filepath.Join(f.state, "other")
				}
				if err := os.Mkdir(other, 0o700); err != nil {
					t.Fatal(err)
				}
				victim := filepath.Join(other, "bait")
				writeFile(t, victim, "bait")
				old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
				if err := os.Chtimes(victim, old, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(d, d+"-moved"); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, other, d)

				switch op {
				case "Remove":
					got, err := f.w.Remove(bait)
					if err == nil && got != NotOurs {
						t.Errorf("Remove = %q", got)
					}
				case "SetTimes":
					if err := f.w.SetTimes(bait, time.Now(), time.Now()); err == nil {
						t.Error("SetTimes succeeded")
					}
				case "Create":
					if _, err := f.w.Create(bait, []byte("new"), "deployment:t1"); err == nil {
						t.Error("Create succeeded")
					}
				case "Owns":
					if f.w.Owns(bait) {
						t.Error("owned")
					}
				case "Stat":
					if _, err := f.w.Stat(bait); err == nil {
						t.Error("Stat succeeded")
					}
				}
				fi, err := os.Lstat(victim)
				if err != nil {
					t.Fatalf("the other directory's file is gone: %v", err)
				}
				if readString(t, victim) != "bait" || !fi.ModTime().Equal(old) {
					t.Fatal("the other directory's file was touched")
				}
				// The agent's own file, moved with its directory, is left
				// as it is too.
				if readString(t, filepath.Join(d+"-moved", "bait")) != "bait" {
					t.Fatal("the agent's file was touched")
				}
			})
		}
	}
}

// Where the file system folds case (macOS, Windows), an entry matches a
// request for the same name in another case in the same resolved
// directory, and nothing else. The candidates are chosen by name; the
// writer then checks, through the directory it holds, that the entry's
// name is the file it looked at.
func TestFoldedCandidatesAreTheSameNameInTheSameDirectory(t *testing.T) {
	unixEntries := []Entry{
		{Path: "/Users/alice/Docs/Notes.txt"},
		{Path: "/Users/alice/Other/notes.txt"},
		{Path: "/Users/alice/docs/notes.txt.bak"},
		{Path: "/Users/alice/DOCS/NOTES.TXT"},
	}
	got := foldedCandidates("darwin", unixEntries, "/Users/alice/docs/notes.txt")
	if len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("darwin: %v", got)
	}
	winEntries := []Entry{
		{Path: `C:\Users\alice\Docs\Notes.txt`},
		{Path: `D:\Users\alice\Docs\Notes.txt`},
		{Path: `C:\Users\alice\Docs\Notes.txt2`},
	}
	got = foldedCandidates("windows", winEntries, `c:\users\ALICE\docs\NOTES.TXT`)
	if len(got) != 1 || got[0] != 0 {
		t.Fatalf("windows: %v", got)
	}
	// Names are compared exactly where the file system does: no candidate.
	if got := foldedCandidates("unix", unixEntries, "/Users/alice/Docs/notes.txt"); len(got) != 0 {
		t.Fatalf("unix: %v", got)
	}
}
