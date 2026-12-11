// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var legacyIdentity = State{ServerURL: "https://console.example.com", AgentID: "agt_legacy", AgentKey: "fdk_" + "x"}

// withLegacyState points the state directory at a fresh temp dir and the
// legacy directory at another holding agent.yaml with legacyIdentity. It
// returns the legacy file's path.
func withLegacyState(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root

	old := filepath.Join(t.TempDir(), "legacy", StateDir)
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(legacyIdentity)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(old, "agent.yaml")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := legacyDir
	legacyDir = func() (string, error) { return old, nil }
	t.Cleanup(func() { legacyDir = orig })
	return file
}

func TestLegacyStateIsDeletedAfterMigration(t *testing.T) {
	legacyFile := withLegacyState(t)

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != legacyIdentity {
		t.Fatalf("Load = %+v, want the legacy identity", got)
	}
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("the new state file: %v", err)
	}
	var saved State
	if err := yaml.Unmarshal(data, &saved); err != nil || saved != legacyIdentity {
		t.Fatalf("the new state file holds %+v (%v), want the legacy identity", saved, err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(filepath.Dir(legacyFile)); !os.IsNotExist(err) {
		t.Fatalf("the emptied legacy directory is still there (stat: %v)", err)
	}

	// The next start reads the new file and does not need the old one.
	again, err := Load()
	if err != nil || again != legacyIdentity {
		t.Fatalf("second Load = %+v, %v", again, err)
	}
}

// A legacy directory that holds anything else is left in place.
func TestLegacyDirectoryWithOtherFilesIsKept(t *testing.T) {
	legacyFile := withLegacyState(t)
	other := filepath.Join(filepath.Dir(legacyFile), "notes.txt")
	if err := os.WriteFile(other, []byte("operator notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another file in the legacy directory was touched: %v", err)
	}
}

// If the new copy cannot be written, the legacy file is the only copy of
// the agent's identity and must stay. The write is made to fail by putting
// a directory where Save writes its temporary file, which holds for root
// and on every platform.
func TestLegacyStateIsKeptWhenTheCopyCannotBeConfirmed(t *testing.T) {
	legacyFile := withLegacyState(t)
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != legacyIdentity {
		t.Fatalf("Load = %+v, want the legacy identity", got)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("a new state file exists although the save failed (stat: %v)", err)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("the legacy file was removed although the copy failed: %v", err)
	}
}

// The same, with the state directory itself read-only (unix, not root:
// root writes regardless of mode bits).
func TestLegacyStateIsKeptWhenTheStateDirectoryIsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not stop this user writing")
	}
	legacyFile := withLegacyState(t)
	dir, err := openStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	got, err := Load()
	if err != nil || got != legacyIdentity {
		t.Fatalf("Load = %+v, %v; want the legacy identity", got, err)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("the legacy file was removed although the copy failed: %v", err)
	}
}

// captureLog sends the package's log output to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// withStateAndLegacy is a host that migrated under an agent that copied
// the legacy state and never deleted it: both files hold legacyIdentity.
// It returns the legacy file's path and the state file's bytes.
func withStateAndLegacy(t *testing.T) (string, []byte) {
	t.Helper()
	legacyFile := withLegacyState(t)
	if err := Save(legacyIdentity); err != nil {
		t.Fatal(err)
	}
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return legacyFile, data
}

func assertStateUnchanged(t *testing.T, want []byte) {
	t.Helper()
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the state file changed: %q (%v), want %q", got, err, want)
	}
}

// The copy an earlier agent left behind holds the agent key outside the
// protected directory; the next start removes it.
func TestStaleLegacyCopyIsRemovedOnStart(t *testing.T) {
	legacyFile, state := withStateAndLegacy(t)

	got, err := Load()
	if err != nil || got != legacyIdentity {
		t.Fatalf("Load = %+v, %v; want the identity", got, err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the stale legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(filepath.Dir(legacyFile)); !os.IsNotExist(err) {
		t.Fatalf("the emptied legacy directory is still there (stat: %v)", err)
	}
	assertStateUnchanged(t, state)
}

func TestStaleLegacyCopyIsRemovedButItsBusyDirectoryKept(t *testing.T) {
	legacyFile, state := withStateAndLegacy(t)
	other := filepath.Join(filepath.Dir(legacyFile), "notes.txt")
	if err := os.WriteFile(other, []byte("operator notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the stale legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another file in the legacy directory was touched: %v", err)
	}
	assertStateUnchanged(t, state)
}

// A legacy file that is not this agent's identity is not ours to delete:
// it stays, with a warning that names it and never shows a key.
func TestALegacyFileThatDiffersIsKeptWithAWarning(t *testing.T) {
	otherKey := "fdk_" + strings.Repeat("w", 12)
	marshal := func(s State) []byte {
		data, err := yaml.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	unparsable := []byte("agent_id: agt_legacy\nagent_key: " + otherKey + "\n\t- [")
	if err := yaml.Unmarshal(unparsable, &State{}); err == nil {
		t.Fatal("the unparsable fixture parses")
	}
	cases := map[string][]byte{
		"another agent id": marshal(State{ServerURL: legacyIdentity.ServerURL, AgentID: "agt_other", AgentKey: legacyIdentity.AgentKey}),
		"another key":      marshal(State{ServerURL: legacyIdentity.ServerURL, AgentID: legacyIdentity.AgentID, AgentKey: otherKey}),
		"unparsable":       unparsable,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			legacyFile, state := withStateAndLegacy(t)
			if err := os.WriteFile(legacyFile, content, 0o600); err != nil {
				t.Fatal(err)
			}
			logs := captureLog(t)

			got, err := Load()
			if err != nil || got != legacyIdentity {
				t.Fatalf("Load = %+v, %v; want the identity in the state directory", got, err)
			}
			kept, err := os.ReadFile(legacyFile)
			if err != nil || !bytes.Equal(kept, content) {
				t.Fatalf("the legacy file was changed or removed (%v)", err)
			}
			assertStateUnchanged(t, state)
			if n := strings.Count(logs.String(), legacyFile); n != 1 {
				t.Fatalf("want one warning naming %s, got:\n%s", legacyFile, logs.String())
			}
			for _, key := range []string{otherKey, legacyIdentity.AgentKey} {
				if strings.Contains(logs.String(), key) {
					t.Fatalf("the warning shows a key:\n%s", logs.String())
				}
			}
		})
	}
}

// A link where the legacy file or directory should be is not followed:
// nothing is removed, and what it points at is untouched.
func TestALinkedLegacyCopyIsNotRemoved(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		legacyFile, state := withStateAndLegacy(t)
		target := filepath.Join(t.TempDir(), "elsewhere.yaml")
		data, err := os.ReadFile(legacyFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(legacyFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, legacyFile); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		logs := captureLog(t)
		if got, err := Load(); err != nil || got != legacyIdentity {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		if fi, err := os.Lstat(legacyFile); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the link was removed or replaced (%v)", err)
		}
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("the link's target changed (%v)", err)
		}
		if !strings.Contains(logs.String(), legacyFile) {
			t.Fatalf("no log line names the skipped file:\n%s", logs.String())
		}
		assertStateUnchanged(t, state)
	})
	t.Run("directory", func(t *testing.T) {
		legacyFile, state := withStateAndLegacy(t)
		realDir := filepath.Dir(legacyFile)
		link := filepath.Join(t.TempDir(), "linked-legacy")
		if err := os.Symlink(realDir, link); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		legacyDir = func() (string, error) { return link, nil }
		logs := captureLog(t)
		if got, err := Load(); err != nil || got != legacyIdentity {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		if _, err := os.Stat(legacyFile); err != nil {
			t.Fatalf("the file behind the linked directory was removed: %v", err)
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the directory link was removed (%v)", err)
		}
		if !strings.Contains(logs.String(), link) {
			t.Fatalf("no log line names the skipped directory:\n%s", logs.String())
		}
		assertStateUnchanged(t, state)
	})
}

// A removal that fails is a log line, never a failed start, and the next
// start tries again.
func TestAFailedLegacyRemovalDoesNotStopTheAgent(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not stop this user removing files")
	}
	legacyFile, state := withStateAndLegacy(t)
	dir := filepath.Dir(legacyFile)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	logs := captureLog(t)

	if got, err := Load(); err != nil || got != legacyIdentity {
		t.Fatalf("Load = %+v, %v; a failed removal must not fail the start", got, err)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("stat legacy file: %v", err)
	}
	if !strings.Contains(logs.String(), legacyFile) {
		t.Fatalf("no log line names the file that could not be removed:\n%s", logs.String())
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the next start did not retry the removal (stat: %v)", err)
	}
	assertStateUnchanged(t, state)
}
