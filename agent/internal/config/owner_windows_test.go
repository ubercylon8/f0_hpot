// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A directory makeDir creates is owned by Administrators (elevated, or
// SYSTEM) or by this account, and checkDirOwner accepts it; a second
// makeDir leaves it as it is.
func TestMakeDirMakesADirectoryCheckDirOwnerAccepts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := makeDir(dir); err != nil {
		t.Fatalf("makeDir: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		t.Fatalf("no owner: %v", err)
	}
	self, err := processUser()
	if err != nil {
		t.Fatal(err)
	}
	if s := owner.String(); s != sidAdministrators && s != sidLocalSystem && !owner.Equals(self) {
		t.Fatalf("owner %s is not Administrators, SYSTEM or this account (%s)", s, self)
	}
	if err := checkDirOwner("state directory", dir); err != nil {
		t.Fatalf("checkDirOwner: %v", err)
	}
	if err := makeDir(dir); err != nil {
		t.Fatalf("makeDir of an existing directory: %v", err)
	}
}

// A file where the directory should be is not a plain directory.
func TestCheckDirOwnerRefusesAFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkDirOwner("state directory", f); err == nil {
		t.Fatal("a file was accepted as the state directory")
	}
}
