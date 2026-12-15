// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The state directory holds the agent key and captured credentials. Under
// %PROGRAMDATA% it would inherit an access list that lets every local user
// read it, so RestrictDir replaces that with a protected one.
func TestRestrictDirLeavesOnlySystemAdminsAndSelf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDir(dir); err != nil {
		t.Fatalf("RestrictDir: %v", err)
	}

	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL is not protected: inherited entries from the parent still apply")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no DACL: %v", err)
	}

	allowed, err := allowedSIDs()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("ACE %d has type %d, want access-allowed", i, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		ok := false
		for _, a := range allowed {
			if sid.Equals(a) {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("ACE %d grants access to %s, which is not SYSTEM, Administrators or this account", i, sid)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			t.Fatalf("ACE %d for %s is inherited", i, sid)
		}
		want := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
		if ace.Header.AceFlags&want != want {
			t.Fatalf("ACE %d for %s does not pass to files and subdirectories (flags %#x)", i, sid, ace.Header.AceFlags)
		}
		if ace.Mask&fileAllAccess != fileAllAccess {
			t.Fatalf("ACE %d for %s grants %#x, want full control", i, sid, ace.Mask)
		}
		seen[sid.String()] = true
	}
	for _, a := range allowed {
		if !seen[a.String()] {
			t.Fatalf("no ACE for %s", a)
		}
	}

	// A file created afterwards inherits the same restriction.
	f := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fsd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	fdacl, _, err := fsd.DACL()
	if err != nil || fdacl == nil {
		t.Fatalf("file has no DACL: %v", err)
	}
	for i := uint32(0); i < uint32(fdacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(fdacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		ok := false
		for _, a := range allowed {
			if sid.Equals(a) {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("file ACE %d grants access to %s", i, sid)
		}
	}
}
