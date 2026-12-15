// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import "strings"

// windowsNotHomes are the folders under <drive>:\Users that are not one
// person's home: shared by every account, or the template new profiles are
// copied from.
var windowsNotHomes = []string{"public", "default", "default user", "all users"}

// homeOf names the home directory dir is in (dir itself or below it), in
// dir's own spelling, or false. dir is a resolved, absolute path. The homes
// are, on unix, /root, /home/<name> and /var/home/<name>; on darwin,
// /Users/<name> (but /Users/Shared, which every account may write) and
// /var/root (as /private/var/root, its resolved form, too); on windows,
// <drive>:\Users\<name> but the shared and template folders; on every
// platform, agentHome, the agent process's own home. The writer makes a
// missing parent directory only inside one: anywhere else the operator makes
// it, so the agent never builds a directory tree in a system location.
func homeOf(platform, dir, agentHome string) (string, bool) {
	windows := platform == "windows"
	key := func(s string) string { return s }
	if platform != "unix" {
		key = fold // APFS and NTFS ignore case
	}
	drive, parts := splitVolume(dir, windows)
	if parts == nil {
		return "", false
	}
	sep := "/"
	if windows {
		sep = `\`
	}
	home := func(n int) (string, bool) { return drive + sep + strings.Join(parts[:n], sep), true }
	switch platform {
	case "unix":
		if len(parts) >= 1 && parts[0] == "root" {
			return home(1)
		}
		if len(parts) >= 2 && parts[0] == "home" {
			return home(2)
		}
		if len(parts) >= 3 && parts[0] == "var" && parts[1] == "home" {
			return home(3) // /home is a link to /var/home on Fedora's and other image-based systems
		}
	case "darwin":
		if len(parts) >= 2 && key(parts[0]) == "users" && key(parts[1]) != "shared" {
			return home(2)
		}
		if len(parts) >= 2 && key(parts[0]) == "var" && key(parts[1]) == "root" {
			return home(2)
		}
		if len(parts) >= 3 && key(parts[0]) == "private" && key(parts[1]) == "var" && key(parts[2]) == "root" {
			return home(3)
		}
	case "windows":
		if len(parts) >= 2 && key(parts[0]) == "users" && !contains(windowsNotHomes, key(parts[1])) {
			return home(2)
		}
	}
	if agentHome != "" && within(platform, dir, agentHome, false) {
		if _, hparts := splitVolume(agentHome, windows); len(hparts) > 0 {
			return home(len(hparts))
		}
	}
	return "", false
}

// splitVolume splits an absolute path into its drive ("" off Windows) and
// its components; nil components when the path is not absolute.
func splitVolume(p string, windows bool) (string, []string) {
	if windows {
		if len(p) < 3 || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
			return "", nil
		}
		return strings.ToUpper(p[:1]) + ":", append([]string{}, components(p[3:], true)...)
	}
	if !strings.HasPrefix(p, "/") {
		return "", nil
	}
	return "", append([]string{}, components(p[1:], false)...)
}

// directlyIn says whether path names an entry directly in dir (dir is its
// parent), component by component: the same volume on Windows, both sides
// folded on darwin and windows. A directory on PATH is searched by name
// itself only, so this, not within, is how one is denied.
func directlyIn(platform, path, dir string) bool {
	windows := platform == "windows"
	key := func(s string) string { return s }
	if platform != "unix" {
		key = fold
	}
	pdrive, pparts := splitVolume(path, windows)
	ddrive, dparts := splitVolume(dir, windows)
	if pparts == nil || dparts == nil || len(pparts) != len(dparts)+1 || pdrive != ddrive {
		return false
	}
	for i, d := range dparts {
		if key(pparts[i]) != key(d) {
			return false
		}
	}
	return true
}

// within says whether path is prefix or below it, component by component.
// Unix compares exactly unless foldAll is set; darwin and windows fold both
// sides. With foldAll a Windows prefix matches on every drive, as the deny
// table's prefixes do; without it the drives must be the same.
func within(platform, path, prefix string, foldAll bool) bool {
	windows := platform == "windows"
	key := func(s string) string { return s }
	if foldAll || platform != "unix" {
		key = fold
	}
	pdrive, pparts := splitVolume(path, windows)
	qdrive, qparts := splitVolume(prefix, windows)
	if pparts == nil || qparts == nil || len(qparts) > len(pparts) {
		return false
	}
	if windows && !foldAll && pdrive != qdrive {
		return false
	}
	for i, q := range qparts {
		if key(pparts[i]) != key(q) {
			return false
		}
	}
	return true
}
