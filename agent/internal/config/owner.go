// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import "fmt"

// The accounts that may own the state directory and its key directory on
// Windows, besides the account the agent runs as. A directory's owner can
// always rewrite its access list, so one owned by any other account (a
// standard user who made %PROGRAMDATA%\f0-deception before the agent did)
// cannot be kept private, whatever list the agent sets.
const (
	sidLocalSystem    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	sidAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

// ownerProblem is nil when owner, a SID in its string form, may own the
// directory dir (described by what): SYSTEM, Administrators, or self, the
// account this process runs as. Otherwise it names the directory and its
// owner. The agent never takes such a directory over or removes it.
func ownerProblem(what, dir, owner, self string) error {
	switch {
	case owner == sidLocalSystem, owner == sidAdministrators:
		return nil
	case owner != "" && owner == self:
		return nil
	}
	return fmt.Errorf("the %s %s is owned by %s, not by SYSTEM, Administrators or the account the agent runs as (%s): "+
		"its owner can let any account read it, so the agent does not use it, change it or remove it; "+
		"an administrator removes it and enrols the agent again, or, having checked what it holds, makes Administrators its owner",
		what, dir, ownerName(owner), self)
}

func ownerName(owner string) string {
	if owner == "" {
		return "no account"
	}
	return owner
}
