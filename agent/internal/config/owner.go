// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
)

// The accounts that may own the state directory and its key directory on
// Windows, besides the account the agent runs as. A directory's owner can
// always rewrite its access list, so one owned by any other account (a
// standard user who made %PROGRAMDATA%\f0-deception before the agent did)
// cannot be kept private, whatever list the agent sets.
const (
	sidLocalSystem    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	sidAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

// foreignOwner is a directory owned by an account ownerProblem does not
// accept.
type foreignOwner struct {
	what, dir, owner, self string
}

func (e *foreignOwner) Error() string {
	return fmt.Sprintf("the %s %s is owned by %s, not by SYSTEM, Administrators or the account the agent runs as (%s): "+
		"its owner can let any account read the agent key, so the agent does not use it, and does not change or remove it; "+
		"an administrator removes it, or, having checked what it holds, makes Administrators its owner: icacls \"%s\" /setowner *S-1-5-32-544 /T",
		e.what, e.dir, ownerName(e.owner), e.self, e.dir)
}

// ownerProblem is nil when owner, a SID in its string form, may own the
// directory dir (described by what): SYSTEM, Administrators, or self, the
// account this process runs as. Otherwise it is a *foreignOwner naming the
// directory and its owner. The agent never takes such a directory over or
// removes it.
func ownerProblem(what, dir, owner, self string) error {
	switch {
	case owner == sidLocalSystem, owner == sidAdministrators:
		return nil
	case owner != "" && owner == self:
		return nil
	}
	return &foreignOwner{what: what, dir: dir, owner: owner, self: self}
}

// ownerUnreadable is a directory whose owner could not be read, or the
// account this process runs as.
type ownerUnreadable struct {
	what, dir string
	err       error
}

func (e *ownerUnreadable) Error() string {
	return fmt.Sprintf("the owner of the %s %s could not be read: %v", e.what, e.dir, e.err)
}

func (e *ownerUnreadable) Unwrap() error { return e.err }

func ownerName(owner string) string {
	if owner == "" {
		return "no account"
	}
	return owner
}

// The owner policy of this process, set by SetOwnerPolicy.
var enrolling, packageManaged atomic.Bool

// SetOwnerPolicy is called once at start, before the state is loaded:
// enrolling for an enrolment (--enroll with --server, --enroll-file, and
// so the MSI's), packaged for an agent a package installed
// (--package-managed). In either, a state or key directory that
// checkDirOwner does not accept is refused: at an enrolment because the
// state is being created there, and for a packaged agent because packages
// are new in this release, so none runs on a directory an earlier release
// left owned by an administrator's own account, and "enrolled already"
// rests on an agent.yaml in that very directory. Otherwise (the one-line
// installer's agent, enrolled already) such a directory is used, with a
// warning: an earlier release left an administrator's own account the
// owner on hosts whose policy says so, and refusing it would stop their
// detection at a self-update.
func SetOwnerPolicy(enrol, packaged bool) {
	enrolling.Store(enrol)
	packageManaged.Store(packaged)
}

// ownerVerdict is what openStateDir and KeysDir do with checkOwner's
// answer: refuse (refuse is not nil) when enrolling or package-managed,
// otherwise go on and log warning, when it is not empty.
func ownerVerdict(checked error, enrolling, packaged bool) (refuse error, warning string) {
	if checked == nil {
		return nil, ""
	}
	if enrolling || packaged {
		return checked, ""
	}
	var fo *foreignOwner
	var ou *ownerUnreadable
	switch {
	case errors.As(checked, &fo):
		return nil, fmt.Sprintf("warning: foreign owner: the %s %s is owned by %s, not by SYSTEM, Administrators or the account the agent runs as (%s): "+
			"its owner can let any account read the agent key or change the console it trusts. "+
			"If you know that account (an administrator who enrolled this agent), make Administrators the owner from an elevated prompt: "+
			"icacls \"%s\" /setowner *S-1-5-32-544 /T; if you do not, retire this agent and enrol the host again",
			fo.what, fo.dir, ownerName(fo.owner), fo.self, fo.dir)
	case errors.As(checked, &ou):
		return nil, fmt.Sprintf("warning: owner could not be read: the owner of the %s %s could not be read (%v), "+
			"so the agent cannot tell whether another account may change who reads it; it goes on, and an enrolment would be refused. "+
			"Check the owner from an elevated prompt: (Get-Acl \"%s\").Owner",
			ou.what, ou.dir, ou.err, ou.dir)
	}
	return nil, fmt.Sprintf("warning: %v; the agent goes on, and an enrolment would be refused", checked)
}

var (
	warnedMu sync.Mutex
	warned   = map[string]bool{}
)

// checkDirOwnerFor applies ownerVerdict to dir, logging its warning once
// per directory in this process.
func checkDirOwnerFor(what, dir string) error {
	refuse, warning := ownerVerdict(checkOwner(what, dir), enrolling.Load(), packageManaged.Load())
	if refuse != nil {
		return refuse
	}
	if warning != "" {
		warnedMu.Lock()
		first := !warned[dir]
		warned[dir] = true
		warnedMu.Unlock()
		if first {
			log.Print(warning)
		}
	}
	return nil
}
