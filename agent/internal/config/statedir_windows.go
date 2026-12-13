//go:build windows

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the agent state must be machine-wide, not per-user: enrollment
// runs as the interactive administrator while the service runs as
// LocalSystem, whose profile is a different directory entirely. A per-user
// path would leave the service permanently "not enrolled".
//
// %PROGRAMDATA%\f0-deception matches stateDirPath() in the installer, so the
// unit's own paths and the state it loads agree.
func stateDir() (string, error) {
	progData := os.Getenv("PROGRAMDATA")
	if progData == "" {
		progData = `C:\ProgramData`
	}
	return filepath.Join(progData, "f0-deception"), nil
}

// legacyStateDir is the pre-service per-user location. Load() migrates from
// it once so agents enrolled before the service existed keep their identity.
func legacyStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, StateDir), nil
}

// fileAllAccess is FILE_ALL_ACCESS ("full control"), which x/sys/windows
// does not define.
const fileAllAccess = windows.STANDARD_RIGHTS_ALL | 0x1FF

// RestrictDir replaces dir's access list with a protected one (nothing
// inherited from %PROGRAMDATA%, whose list lets every local user read)
// granting full control to SYSTEM, Administrators and the account this
// process runs as: the interactive administrator at enrollment, LocalSystem
// as a service. The entries pass down to files and subdirectories, and
// SetNamedSecurityInfo reapplies them to the ones that already exist.
func RestrictDir(dir string) error {
	sids, err := allowedSIDs()
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	entries := make([]windows.EXPLICIT_ACCESS, 0, len(sids))
	for _, sid := range sids {
		pinner.Pin(sid)
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

// allowedSIDs is SYSTEM, Administrators and the process's own account,
// without duplicates (the service's own account is SYSTEM).
func allowedSIDs() ([]*windows.SID, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	self, err := processUser()
	if err != nil {
		return nil, err
	}
	sids := []*windows.SID{system, admins}
	if !self.Equals(system) && !self.Equals(admins) {
		sids = append(sids, self)
	}
	return sids, nil
}

// processUser is the account this process runs as: the interactive
// administrator at enrolment, LocalSystem as a service.
func processUser() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	if user == nil || user.User.Sid == nil {
		return nil, errors.New("process token has no user")
	}
	return user.User.Sid.Copy()
}

// makeDir creates dir if it is not there, its parents as os.MkdirAll does.
// The directory it creates is owned by Administrators when this process may
// name that group as an owner (SYSTEM, or an elevated administrator), so
// that the service, which runs as SYSTEM, accepts a directory an
// administrator's enrolment made on a host whose policy makes the creator,
// not Administrators, the owner of what an administrator creates. Otherwise
// it gets the owner Windows gives it. An existing directory is left as it
// is: checkDirOwner decides whether it may be used.
func makeDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	// Owner Administrators and nothing else: the access list comes from the
	// parent, and RestrictDir replaces it before anything is written.
	sd, err := windows.SecurityDescriptorFromString("O:BA")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(sd)
	pinner.Pin(sa)
	err = windows.CreateDirectory(path, sa)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return nil
	case errors.Is(err, windows.ERROR_INVALID_OWNER):
		// Not an administrator: the default owner, this account.
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		return nil
	default:
		return &fs.PathError{Op: "mkdir", Path: dir, Err: err}
	}
}

// checkDirOwner refuses dir, described by what, unless it is a plain
// directory (not a link or a junction, whose owner is not the target's)
// owned by SYSTEM, Administrators or this process's account
// (ownerProblem). It only reads: a refused directory is left as it is.
func checkDirOwner(what, dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("the %s %s is not a plain directory (mode %v); the agent does not use it, change it or remove it", what, dir, fi.Mode())
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return &ownerUnreadable{what: what, dir: dir, err: err}
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return &ownerUnreadable{what: what, dir: dir, err: err}
	}
	if owner == nil {
		return &ownerUnreadable{what: what, dir: dir, err: errors.New("it has no owner")}
	}
	self, err := processUser()
	if err != nil {
		return &ownerUnreadable{what: what, dir: dir, err: fmt.Errorf("this process's account: %w", err)}
	}
	ownerSID := owner.String()
	return ownerProblem(what, dir, ownerSID, self.String())
}
