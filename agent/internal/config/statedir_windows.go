//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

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
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	if user == nil || user.User.Sid == nil {
		return nil, errors.New("process token has no user")
	}
	self, err := user.User.Sid.Copy()
	if err != nil {
		return nil, err
	}
	sids := []*windows.SID{system, admins}
	if !self.Equals(system) && !self.Equals(admins) {
		sids = append(sids, self)
	}
	return sids, nil
}
