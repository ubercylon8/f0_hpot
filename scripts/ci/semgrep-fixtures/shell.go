// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fixture for the shell rule in .semgrep.yml, run by
// scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not
// part of the agent module.

package sensors

// ruleid: shell-no-host-access
import "os"

// ruleid: shell-no-host-access
import "path/filepath"

// ruleid: shell-no-host-access
import "io/ioutil"

// ruleid: shell-no-host-access
import "syscall"

// ruleid: shell-no-host-access
import "golang.org/x/sys/unix"

// ruleid: shell-no-host-access
import "net"

// ruleid: shell-no-host-access
import web "net/http"

// ruleid: shell-no-host-access
import "os/user"

// ruleid: shell-no-host-access
import "runtime"

// ruleid: shell-no-host-access
import "runtime/debug"

// ok: shell-no-host-access
import "strings"

// ok: shell-no-host-access
import "time"

// ok: shell-no-host-access
import "path"

var _, _, _, _, _, _, _, _, _ = os.Args, filepath.Join, ioutil.ReadAll, syscall.Getpid, unix.Getpid, net.ParseIP, web.StatusOK, strings.Cut, path.Join
var _, _, _ = user.Current, runtime.NumCPU, debug.Stack

func zone() {
	// ruleid: shell-no-host-access
	_ = time.Local
	// ruleid: shell-no-host-access
	_, _ = time.LoadLocation("UTC")
	// ruleid: shell-no-host-access
	_ = time.Now().Local()
	// ok: shell-no-host-access
	_ = time.Now().UTC()
}
