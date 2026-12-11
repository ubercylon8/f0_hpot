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

// ok: shell-no-host-access
import "strings"

// ok: shell-no-host-access
import "path"

var _, _, _, _, _, _, _, _, _ = os.Args, filepath.Join, ioutil.ReadAll, syscall.Getpid, unix.Getpid, net.ParseIP, web.StatusOK, strings.Cut, path.Join
