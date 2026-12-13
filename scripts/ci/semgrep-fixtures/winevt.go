// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fixture for the event log binding's rules in .semgrep.yml, run by
// scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not
// part of the agent module.

package winevt

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"
)

// ruleid: winevt-no-dynamic-dll
import "reflect"

// ruleid: winevt-no-dynamic-dll
import r "reflect"

// The one DLL, by its literal name.

// ok: winevt-only-wevtapi
var wevtapi = windows.NewLazySystemDLL("wevtapi.dll")

// ruleid: winevt-only-wevtapi
var kernel32 = windows.NewLazySystemDLL("kernel32.dll")

// ruleid: winevt-only-wevtapi
var advapi = windows.NewLazySystemDLL("advapi32.dll")

func byName(name string) {
	// ruleid: winevt-only-wevtapi
	_ = windows.NewLazySystemDLL(name)
	// A function value is the same load, called later.
	// ruleid: winevt-only-wevtapi
	load := windows.NewLazySystemDLL
	_ = load("kernel32.dll")
}

// The six procedures of a pull subscription and its bookmark.

// ok: winevt-no-dynamic-dll
var procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")

// ok: winevt-no-dynamic-dll
var procEvtNext = wevtapi.NewProc("EvtNext")

// ok: winevt-no-dynamic-dll
var procEvtRender = wevtapi.NewProc("EvtRender")

// ok: winevt-no-dynamic-dll
var procEvtClose = wevtapi.NewProc("EvtClose")

// ok: winevt-no-dynamic-dll
var procEvtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")

// ok: winevt-no-dynamic-dll
var procEvtUpdateBookmark = wevtapi.NewProc("EvtUpdateBookmark")

// Any other name, from wevtapi.dll or not: the host writer's ReOpenFile
// is not this package's.

// ruleid: winevt-no-dynamic-dll
var procReOpenFile = kernel32.NewProc("ReOpenFile")

// ruleid: winevt-no-dynamic-dll
var procWinExec = kernel32.NewProc("WinExec")

// ruleid: winevt-no-dynamic-dll
var procEvtQuery = wevtapi.NewProc("EvtQuery")

// ruleid: winevt-no-dynamic-dll
var procEvtOpenSession = wevtapi.NewProc("EvtOpenSession")

// ruleid: winevt-no-dynamic-dll
var lazy = windows.NewLazyDLL("wevtapi.dll")

func lookups(name string) {
	// ruleid: winevt-no-dynamic-dll
	_ = wevtapi.NewProc(name)
	// ruleid: winevt-no-dynamic-dll
	f := wevtapi.NewProc
	_ = f("EvtSubscribe")
	// ruleid: winevt-no-dynamic-dll
	d, _ := windows.LoadDLL("wevtapi.dll")
	// ruleid: winevt-no-dynamic-dll
	_, _ = d.FindProc("EvtSubscribe")
	// ruleid: winevt-no-dynamic-dll
	_, _ = windows.LoadLibrary("wevtapi.dll")
	var h windows.Handle
	// ruleid: winevt-no-dynamic-dll
	_, _ = windows.GetProcAddress(h, "EvtSubscribe")
	// ruleid: winevt-no-dynamic-dll
	_ = windows.NewCallback(func(action, context, event uintptr) uintptr { return 0 })
	// ruleid: winevt-no-dynamic-dll
	_ = syscall.NewCallback(func(action, context, event uintptr) uintptr { return 0 })
	// ok: winevt-no-dynamic-dll
	_ = procEvtSubscribe.Find()
}

// An address called directly, and the allowed way: through the LazyProc.
func callAt(addr uintptr) {
	// ruleid: winevt-no-dynamic-dll
	_, _, _ = syscall.SyscallN(addr)
	// ruleid: winevt-no-dynamic-dll
	_, _, _ = syscall.Syscall6(addr, 0, 0, 0, 0, 0, 0, 0)
	// ok: winevt-no-dynamic-dll
	_, _, _ = procEvtNext.Call(0, 0, 0, 0, 0, 0)
}

// Reflection, a linkname or a cgo directive reaches a procedure by a name
// none of the patterns sees; a DLL or procedure built as a value names its
// own.

func byReflection() {
	// ruleid: winevt-no-dynamic-dll
	m := reflect.ValueOf(wevtapi).MethodByName("NewProc")
	_ = m
	// ruleid: winevt-no-dynamic-dll
	_ = reflect.TypeOf(wevtapi)
}

// ruleid: winevt-no-dynamic-dll
//go:linkname loadLibrary golang.org/x/sys/windows.LoadLibrary
func loadLibrary(name string) (windows.Handle, error)

// ruleid: winevt-no-dynamic-dll
//go:cgo_import_dynamic winExec WinExec "kernel32.dll"

// ruleid: winevt-no-dynamic-dll
var builtDLL = &windows.LazyDLL{Name: "kernel32.dll", System: true}

// ruleid: winevt-no-dynamic-dll
var builtProc = windows.LazyProc{Name: "WinExec"}

// ruleid: winevt-no-dynamic-dll
var loadedDLL = windows.DLL{Name: "kernel32.dll"}

// ruleid: winevt-no-dynamic-dll
var loadedProc = &windows.Proc{Name: "WinExec"}

func built() {
	// ruleid: winevt-no-dynamic-dll
	d := new(windows.LazyDLL)
	// ruleid: winevt-no-dynamic-dll
	d.Name = "kernel32.dll"
	// ruleid: winevt-no-dynamic-dll
	_ = new(windows.LazyProc)
	// ruleid: winevt-no-dynamic-dll
	_ = new(windows.DLL)
	// ruleid: winevt-no-dynamic-dll
	_ = new(windows.Proc)
	// The binding's list of its own procedures builds none.
	// ok: winevt-no-dynamic-dll
	for _, p := range []*windows.LazyProc{procEvtSubscribe, procEvtNext} {
		_ = p.Find()
	}
}

// A name written through a pointer or by a range, or read: the binding
// selects no Name or System.
func throughAPointer(s string) {
	// ruleid: winevt-no-dynamic-dll
	n := &wevtapi.Name
	*n = "kernel32.dll"
	// ruleid: winevt-no-dynamic-dll
	_, _ = fmt.Sscan("WinExec", &procEvtClose.Name)
	// ruleid: winevt-no-dynamic-dll
	wevtapi.System = false
	// ruleid: winevt-no-dynamic-dll
	for procEvtNext.Name = range map[string]int{"WinExec": 0} {
	}
	// ruleid: winevt-no-dynamic-dll
	_ = (*procEvtRender).Name
	// The binding's own selectors pass.
	// ok: winevt-no-dynamic-dll
	_, _, _ = procEvtClose.Call(0)
	// ok: winevt-no-dynamic-dll
	_ = windows.ERROR_NO_MORE_ITEMS
}

// A type that names a DLL or a procedure, in any way: a value to write
// into without a literal.

// ruleid: winevt-no-dynamic-dll
type aliasDLL = windows.LazyDLL

// ruleid: winevt-no-dynamic-dll
type definedDLL windows.LazyDLL

type embedsDLL struct {
	// ruleid: winevt-no-dynamic-dll
	windows.LazyDLL
}

// ruleid: winevt-no-dynamic-dll
var zeroDLL windows.LazyDLL

// ruleid: winevt-no-dynamic-dll
func takesDLL(d *windows.DLL) {}

// ruleid: winevt-no-dynamic-dll
var zeroProc *windows.Proc

// ruleid: winevt-no-dynamic-dll
var oneProc *windows.LazyProc

func mk[T any]() *T { var t T; return &t }

// ruleid: winevt-no-dynamic-dll
var genericDLL = mk[windows.LazyDLL]()

// Proc is matched as a whole word only.
// ok: winevt-no-dynamic-dll
var startInfo *windows.ProcessInformation
