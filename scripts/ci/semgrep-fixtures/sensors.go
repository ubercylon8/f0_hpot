// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
//
// Fixture for the sensor rule in .semgrep.yml, run by
// scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not
// part of the agent module.

package sensors

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/sys/windows"
)

// ruleid: sensors-no-outbound-connection
import "net/smtp"

// ruleid: sensors-no-outbound-connection
import "log/syslog"

// ruleid: sensors-no-outbound-connection
import "net/rpc"

// ruleid: sensors-no-outbound-connection
import "net/textproto"

// ok: sensors-no-outbound-connection
import "net/netip"

// ruleid: sensors-no-dot-import
import . "strings"

// ok: sensors-no-dot-import
import _ "embed"

var _ = HasPrefix

func handle(ctx context.Context, name string) {
	// ruleid: sensors-no-exec-in-handler
	_ = exec.Command("sh", "-c", name).Run()
	// ruleid: sensors-no-exec-in-handler
	cmd := exec.CommandContext(ctx, name)
	_ = cmd
	// ruleid: sensors-no-exec-in-handler
	_, _ = os.StartProcess(name, []string{name}, &os.ProcAttr{})
	// ruleid: sensors-no-exec-in-handler
	_ = syscall.Exec(name, []string{name}, nil)
	// ruleid: sensors-no-exec-in-handler
	_, _ = syscall.ForkExec(name, []string{name}, nil)
	// ruleid: sensors-no-exec-in-handler
	_, _, _ = syscall.StartProcess(name, []string{name}, nil)
	// ruleid: sensors-no-exec-in-handler
	_ = syscall.CreateProcess(nil, nil, nil, nil, false, 0, nil, nil, nil, nil)
	// ruleid: sensors-no-exec-in-handler
	_ = unix.Exec(name, []string{name}, nil)
	// ruleid: sensors-no-exec-in-handler
	_ = windows.CreateProcess(nil, nil, nil, nil, false, 0, nil, nil, nil, nil)
	// ruleid: sensors-no-exec-in-handler
	_ = windows.CreateProcessAsUser(0, nil, nil, nil, nil, false, 0, nil, nil, nil, nil)
	// ruleid: sensors-no-exec-in-handler
	_ = windows.ShellExecute(0, nil, nil, nil, nil, 0)

	// ok: sensors-no-exec-in-handler
	_, _ = exec.LookPath(name)
	// ok: sensors-no-exec-in-handler
	_ = command(name)
}

// A dialer as a parameter is refused too.
// ruleid: sensors-no-outbound-connection
func connect(ctx context.Context, d *net.Dialer, target string) {
	// ruleid: sensors-no-outbound-connection
	_, _ = net.Dial("tcp", target)
	// ruleid: sensors-no-outbound-connection
	_, _ = net.DialTimeout("tcp", target, time.Second)
	// ruleid: sensors-no-outbound-connection
	_, _ = net.DialTCP("tcp", nil, &net.TCPAddr{})
	// ruleid: sensors-no-outbound-connection
	_, _ = net.DialUDP("udp", nil, &net.UDPAddr{})
	// ruleid: sensors-no-outbound-connection
	_, _ = tls.Dial("tcp", target, &tls.Config{})
	// ruleid: sensors-no-outbound-connection
	_, _ = d.DialContext(ctx, "tcp", target)
	// ruleid: sensors-no-outbound-connection
	_, _ = http.Get("https://" + target)
	// ruleid: sensors-no-outbound-connection
	_, _ = http.Post("https://"+target, "text/plain", nil)
	// ruleid: sensors-no-outbound-connection
	_, _ = http.DefaultClient.Do(&http.Request{})
	// ruleid: sensors-no-outbound-connection
	_, _ = net.DialIP("ip4:1", nil, nil)
	// ruleid: sensors-no-outbound-connection
	_, _ = net.LookupHost(target)
	// ruleid: sensors-no-outbound-connection
	lookup := net.LookupIP
	_ = lookup
	// ruleid: sensors-no-outbound-connection
	_, _ = net.DefaultResolver.LookupHost(ctx, target)
	// ruleid: sensors-no-outbound-connection
	_, _ = http.Head("https://" + target)
	// ruleid: sensors-no-outbound-connection
	_ = &net.Resolver{PreferGo: true}
	// ruleid: sensors-no-outbound-connection
	_ = new(net.Dialer)
	// ruleid: sensors-no-outbound-connection
	_ = http.Client{}
	// ruleid: sensors-no-outbound-connection
	var t *http.Transport
	_ = t
	// ruleid: sensors-no-outbound-connection
	_ = http.DefaultTransport

	// ruleid: sensors-no-outbound-connection
	pc, _ := net.ListenPacket("udp", target)
	// ruleid: sensors-no-outbound-connection
	u, _ := net.ListenUDP("udp", &net.UDPAddr{})
	// ruleid: sensors-no-outbound-connection
	_, _ = pc.WriteTo(nil, &net.UDPAddr{})
	// ruleid: sensors-no-outbound-connection
	_, _ = u.WriteToUDP(nil, &net.UDPAddr{})
	// ruleid: sensors-no-outbound-connection
	_, _, _ = u.WriteMsgUDP(nil, nil, &net.UDPAddr{})

	// ok: sensors-no-outbound-connection
	_, _ = u.Write(nil)
	// ok: sensors-no-outbound-connection
	_, _ = net.Listen("tcp", target)
	// ok: sensors-no-outbound-connection
	_ = net.ParseIP(target)
	// ok: sensors-no-outbound-connection
	_ = http.Server{}
}

// ruleid: sensors-no-outbound-connection
type proxy struct {
	name   string
	client *http.Client
}

// ruleid: sensors-no-outbound-connection
func through(d *net.Dialer) {}

// ok: sensors-no-outbound-connection
type listener struct {
	ln net.Listener
}

// A Windows function reached by name from a DLL is beyond every rule above
// (CreateProcessW, WinExec, connect): only the names in use are allowed.

// ok: sensors-no-dynamic-dll
var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// ruleid: sensors-no-dynamic-dll
var procCreate = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateProcessW")

// The event log binding's procedures are its own (winevt-no-dynamic-dll):
// not callable here.
// ruleid: sensors-no-dynamic-dll
var procEvtSubscribe = windows.NewLazySystemDLL("wevtapi.dll").NewProc("EvtSubscribe")

// ruleid: sensors-no-dynamic-dll
var procEvtRender = windows.NewLazySystemDLL("wevtapi.dll").NewProc("EvtRender")

// ruleid: sensors-no-dynamic-dll
var lazy = windows.NewLazyDLL("user32.dll")

// ruleid: sensors-no-dynamic-dll
var lazySys = syscall.NewLazyDLL("ws2_32.dll")

func loadByName(name string) {
	// ruleid: sensors-no-dynamic-dll
	d, _ := windows.LoadDLL("kernel32.dll")
	// ruleid: sensors-no-dynamic-dll
	_ = syscall.MustLoadDLL("kernel32.dll")
	// ruleid: sensors-no-dynamic-dll
	_, _ = d.FindProc(name)
	// ruleid: sensors-no-dynamic-dll
	_, _ = windows.LoadLibrary("shell32.dll")
	sys := windows.NewLazySystemDLL("kernel32.dll")
	// ruleid: sensors-no-dynamic-dll
	_ = sys.NewProc(name)
	// A method value is the same lookup, called later.
	// ruleid: sensors-no-dynamic-dll
	f := sys.NewProc
	_ = f("CreateProcessW")
	// ruleid: sensors-no-dynamic-dll
	byName := (*windows.DLL).FindProc
	_, _ = byName(d, "WinExec")
	// ruleid: sensors-no-dynamic-dll
	_, _ = windows.GetProcAddressByOrdinal(windows.Handle(d.Handle), 1)
	var h windows.Handle
	// ruleid: sensors-no-dynamic-dll
	_ = windows.GetModuleHandleEx(0, nil, &h)
	// ruleid: sensors-no-dynamic-dll
	_, _ = windows.GetProcAddress(h, "WinExec")
	// ruleid: sensors-no-dynamic-dll
	load := windows.LoadLibrary
	_, _ = load("shell32.dll")
	// ok: sensors-no-dynamic-dll
	_ = procReOpenFile.Find()
}

// An address called directly: the system call takes any function there.
func callAt(addr uintptr) {
	// ruleid: sensors-no-dynamic-dll
	_, _, _ = syscall.SyscallN(addr)
	// ruleid: sensors-no-dynamic-dll
	_, _, _ = syscall.Syscall6(addr, 0, 0, 0, 0, 0, 0, 0)
	// ruleid: sensors-no-dynamic-dll
	_, _, _ = syscall.Syscall(addr, 0, 0, 0, 0)
	// ok: sensors-no-dynamic-dll
	_, _, _ = procReOpenFile.Call(0, 0, 0, 0)
}
