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
)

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

	// ok: sensors-no-exec-in-handler
	_, _ = exec.LookPath(name)
	// ok: sensors-no-exec-in-handler
	_ = command(name)
}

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

	// ok: sensors-no-outbound-connection
	_, _ = net.Listen("tcp", target)
}
