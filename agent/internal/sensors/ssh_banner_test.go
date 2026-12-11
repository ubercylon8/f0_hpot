// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

// firstSSHLine starts the ssh sensor with cfg (plus a free port) and answers
// the first line it sends on a raw TCP connection, line ending included.
func firstSSHLine(t *testing.T, cfg map[string]interface{}) string {
	t.Helper()
	port := freePort(t)
	cfg["port"] = float64(port) // as the heartbeat's JSON delivers it
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = SSHSensor{}.Start(ctx, cfg, func(Trigger) {}) }()

	var c net.Conn
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c, err = net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("the sensor never listened: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("no banner line: %q, %v", line, err)
	}
	return line
}

func TestSSHBannerHasOneProtocolPrefix(t *testing.T) {
	cases := []struct {
		name string
		cfg  map[string]interface{}
		want string
	}{
		{"default", map[string]interface{}{}, "SSH-2.0-OpenSSH_9.6\r\n"},
		{"configured as the documented full line", map[string]interface{}{"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"}, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"},
		{"configured as the software version only", map[string]interface{}{"banner": "OpenSSH_7.4"}, "SSH-2.0-OpenSSH_7.4\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstSSHLine(t, tc.cfg); got != tc.want {
				t.Fatalf("first line %q, want %q", got, tc.want)
			}
		})
	}
}
