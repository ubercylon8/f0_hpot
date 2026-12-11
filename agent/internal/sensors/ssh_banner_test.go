// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bufio"
	"bytes"
	"context"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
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

// A banner the SSH library cannot send as one identification line (a
// control byte, too long, nothing in it) used to leave a sensor that
// reported "running" and answered no client. The default goes out instead.
func TestSSHBannerFallsBackToTheDefault(t *testing.T) {
	const fallback = "SSH-2.0-OpenSSH_9.6\r\n"
	cases := []struct{ name, banner string }{
		{"a newline", "SSH-2.0-OpenSSH_9.6\nSSH-2.0-second"},
		{"a carriage return", "OpenSSH_9.6\r"},
		{"a NUL", "OpenSSH\x009.6"},
		{"a tab", "OpenSSH\t9.6"},
		{"DEL", "OpenSSH_9.6\x7f"},
		{"201 bytes", "SSH-2.0-" + strings.Repeat("a", 193)},
		{"only spaces", "    "},
		{"the prefix and nothing else", "SSH-2.0-"},
		{"the prefix and spaces", "SSH-2.0-  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstSSHLine(t, map[string]interface{}{"banner": tc.banner}); got != fallback {
				t.Fatalf("first line %q, want the default %q", got, fallback)
			}
		})
	}
}

func TestSSHBannerOf200BytesIsSentAsConfigured(t *testing.T) {
	banner := "SSH-2.0-" + strings.Repeat("a", 192)
	if got := firstSSHLine(t, map[string]interface{}{"banner": banner}); got != banner+"\r\n" {
		t.Fatalf("first line is %d bytes, want the configured %d-byte banner", len(got), len(banner))
	}
}

// lockedLog is a log destination other goroutines may write to while a test reads it.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// bannerLines returns the logged lines about a configured banner. Sensors
// that earlier tests stopped may still log their own lines to the same
// destination; those are not this test's.
func (l *lockedLog) bannerLines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var lines []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, "configured banner") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestSSHBannerChoiceSaysWhyOnce(t *testing.T) {
	logged := &lockedLog{}
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	if got := sshBanner("OpenSSH_8.9"); got != "OpenSSH_8.9" || len(logged.bannerLines()) != 0 {
		t.Fatalf("a usable banner: got %q, logged %q", got, logged.bannerLines())
	}
	if got := sshBanner("bad\x01banner"); got != defaultSSHBanner {
		t.Fatalf("got %q, want the default", got)
	}
	lines := logged.bannerLines()
	if len(lines) != 1 || !strings.Contains(lines[0], defaultSSHBanner) {
		t.Fatalf("want one line naming the banner and the default, got %q", lines)
	}
	// The line is a log line: the refused bytes are quoted, never written raw.
	if strings.ContainsRune(lines[0], 0x01) {
		t.Fatalf("the control byte reached the log: %q", lines[0])
	}
}
