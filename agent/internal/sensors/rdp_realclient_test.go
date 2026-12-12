// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	rdpFixtureCR      = "testdata/rdp/xfreerdp3-cr.bin"
	rdpFixtureCredSSP = "testdata/rdp/xfreerdp3-credssp.bin"
)

// rdpFixtureHost is the host name the fixtures are recorded under. The
// client puts the system's host name in its NTLM AUTHENTICATE as the
// workstation (its /client-hostname option does not reach NTLM), so they
// are recorded in a namespace of their own with this name:
//
//	unshare -rnu sh -c 'hostname ws01 && ip link set lo up && go test ./internal/sensors -run TestRDPRealClientXfreerdp -update-fixtures'
//
// The network namespace keeps the client and the sensor on a loopback no
// other host can reach.
const rdpFixtureHost = "ws01"

// TestRDPRealClientXfreerdp runs xfreerdp3 against the sensor on loopback
// with a throwaway user and password. With -update-fixtures it saves the
// client's Connection Request and its side of the CredSSP exchange.
func TestRDPRealClientXfreerdp(t *testing.T) {
	bin, err := exec.LookPath("xfreerdp3")
	if err != nil {
		t.Skip("xfreerdp3 is not installed")
	}
	if *updateFixtures {
		if h, _ := os.Hostname(); h != rdpFixtureHost {
			t.Fatalf("-update-fixtures records the host name %q into the fixture; run it where the host name is %q (see rdpFixtureHost)", h, rdpFixtureHost)
		}
	}
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "rdp")
	cert, err := newRDPCert(sensorKeys(), "rdp-test.pem", id, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var outer, inner []*teeConn
	savedAfter := rdpAfterTLS
	rdpAfterTLS = func(c net.Conn) net.Conn {
		tc := newTeeConn(c)
		mu.Lock()
		inner = append(inner, tc)
		mu.Unlock()
		return tc
	}
	t.Cleanup(func() { rdpAfterTLS = savedAfter })

	var log triggerLog
	ln := listenLoopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		tc := newTeeConn(conn)
		mu.Lock()
		outer = append(outer, tc)
		mu.Unlock()
		handleRDPConn(tc, tokenID, id, cert, report)
	}
	go func() {
		defer close(served)
		_ = serveListener(ctx, "rdp", ln, "tok", handle, log.report)
	}()
	t.Cleanup(func() { cancel(); <-served })

	cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
	defer ccancel()
	cmd := exec.CommandContext(cctx, bin, "/v:"+ln.Addr().String(), "/u:alice", "/p:x", "/cert:ignore", "+auth-only")
	cmd.Env = clientEnv(t)
	// The client's output pipes close when it exits, not when a child it
	// left holds them: stop waiting for them soon after.
	cmd.WaitDelay = 5 * time.Second
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	_ = cmd.Run() // the logon is refused: the exit status says nothing

	mu.Lock()
	connected := len(outer)
	mu.Unlock()
	if connected == 0 {
		t.Skipf("xfreerdp3 never reached the listener:\n%s", lastLines(output.String(), 20))
	}

	// The handler reports before it answers, so the client has exited
	// after every report; wait only for the handler goroutines to see EOF.
	var triggers []Trigger
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		triggers = log.all()
		if countEvents(triggers, "credssp_credentials") > 0 {
			break
		}
	}
	if *updateFixtures {
		saveRDPFixtures(t, &mu, outer, inner)
	}

	var requests, creds []Trigger
	for _, tr := range triggers {
		switch tr.Detail["event"] {
		case "connection_request":
			requests = append(requests, tr)
		case "credssp_credentials":
			creds = append(creds, tr)
		}
	}
	if len(requests) != 1 || requests[0].Detail["cookie_user"] != "alice" || requests[0].Detail["selected"] != "credssp" {
		t.Errorf("connection requests: %+v\nclient output:\n%s", requests, lastLines(output.String(), 20))
	}
	if len(creds) != 1 || creds[0].Detail["username"] != "alice" {
		t.Fatalf("credentials: %+v\nclient output:\n%s", creds, lastLines(output.String(), 20))
	}
	if line, _ := creds[0].Detail["hashcat"].(string); !strings.Contains(line, "alice::") {
		t.Errorf("hashcat = %q", line)
	}
	if testing.Verbose() {
		t.Logf("hashcat: %v (host %v, domain %q)", creds[0].Detail["hashcat"], creds[0].Detail["host"], creds[0].Detail["domain"])
	}

}

// saveRDPFixtures writes the first connection's Connection Request and its
// side of the CredSSP exchange.
func saveRDPFixtures(t *testing.T, mu *sync.Mutex, outer, inner []*teeConn) {
	t.Helper()
	mu.Lock()
	firstOuter, firstInner := outer[0].Recorded(), []byte(nil)
	if len(inner) > 0 {
		firstInner = inner[0].Recorded()
	}
	mu.Unlock()
	if len(firstOuter) < 4 || int(binary.BigEndian.Uint16(firstOuter[2:4])) > len(firstOuter) {
		t.Fatalf("no whole TPKT recorded: % x", firstOuter)
	}
	writeFixture(t, rdpFixtureCR, firstOuter[:binary.BigEndian.Uint16(firstOuter[2:4])])
	writeFixture(t, rdpFixtureCredSSP, firstInner)
}

// writeFixture saves data under path, refusing anything that carries this
// machine's host name or user name.
func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	// The real host name: in a UTS namespace os.Hostname is the
	// namespace's, /etc/hostname is still the machine's. The user name:
	// in a user namespace the current user is root, the login is in the
	// environment.
	var local []string
	if raw, err := os.ReadFile("/etc/hostname"); err == nil {
		h := strings.TrimSpace(string(raw))
		short, _, _ := strings.Cut(h, ".")
		local = append(local, h, short)
	}
	if u, err := user.Current(); err == nil {
		local = append(local, u.Username)
	}
	for _, v := range []string{"USER", "LOGNAME"} {
		local = append(local, os.Getenv(v))
	}
	if home, err := os.UserHomeDir(); err == nil {
		local = append(local, filepath.Base(home))
	}
	lower := bytes.ToLower(data)
	for _, name := range local {
		if len(name) < 3 || name == "root" {
			continue
		}
		n := strings.ToLower(name)
		if bytes.Contains(lower, []byte(n)) || bytes.Contains(lower, bytes.ToLower(utf16Encode(n))) {
			t.Fatalf("%s would carry this machine's name %q; not written", path, name)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d bytes)", path, len(data))
}

// clientEnv is the test's environment without a display, so the client
// cannot open a window whatever its options, and with a Kerberos
// configuration of its own that names no realm and looks nothing up in
// DNS, so the client's Kerberos attempt fails without leaving the host.
func clientEnv(t *testing.T) []string {
	t.Helper()
	krb5 := filepath.Join(t.TempDir(), "krb5.conf")
	conf := "[libdefaults]\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n"
	if err := os.WriteFile(krb5, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"KRB5_CONFIG=" + krb5}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "DISPLAY=") || strings.HasPrefix(kv, "WAYLAND_DISPLAY=") || strings.HasPrefix(kv, "KRB5_CONFIG=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func countEvents(triggers []Trigger, event string) int {
	n := 0
	for _, tr := range triggers {
		if tr.Detail["event"] == event {
			n++
		}
	}
	return n
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
