// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// smbFixtureHost is the host name the smbclient fixture is recorded under:
// the client names its host in its AUTHENTICATE, so it is recorded in a
// namespace of its own with this name, on a loopback no other host can
// reach:
//
//	unshare -rnu sh -c 'hostname ws01 && ip link set lo up && go test ./internal/sensors -run TestSMBRealClientSmbclient -v -update-fixtures'
const smbFixtureHost = "ws01"

// smbFixtureLsGetPut is smbclient's side of `ls; get notes.txt; put
// up.txt`: its frames with their 4-byte length prefixes.
const smbFixtureLsGetPut = "testdata/smb/smbclient-ls-get-put.bin"

// smbclientFiles are the share's files in the real-client tests and the
// fixture replay.
func smbclientFiles() []byte {
	b := make([]byte, 20000)
	for i := range b {
		b[i] = byte(i*31 + i/7)
	}
	return b
}

func smbclientShare() smbConfig {
	return smbConfig{Share: "Finance", FS: ParseDecoyFiles(map[string]interface{}{
		"agent_id": "agt_test",
		"files": []interface{}{
			map[string]interface{}{"name": "notes.txt", "text": "hello from notes\n"},
			map[string]interface{}{"name": "Q3-forecast.docx", "data": base64.StdEncoding.EncodeToString(smbclientFiles()),
				"artifact_of": "k7m2p9q4r8"},
		},
	})}
}

// smbclientRun is what one smbclient run left behind.
type smbclientRun struct {
	output   string
	summary  string
	triggers []Trigger
	recorded []byte // what the first connection's client sent
}

// runSmbclient runs smbclient with commands against handleSMBConn serving
// cfg on loopback, under fixSMBIDs, and waits for the connection's summary
// line.
func runSmbclient(t *testing.T, cfg smbConfig, commands string) smbclientRun {
	t.Helper()
	bin, err := exec.LookPath("smbclient")
	if err != nil {
		t.Skip("smbclient is not installed")
	}
	fixSMBIDs(t)
	logs := captureLogSafe(t)
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost", "agent_id": "agt_test"}, "smb")

	var triggers triggerLog
	var mu sync.Mutex
	var tees []*teeConn
	ln := listenLoopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		tc := newTeeConn(conn)
		mu.Lock()
		tees = append(tees, tc)
		mu.Unlock()
		handleSMBConn(tc, tokenID, id, cfg, report)
	}
	go func() {
		defer close(served)
		_ = serveListenerFor(ctx, "smb", ln, "tok", smbShareConnTotal, handle, triggers.report)
	}()
	t.Cleanup(func() { cancel(); <-served })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	cctx, ccancel := context.WithTimeout(ctx, 60*time.Second)
	defer ccancel()
	cmd := exec.CommandContext(cctx, bin, "//127.0.0.1/Finance", "-p", port, "-U", "alice%x",
		"-s", "/dev/null", "-c", commands)
	cmd.Env = clientEnv(t)
	cmd.WaitDelay = 5 * time.Second
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	_ = cmd.Run() // the put is refused: the exit status says nothing

	run := smbclientRun{output: output.String()}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && run.summary == ""; time.Sleep(50 * time.Millisecond) {
		run.summary = logs.line("commands: ")
	}
	run.triggers = triggers.all()
	mu.Lock()
	if len(tees) > 0 {
		run.recorded = tees[0].Recorded()
	}
	mu.Unlock()
	if testing.Verbose() {
		t.Logf("client output:\n%s", lastLines(run.output, 60))
		t.Logf("summary: %s", run.summary)
		for _, tr := range run.triggers {
			t.Logf("trigger %s %v", tr.Severity, tr.Detail)
		}
	}
	return run
}

// notServed is the summary line's "not served" list.
func notServed(summary string) string {
	_, after, _ := strings.Cut(summary, "; not served: ")
	list, _, _ := strings.Cut(after, ";")
	return list
}

// TestSMBRealClientSmbclient lists the share, fetches a file and is
// refused a put. With -update-fixtures it saves what the client sent.
func TestSMBRealClientSmbclient(t *testing.T) {
	if *updateFixtures {
		if h, _ := os.Hostname(); h != smbFixtureHost {
			t.Fatalf("-update-fixtures records the host name %q into the fixture; run it where the host name is %q (see smbFixtureHost)", h, smbFixtureHost)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "up.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := runSmbclient(t, smbclientShare(),
		"ls; get notes.txt "+filepath.Join(dir, "notes.txt")+"; put "+filepath.Join(dir, "up.txt")+" up.txt")

	for name, size := range map[string]string{"notes.txt": "17", "Q3-forecast.docx": "20000"} {
		if !regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(name) + `\s+\S+\s+` + size + `\s`).MatchString(run.output) {
			t.Errorf("the listing does not show %s with %s bytes:\n%s", name, size, lastLines(run.output, 30))
		}
	}
	if got, err := os.ReadFile(filepath.Join(dir, "notes.txt")); err != nil || string(got) != "hello from notes\n" {
		t.Errorf("fetched notes.txt = %q, %v", got, err)
	}
	if !strings.Contains(run.output, "NT_STATUS_ACCESS_DENIED") {
		t.Errorf("the put was not refused:\n%s", lastLines(run.output, 30))
	}

	var order []string
	first := map[string]Trigger{}
	for _, tr := range run.triggers {
		ev, _ := tr.Detail["event"].(string)
		if _, seen := first[ev]; !seen {
			first[ev] = tr
			order = append(order, ev)
		}
	}
	want := []string{"negotiate", "ntlm_credentials", "tree_connect", "share_listed", "file_read", "write_refused"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Errorf("reports in the order %v, want %v", order, want)
	}
	if d := first["ntlm_credentials"].Detail; d["username"] != "alice" {
		t.Errorf("credentials %v", d)
	}
	if d := first["tree_connect"].Detail; d["share"] != "Finance" || d["granted"] != true {
		t.Errorf("tree_connect %v", d)
	}
	if d := first["share_listed"].Detail; strings.Join(stringsOf(d["files"]), ",") != "notes.txt,Q3-forecast.docx" {
		t.Errorf("share_listed %v", d)
	}
	if d := first["file_read"].Detail; d["file"] != "notes.txt" || d["size"] != 17 {
		t.Errorf("file_read %v", d)
	}
	if d := first["write_refused"].Detail; d["operation"] != "create" || d["file"] != "up.txt" {
		t.Errorf("write_refused %v", d)
	}
	if ns := notServed(run.summary); ns != "none" {
		t.Errorf("not served: %q (summary %q)", ns, run.summary)
	}

	if *updateFixtures {
		if len(run.recorded) == 0 {
			t.Fatal("nothing recorded")
		}
		writeFixture(t, smbFixtureLsGetPut, run.recorded)
	}
}

// TestSMBRealClientSmbclientBrowses runs what an intruder browsing the
// share runs: a listing twice (a restart of the enumeration), file
// details, disk usage and listings by pattern, one matching nothing.
func TestSMBRealClientSmbclientBrowses(t *testing.T) {
	run := runSmbclient(t, smbclientShare(),
		"ls; ls; allinfo notes.txt; du; dir *.docx; dir zzz*; ls Q3*")
	if ns := notServed(run.summary); ns != "none" {
		t.Errorf("not served: %q (summary %q)", ns, run.summary)
	}
	if n := strings.Count(run.output, "Q3-forecast.docx"); n < 3 {
		t.Errorf("Q3-forecast.docx shown %d times, want three listings:\n%s", n, lastLines(run.output, 40))
	}
	// allinfo stops where it stops against an NTFS volume without 8.3
	// names: the file has no alternate name.
	for _, want := range []string{"NT_STATUS_OBJECT_NAME_NOT_FOUND getting alt name for \\notes.txt",
		"NT_STATUS_NO_SUCH_FILE listing \\zzz*", "blocks available"} {
		if !strings.Contains(run.output, want) {
			t.Errorf("the output has no %q:\n%s", want, lastLines(run.output, 40))
		}
	}
	if n := countEvents(run.triggers, "share_listed"); n != 1 {
		t.Errorf("%d share_listed reports, want 1", n)
	}
}

// TestSMBRealClientVolumeAcrossARestart asks smbclient for the volume's
// serial, restarts the sensor on the same key store, and asks again: the
// serial is the one the stored seed gives, both times.
func TestSMBRealClientVolumeAcrossARestart(t *testing.T) {
	bin, err := exec.LookPath("smbclient")
	if err != nil {
		t.Skip("smbclient is not installed")
	}
	dir := t.TempDir()
	SetKeyStore(keystore.Open(dir))
	t.Cleanup(func() { SetKeyStore(nil) })
	port := freePort(t)
	cfg := map[string]interface{}{"port": float64(port), "share": "Finance", "agent_id": "agt_test", "token_id": "tok",
		"files": []interface{}{map[string]interface{}{"name": "notes.txt", "text": "hello from notes\n"}}}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	volume := func() string {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		var triggers triggerLog
		done := make(chan error, 1)
		go func() { done <- SMBSensor{}.Start(ctx, cfg, triggers.report) }()
		defer func() { cancel(); <-done }()
		waitFor(t, 10*time.Second, "the sensor to listen", func() bool {
			c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		})
		cctx, ccancel := context.WithTimeout(ctx, 60*time.Second)
		defer ccancel()
		cmd := exec.CommandContext(cctx, bin, "//127.0.0.1/Finance", "-p", fmt.Sprint(port), "-U", "alice%x",
			"-s", "/dev/null", "-c", "volume")
		cmd.Env = clientEnv(t)
		cmd.WaitDelay = 5 * time.Second
		out, _ := cmd.CombinedOutput()
		if testing.Verbose() {
			t.Logf("client output:\n%s", lastLines(string(out), 10))
		}
		m := regexp.MustCompile(`serial number 0x([0-9a-f]+)`).FindStringSubmatch(string(out))
		if m == nil {
			t.Fatalf("no serial:\n%s", lastLines(string(out), 20))
		}
		return m[1]
	}
	first, second := volume(), volume()
	raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("smb-%d.seed", port)))
	if err != nil || len(raw) != smbSeedSize {
		t.Fatalf("the stored seed: % x, %v", raw, err)
	}
	var seed [smbSeedSize]byte
	copy(seed[:], raw)
	want := fmt.Sprintf("%x", smbVolumeOf(seed).serial)
	if first != want || second != want {
		t.Errorf("serials %s then %s, want the seed's %s", first, second, want)
	}
	guid := smbServerGUID(seed)
	if first == fmt.Sprintf("%x", binary.LittleEndian.Uint32(guid[4:8])) {
		t.Error("the serial is GUID[4:8]")
	}
}

// stringsOf is a report's list of names.
func stringsOf(v interface{}) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []interface{}:
		out := make([]string, 0, len(l))
		for _, x := range l {
			s, _ := x.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}
