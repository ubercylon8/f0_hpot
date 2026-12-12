// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// tokenFile is a delivered token file entry, with its bytes when withData.
func tokenFile(name string, b []byte, withData bool) map[string]interface{} {
	m := map[string]interface{}{
		"name": name, "modified": "2025-03-04T05:06:07Z",
		"artifact_of": "abc23456", "sha256": hexSHA(b),
	}
	if withData {
		m["data"] = base64.StdEncoding.EncodeToString(b)
	}
	return m
}

func smbSpec(files ...interface{}) []SensorSpec {
	return []SensorSpec{{ID: "sns_1", Kind: "smb", Enabled: true, Config: map[string]interface{}{"share": "Finance", "files": files}}}
}

// filesOf returns the first sensor's files, by name.
func filesOf(t *testing.T, specs []SensorSpec) map[string]map[string]interface{} {
	t.Helper()
	out := map[string]map[string]interface{}{}
	if len(specs) == 0 {
		return out
	}
	entries, _ := specs[0].Config["files"].([]interface{})
	for _, e := range entries {
		m := e.(map[string]interface{})
		out[m["name"].(string)] = m
	}
	return out
}

func TestTheDecoyCacheHoldsAndReturnsBytes(t *testing.T) {
	var c decoyCache
	b := []byte("quarterly figures")
	h := hexSHA(b)
	if got := c.have(); len(got) != 0 {
		t.Fatalf("an empty cache has %v", got)
	}
	c.put(h, b)
	got, ok := c.get(h)
	if !ok || string(got) != string(b) {
		t.Fatalf("get = %q, %v", got, ok)
	}
	if !reflect.DeepEqual(c.have(), []string{h}) {
		t.Fatalf("have = %v", c.have())
	}
	if _, ok := c.get(hexSHA([]byte("other"))); ok {
		t.Fatal("get found bytes it was never given")
	}
}

// Bytes that no longer hash to their key are never served: the entry is
// dropped and the fact logged once.
func TestTheDecoyCacheDropsBytesThatDoNotHashToTheirKey(t *testing.T) {
	logs := captureLog(t)
	var c decoyCache
	b := []byte("quarterly figures")
	h := hexSHA(b)
	c.put(h, b)
	c.entries[h][0] ^= 1
	for i := 0; i < 2; i++ {
		if _, ok := c.get(h); ok {
			t.Fatal("served bytes that do not hash to their key")
		}
	}
	if len(c.have()) != 0 || c.total != 0 {
		t.Fatalf("the entry stayed: have %v, total %d", c.have(), c.total)
	}
	if n := strings.Count(logs.String(), h[:12]); n != 1 {
		t.Fatalf("logged %d times; want once: %q", n, logs.String())
	}
}

func TestTheDecoyCacheNeverExceeds4MiBOr1024Entries(t *testing.T) {
	if maxDecoyCacheEntries != 1024 {
		t.Fatalf("maxDecoyCacheEntries = %d; MAX_DECOY_HAVE is 1024", maxDecoyCacheEntries)
	}
	var c decoyCache
	for i := 0; i < 1100; i++ {
		b := []byte(fmt.Sprintf("file %d", i))
		c.put(hexSHA(b), b)
	}
	if n := len(c.have()); n != maxDecoyCacheEntries {
		t.Fatalf("holds %d entries; want %d", n, maxDecoyCacheEntries)
	}

	var big decoyCache
	for i := 0; i < 20; i++ {
		b := make([]byte, 256<<10)
		b[0] = byte(i)
		big.put(hexSHA(b), b)
		if big.total > maxDecoyCacheBytes {
			t.Fatalf("holds %d bytes", big.total)
		}
	}
	if big.total != maxDecoyCacheBytes || len(big.have()) != 16 {
		t.Fatalf("holds %d bytes in %d entries; want 4 MiB in 16", big.total, len(big.have()))
	}
	if maxDecoyCacheBytes != 4<<20 {
		t.Fatalf("maxDecoyCacheBytes = %d; DECOY_FILE_LIMITS.maxAgentArtifactBytes is 4194304", maxDecoyCacheBytes)
	}
}

func TestResolveFillsHeldBytesAndLeavesOutMissingOnes(t *testing.T) {
	logs := captureLog(t)
	var c decoyCache
	a, b := []byte("first file"), []byte("second file")
	text := map[string]interface{}{"name": "n.txt", "modified": "2025-03-04T05:06:07Z", "text": "hi"}

	// Received with its bytes: kept as delivered and cached.
	got := filesOf(t, c.resolve(smbSpec(tokenFile("a.bin", a, true), text)))
	if len(got) != 2 || got["a.bin"]["data"] != base64.StdEncoding.EncodeToString(a) {
		t.Fatalf("files = %v", got)
	}
	if !reflect.DeepEqual(c.have(), []string{hexSHA(a)}) {
		t.Fatalf("have = %v", c.have())
	}

	// Received without: the bytes come from the cache. b is not held, so
	// it is left out and not listed, and the next answer carries it.
	specs := smbSpec(tokenFile("a.bin", a, false), tokenFile("b.bin", b, false), text)
	got = filesOf(t, c.resolve(specs))
	if len(got) != 2 || got["a.bin"]["data"] != base64.StdEncoding.EncodeToString(a) || got["n.txt"] == nil {
		t.Fatalf("files = %v", got)
	}
	if _, ok := specs[0].Config["files"].([]interface{})[0].(map[string]interface{})["data"]; ok {
		t.Fatal("resolve changed the delivered specs")
	}
	if !reflect.DeepEqual(c.have(), []string{hexSHA(a)}) {
		t.Fatalf("have = %v", c.have())
	}
	if !strings.Contains(logs.String(), `"b.bin"`) {
		t.Fatalf("the missing file is not logged: %q", logs.String())
	}

	// A configuration that no longer names a: dropped.
	c.resolve(smbSpec(text))
	if len(c.have()) != 0 {
		t.Fatalf("have = %v after a configuration without it", c.have())
	}
}

func TestResolveDropsBytesThatDoNotMatchTheirSHA256(t *testing.T) {
	logs := captureLog(t)
	var c decoyCache
	wrong := tokenFile("a.bin", []byte("named"), false)
	wrong["data"] = base64.StdEncoding.EncodeToString([]byte("sent"))
	for i := 0; i < 3; i++ {
		if got := filesOf(t, c.resolve(smbSpec(wrong))); len(got) != 0 {
			t.Fatalf("kept %v", got)
		}
	}
	if len(c.have()) != 0 {
		t.Fatalf("cached bytes that do not match: %v", c.have())
	}
	if n := strings.Count(logs.String(), "do not hash to"); n != 1 {
		t.Fatalf("logged %d times; want once: %q", n, logs.String())
	}
	if strings.Contains(logs.String(), "named") || strings.Contains(logs.String(), "sent") {
		t.Fatalf("the log quotes a file's content: %q", logs.String())
	}
}

// Entries the cache does not handle reach the parser as delivered, which
// drops or keeps them by its own rules.
func TestResolvePassesOtherEntriesThrough(t *testing.T) {
	var c decoyCache
	odd := []interface{}{
		"not an object",
		map[string]interface{}{"name": "old.bin", "data": "eA==", "artifact_of": "abc23456"},
		map[string]interface{}{"name": "bad.bin", "sha256": "XY", "data": "eA=="},
		map[string]interface{}{"name": "t.txt", "text": "x", "sha256": hexSHA([]byte("x"))},
	}
	specs := []SensorSpec{
		{ID: "sns_1", Kind: "smb", Config: map[string]interface{}{"files": odd}},
		{ID: "sns_2", Kind: "ssh", Config: map[string]interface{}{"files": "notes.txt"}},
		{ID: "sns_3", Kind: "rdp_banner", Config: nil},
	}
	got := c.resolve(specs)
	if !reflect.DeepEqual(got, specs) {
		t.Fatalf("resolve = %+v; want the specs unchanged", got)
	}
}

// Each heartbeat lists the hashes the cache holds.
func TestHeartbeatSendsTheHashesItHolds(t *testing.T) {
	b := []byte("quarterly figures")
	reply, _ := json.Marshal(map[string]interface{}{"poll_interval_seconds": 60, "sensors": smbSpec(tokenFile("a.bin", b, true))})
	srv, body := heartbeatRecorder(t, string(reply))
	c := New(srv.URL, "a", "k")
	if _, err := c.Heartbeat(HeartbeatReport{}); err != nil {
		t.Fatal(err)
	}
	if got := string((*body)["decoy_have"]); got != `[]` {
		t.Fatalf("first decoy_have = %s; want []", got)
	}
	if _, err := c.Heartbeat(HeartbeatReport{}); err != nil {
		t.Fatal(err)
	}
	if got, want := string((*body)["decoy_have"]), `["`+hexSHA(b)+`"]`; got != want {
		t.Fatalf("decoy_have = %s; want %s", got, want)
	}
}

// An answer over 8 MiB is refused unread, and said once while it lasts.
func TestHeartbeatRefusesAnAnswerOver8MiB(t *testing.T) {
	logs := captureLog(t)
	var big atomic.Bool
	big.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !big.Load() {
			_, _ = w.Write([]byte(`{"poll_interval_seconds":60}`))
			return
		}
		_, _ = w.Write([]byte(`{"poll_interval_seconds":60,"pad":"` + strings.Repeat("x", 9<<20) + `"}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "a", "k")
	for i := 0; i < 2; i++ {
		if _, err := c.Heartbeat(HeartbeatReport{}); !errors.Is(err, ErrHeartbeatTooLarge) {
			t.Fatalf("err = %v; want ErrHeartbeatTooLarge", err)
		}
	}
	// The answer is chunked, so its size is known only to be over the limit.
	if !strings.Contains(logs.String(), fmt.Sprintf("the %d-byte limit", maxHeartbeatAnswer)) ||
		!strings.Contains(logs.String(), fmt.Sprintf("size more than %d bytes", maxHeartbeatAnswer)) {
		t.Fatalf("the log does not name the limit and the size: %q", logs.String())
	}
	if n := strings.Count(logs.String(), "over the"); n != 1 {
		t.Fatalf("logged %d times; want once: %q", n, logs.String())
	}
	big.Store(false)
	if _, err := c.Heartbeat(HeartbeatReport{}); err != nil {
		t.Fatal(err)
	}
	big.Store(true)
	if _, err := c.Heartbeat(HeartbeatReport{}); !errors.Is(err, ErrHeartbeatTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if n := strings.Count(logs.String(), "over the"); n != 2 {
		t.Fatalf("logged %d times; want twice: %q", n, logs.String())
	}
}

// The cache holds as many files as a heartbeat may list, within its 4 MiB:
// 128 files of 32 KiB over eight sensors are all held once delivered, and
// a steady heartbeat then carries none of their bytes.
func TestHeartbeatHolds128FilesOf32KiB(t *testing.T) {
	var specs []SensorSpec
	want := map[string][]byte{}
	for s := 0; s < 8; s++ {
		var files []interface{}
		for i := 0; i < 16; i++ {
			b := make([]byte, 32<<10)
			b[0], b[1] = byte(s), byte(i)
			name := fmt.Sprintf("f%d-%d.bin", s, i)
			want[name] = b
			files = append(files, tokenFile(name, b, true))
		}
		specs = append(specs, SensorSpec{ID: fmt.Sprintf("sns_%d", s), Kind: "smb", Enabled: true, Config: map[string]interface{}{"files": files}})
	}
	var dataSent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DecoyHave []string `json:"decoy_have"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		held := map[string]bool{}
		for _, h := range body.DecoyHave {
			held[h] = true
		}
		out := make([]SensorSpec, len(specs))
		for i, s := range specs {
			var files []interface{}
			for _, e := range s.Config["files"].([]interface{}) {
				m := map[string]interface{}{}
				for k, v := range e.(map[string]interface{}) {
					m[k] = v
				}
				if held[m["sha256"].(string)] {
					delete(m, "data")
				} else {
					dataSent.Add(1)
				}
				files = append(files, m)
			}
			out[i] = SensorSpec{ID: s.ID, Kind: s.Kind, Enabled: true, Config: map[string]interface{}{"files": files}}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"poll_interval_seconds": 60, "sensors": out})
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "a", "k")
	for beat := 1; beat <= 3; beat++ {
		got, err := sensorsOf(c.Heartbeat(HeartbeatReport{}))
		if err != nil {
			t.Fatalf("beat %d: %v", beat, err)
		}
		n := 0
		for _, s := range got {
			for name, f := range filesOf(t, []SensorSpec{s}) {
				if f["data"] != base64.StdEncoding.EncodeToString(want[name]) {
					t.Fatalf("beat %d: %s has other bytes", beat, name)
				}
				n++
			}
		}
		if n != 128 {
			t.Fatalf("beat %d: %d files", beat, n)
		}
	}
	if n := len(c.decoys.have()); n != 128 {
		t.Fatalf("holds %d files; want 128", n)
	}
	if n := dataSent.Load(); n != 128 {
		t.Fatalf("the console sent %d files' bytes; want 128, all on the first beat", n)
	}
}

// Which sensors' files are awaited, by sensor id.
func TestResolveCountsAwaitedFilesBySensor(t *testing.T) {
	captureLog(t)
	var c decoyCache
	a, b := []byte("first file"), []byte("second file")
	specs := []SensorSpec{
		{ID: "sns_1", Kind: "smb", Config: map[string]interface{}{"files": []interface{}{tokenFile("a.bin", a, false), tokenFile("b.bin", b, false)}}},
		{ID: "sns_2", Kind: "ssh", Config: map[string]interface{}{"files": []interface{}{tokenFile("a.bin", a, true)}}},
	}
	c.resolve(specs)
	if got := c.awaitedFiles(); !reflect.DeepEqual(got, map[string]int{"sns_1": 1}) {
		t.Fatalf("awaited = %v; want sns_1: 1 (a.bin came with sns_2)", got)
	}
}
