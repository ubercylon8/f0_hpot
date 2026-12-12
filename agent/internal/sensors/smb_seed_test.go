// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

func seedOf(b byte) [smbSeedSize]byte {
	var s [smbSeedSize]byte
	for i := range s {
		s[i] = b + byte(i)
	}
	return s
}

func le32b(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func le64b(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// Every value a client sees that is not the GUID comes from the seed, by
// a label of its own: none is a slice of the GUID, none can be computed
// from it, and two seeds give two disks.
func TestSMBSeedDerivesTheVisibleValues(t *testing.T) {
	seed := seedOf(7)
	guid := smbServerGUID(seed)
	v := smbVolumeOf(seed)
	visible := map[string][]byte{
		"serial":            le32b(v.serial),
		"total":             le64b(v.total),
		"free":              le64b(v.free),
		"created":           le64b(smbFileTime(v.created)),
		"file id":           le64b(decoyIndex(seed, "notes.txt")),
		"share folder's id": le64b(decoyIndex(seed, "")),
	}
	for name, b := range visible {
		for _, x := range [][]byte{b, reversed(b), b[:4], b[len(b)-4:]} {
			if bytes.Contains(guid[:], x) && !bytes.Equal(x, make([]byte, len(x))) {
				t.Errorf("the %s (% x) is a slice of the GUID % x", name, x, guid)
			}
		}
	}
	// The old derivation: the serial was GUID[4:8].
	if v.serial == binary.LittleEndian.Uint32(guid[4:8]) {
		t.Error("the serial is still GUID[4:8]")
	}
	// A random (version 4) GUID, as a Windows server makes one.
	if guid[7]>>4 != 4 || guid[8]>>6 != 2 {
		t.Errorf("GUID % x is not a version 4 GUID", guid)
	}

	w := smbVolumeOf(seedOf(8))
	if w.serial == v.serial || w.total == v.total || smbServerGUID(seedOf(8)) == guid ||
		decoyIndex(seedOf(8), "notes.txt") == decoyIndex(seed, "notes.txt") {
		t.Error("two seeds give the same values")
	}
	if smbVolumeOf(seed) != v || smbServerGUID(seed) != guid {
		t.Error("one seed gives two answers")
	}
	if decoyIndex(seed, "notes.txt") == decoyIndex(seed, "Q3-forecast.docx") {
		t.Error("two files have one id")
	}
}

// The values are those of a believable disk: 100 GiB to 1 TiB in 4 KiB
// clusters, 15 to 70 per cent free, formatted 400 days to 4 years before
// the decoy epoch (so before every default file on it) and never after
// now; file ids are NTFS file references.
func TestSMBVolumeIsPlausible(t *testing.T) {
	epoch := currentDecoyEpoch()
	serials := map[uint32]bool{}
	for i := 0; i < 200; i++ {
		seed := seedOf(byte(i))
		seed[31] = byte(i >> 8)
		v := smbVolumeOf(seed)
		serials[v.serial] = true
		gib := float64(v.total) * 4096 / (1 << 30)
		if gib < 100 || gib > 1024 {
			t.Errorf("seed %d: %.1f GiB", i, gib)
		}
		if pct := float64(v.free) * 100 / float64(v.total); pct < 15 || pct > 70 {
			t.Errorf("seed %d: %.1f%% free", i, pct)
		}
		age := epoch.Sub(v.created)
		if age < 400*24*time.Hour || age > 4*366*24*time.Hour || v.created.After(time.Now()) {
			t.Errorf("seed %d: created %s, epoch %s", i, v.created, epoch)
		}
		id := decoyIndex(seed, "notes.txt")
		if seq, mft := id>>48, id&(1<<48-1); seq < 1 || seq > 16 || mft < 0x9000 || mft > 0x300000 {
			t.Errorf("seed %d: file id %#x", i, id)
		}
	}
	labels := map[string]bool{}
	for i := 0; i < 50; i++ {
		l := smbVolumeOf(seedOf(byte(i))).label
		labels[l] = true
		if len([]rune(l)) < 3 || len([]rune(l)) > 32 {
			t.Errorf("label %q", l)
		}
	}
	if len(labels) < 4 {
		t.Errorf("50 seeds give the labels %v", labels)
	}
	if len(serials) < 195 {
		t.Errorf("200 seeds give %d serials", len(serials))
	}
	if got := decoyIndex(seedOf(1), ".."); got != 0x0005000000000005 {
		t.Errorf("the parent of the share's folder is %#x, not the volume's root", got)
	}
	// An epoch in the future (a clock set back) still gives a past volume.
	SetDecoyEpoch(time.Now().AddDate(5, 0, 0))
	t.Cleanup(func() { SetDecoyEpoch(time.Time{}) })
	if v := smbVolumeOf(seedOf(3)); v.created.After(time.Now()) {
		t.Errorf("created %s, after now", v.created)
	}
}

// The seed lives in the agent's store under smb-<port>.seed, 0600, so a
// restart of the sensor serves the same GUID and disk; another store or
// port another. The GUID owes nothing to the agent id.
func TestSMBSeedIsKeptAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	cfg := map[string]interface{}{"port": float64(4455), "agent_id": "agt_test", "share": "Finance"}
	id1, c1 := smbSensorSetup(cfg, keystore.Open(dir))
	id2, c2 := smbSensorSetup(cfg, keystore.Open(dir))
	if id1.GUID != id2.GUID || c1.seed != c2.seed || smbVolumeOf(c1.seed) != smbVolumeOf(c2.seed) {
		t.Error("a restart changed the GUID or the disk")
	}
	if c1.seed == ([smbSeedSize]byte{}) || id1.GUID != smbServerGUID(c1.seed) {
		t.Errorf("seed % x, GUID % x", c1.seed, id1.GUID)
	}
	path := filepath.Join(dir, "smb-4455.seed")
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, c1.seed[:]) {
		t.Fatalf("%s: % x, %v", path, raw, err)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v %v", path, fi.Mode(), err)
	}
	if Resolve(cfg, "smb").GUID == id1.GUID {
		t.Error("the GUID is the agent id's")
	}
	id3, c3 := smbSensorSetup(cfg, keystore.Open(t.TempDir()))
	if id3.GUID == id1.GUID || smbVolumeOf(c3.seed).serial == smbVolumeOf(c1.seed).serial {
		t.Error("two stores give one GUID or serial")
	}
	other := map[string]interface{}{"port": float64(4456), "agent_id": "agt_test", "share": "Finance"}
	if id4, _ := smbSensorSetup(other, keystore.Open(dir)); id4.GUID == id1.GUID {
		t.Error("two ports give one GUID")
	}
}

// A store that cannot give or keep the seed: one held in memory for the
// run, logged once.
func TestSMBSeedFallsBackToMemory(t *testing.T) {
	logs := captureLogSafe(t)
	// A name of its own per run: the fallback is logged once a process.
	name := fmt.Sprintf("smb-%d.seed", time.Now().UnixNano()%1e9)
	a := loadSeed("smb", failingStore{}, name)
	b := loadSeed("smb", failingStore{}, name)
	if a != b || a == ([smbSeedSize]byte{}) {
		t.Errorf("% x then % x", a, b)
	}
	if n := logs.count(name); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

func TestSMBStoredSeedOfAnotherSizeIsReplaced(t *testing.T) {
	ks := keystore.Memory()
	const name = "smb-4458.seed"
	for _, stored := range [][]byte{{}, []byte("short"), bytes.Repeat([]byte{1}, 33)} {
		if err := ks.Replace(name, stored); err != nil {
			t.Fatal(err)
		}
		seed := loadSeed("smb", ks, name)
		raw, _, _ := ks.LoadOrCreate(name, nil)
		if !bytes.Equal(raw, seed[:]) || len(raw) != smbSeedSize {
			t.Errorf("stored % x: seed % x, now % x", stored, seed, raw)
		}
	}
}

// count is how many times substr was logged.
func (l *logCapture) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), substr)
}
