// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// captureLog collects the package's log output for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func decoyConfig(files ...interface{}) map[string]interface{} {
	return map[string]interface{}{"agent_id": "agent-test", "files": files}
}

func textEntry(name, text string) map[string]interface{} {
	return map[string]interface{}{"name": name, "text": text}
}

func TestParseDecoyFilesKeepsTheGoodAndDropsTheRest(t *testing.T) {
	logs := captureLog(t)
	fs := ParseDecoyFiles(decoyConfig(
		textEntry("notes.txt", "hello"),
		textEntry("a/b", "x"),
		textEntry("NOTES.TXT", "dup"),
		textEntry("big.txt", strings.Repeat("b", maxDecoyInline+1)),
		map[string]interface{}{
			"name": "doc.docx", "data": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
			"artifact_of": "abc23456",
		},
		map[string]interface{}{"name": "both", "text": "x", "data": "eA=="},
	))
	if fs.Len() != 2 {
		t.Fatalf("Len() = %d, want 2: %+v", fs.Len(), fs.Files())
	}
	files := fs.Files()
	if files[0].Name != "notes.txt" || string(files[0].Data) != "hello" || files[0].ArtifactOf != "" {
		t.Errorf("Files()[0] = %+v", files[0])
	}
	if files[1].Name != "doc.docx" || files[1].ArtifactOf != "abc23456" || !bytes.Equal(files[1].Data, []byte{1, 2, 3}) {
		t.Errorf("Files()[1] = %+v", files[1])
	}
	got, ok := fs.Lookup("Notes.TXT")
	if !ok || got.Name != "notes.txt" {
		t.Errorf("Lookup(Notes.TXT) = %+v, %v", got, ok)
	}
	if _, ok := fs.Lookup("missing"); ok {
		t.Error("Lookup(missing) found a file")
	}
	// The Kelvin sign lowers to "k" under Unicode rules, not ASCII ones.
	if _, ok := ParseDecoyFiles(decoyConfig(textEntry("k.txt", "x"))).Lookup("K.txt"); ok {
		t.Error("Lookup folded a non-ASCII letter")
	}
	for _, n := range []int{2, 3, 4, 6} {
		if want := fmt.Sprintf("[decoyfs] entry %d dropped: ", n); strings.Count(logs.String(), want) != 1 {
			t.Errorf("log does not say %q once:\n%s", want, logs)
		}
	}
}

func TestParseDecoyFilesStopsAtSixteen(t *testing.T) {
	logs := captureLog(t)
	var entries []interface{}
	for i := 0; i < 20; i++ {
		entries = append(entries, textEntry(fmt.Sprintf("f%d.txt", i), "x"))
	}
	fs := ParseDecoyFiles(decoyConfig(entries...))
	if fs.Len() != maxDecoyFiles {
		t.Fatalf("Len() = %d, want %d", fs.Len(), maxDecoyFiles)
	}
	for i, f := range fs.Files() {
		if want := fmt.Sprintf("f%d.txt", i); f.Name != want {
			t.Errorf("Files()[%d].Name = %q, want %q", i, f.Name, want)
		}
	}
	if n := strings.Count(logs.String(), "[decoyfs]"); n != 1 {
		t.Errorf("the four extra entries logged %d lines, want 1:\n%s", n, logs)
	}
}

func TestParseDecoyFilesRefusesAnArtifactOver256KiB(t *testing.T) {
	captureLog(t)
	data := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	fs := ParseDecoyFiles(decoyConfig(
		map[string]interface{}{"name": "max.bin", "data": data(maxDecoyArtifact)},
		map[string]interface{}{"name": "over.bin", "data": data(maxDecoyArtifact + 1)},
		map[string]interface{}{"name": "bad.bin", "data": "not base64!"},
		map[string]interface{}{"name": "url.bin", "data": base64.URLEncoding.EncodeToString([]byte{0xfb, 0xff})},
	))
	if fs.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", fs.Len())
	}
	if f := fs.Files()[0]; f.Name != "max.bin" || len(f.Data) != maxDecoyArtifact {
		t.Errorf("kept %q with %d bytes", f.Name, len(f.Data))
	}
}

func TestParseDecoyFilesChecksTheOtherFields(t *testing.T) {
	captureLog(t)
	fs := ParseDecoyFiles(decoyConfig(
		textEntry(strings.Repeat("n", maxDecoyName), "x"),
		textEntry(strings.Repeat("n", maxDecoyName+1), "x"),
		textEntry("inline.txt", strings.Repeat("i", maxDecoyInline)),
		map[string]interface{}{"name": "num.txt", "text": 5},
		map[string]interface{}{"name": "neither.txt"},
		map[string]interface{}{"text": "no name"},
		map[string]interface{}{"name": "long-ref.bin", "data": "eA==", "artifact_of": strings.Repeat("t", 65)},
		map[string]interface{}{"name": "num-ref.bin", "data": "eA==", "artifact_of": 7},
		map[string]interface{}{"name": "upper-ref.bin", "data": "eA==", "artifact_of": "Abc23456"},
		map[string]interface{}{"name": "o-ref.bin", "data": "eA==", "artifact_of": "tok"},
		map[string]interface{}{"name": "empty-ref.bin", "data": "eA==", "artifact_of": ""},
		map[string]interface{}{"name": "max-ref.bin", "data": "eA==", "artifact_of": strings.Repeat("t", 64)},
		textEntry("nul", "x"),
		"not an object",
	))
	var names []string
	for _, f := range fs.Files() {
		names = append(names, f.Name)
	}
	want := []string{strings.Repeat("n", maxDecoyName), "inline.txt", "max-ref.bin"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("kept %q, want %q", names, want)
	}
}

func TestParseDecoyFilesTakesAnythingForFiles(t *testing.T) {
	captureLog(t)
	for _, cfg := range []map[string]interface{}{
		nil,
		{},
		{"files": "notes.txt"},
		{"files": float64(3)},
		{"files": []interface{}{float64(1), float64(2)}},
		{"files": map[string]interface{}{"name": "a.txt", "text": "x"}},
	} {
		fs := ParseDecoyFiles(cfg)
		if fs == nil {
			t.Fatalf("ParseDecoyFiles(%v) = nil", cfg)
		}
		if fs.Len() != 0 || len(fs.Files()) != 0 {
			t.Errorf("ParseDecoyFiles(%v).Len() = %d", cfg, fs.Len())
		}
		if _, ok := fs.Lookup("a.txt"); ok {
			t.Errorf("ParseDecoyFiles(%v) found a.txt", cfg)
		}
	}
	var nilFS *DecoyFS
	if nilFS.Len() != 0 || nilFS.Files() != nil {
		t.Error("a nil DecoyFS is not empty")
	}
	if _, ok := nilFS.Lookup("a.txt"); ok {
		t.Error("a nil DecoyFS found a file")
	}
}

func TestAMissingModifiedTimeIsStableAndNotNow(t *testing.T) {
	captureLog(t)
	parse := func(agentID string, entries ...interface{}) []DecoyFile {
		return ParseDecoyFiles(map[string]interface{}{"agent_id": agentID, "files": entries}).Files()
	}
	base := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	first := parse("agent-a", textEntry("a.txt", "x"), textEntry("b.txt", "x"))
	again := parse("agent-a", textEntry("a.txt", "x"), textEntry("b.txt", "x"))
	// The agent id plays no part: the seed does.
	if same := parse("agent-b", textEntry("a.txt", "x")); !same[0].Modified.Equal(first[0].Modified) {
		t.Errorf("two agent ids give a.txt %v and %v", first[0].Modified, same[0].Modified)
	}
	SetDecoySeed(sha256.Sum256([]byte("another agent")))
	other := parse("agent-a", textEntry("a.txt", "x"))
	SetDecoySeed([32]byte{})
	for i := range first {
		if !first[i].Modified.Equal(again[i].Modified) {
			t.Errorf("%s: %v then %v", first[i].Name, first[i].Modified, again[i].Modified)
		}
		m := first[i].Modified
		if m.After(base) || !m.After(base.AddDate(0, 0, -300)) {
			t.Errorf("%s: %v is not in the 300 days up to %v", first[i].Name, m, base)
		}
	}
	if first[0].Modified.Equal(first[1].Modified) {
		t.Errorf("a.txt and b.txt share the time %v", first[0].Modified)
	}
	if first[0].Modified.Equal(other[0].Modified) {
		t.Errorf("two agents give a.txt the same time %v", first[0].Modified)
	}

	given := parse("agent-a",
		map[string]interface{}{"name": "set.txt", "text": "x", "modified": "2024-02-03T04:05:06+02:00"},
		map[string]interface{}{"name": "bad.txt", "text": "x", "modified": "last tuesday"},
		map[string]interface{}{"name": "old.txt", "text": "x", "modified": "1979-12-31T23:59:59Z"},
		map[string]interface{}{"name": "late.txt", "text": "x", "modified": "2100-01-01T00:00:00Z"},
		map[string]interface{}{"name": "first.txt", "text": "x", "modified": "1980-01-01T00:00:00Z"},
		map[string]interface{}{"name": "last.txt", "text": "x", "modified": "2099-12-31T23:59:59Z"},
		// 2099 in its own zone, 2100 in UTC: the UTC year counts.
		map[string]interface{}{"name": "edge.txt", "text": "x", "modified": "2099-12-31T23:30:00-01:00"},
	)
	if want := time.Date(2024, 2, 3, 2, 5, 6, 0, time.UTC); !given[0].Modified.Equal(want) {
		t.Errorf("set.txt: %v, want %v", given[0].Modified, want)
	}
	for _, f := range []DecoyFile{given[1], given[2], given[3], given[6]} {
		if want := defaultDecoyModified(f.Name); !f.Modified.Equal(want) {
			t.Errorf("%s: %v, want the default %v", f.Name, f.Modified, want)
		}
	}
	if want := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC); !given[4].Modified.Equal(want) {
		t.Errorf("first.txt: %v, want %v", given[4].Modified, want)
	}
	if want := time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC); !given[5].Modified.Equal(want) {
		t.Errorf("last.txt: %v, want %v", given[5].Modified, want)
	}
}

func TestSetDecoyEpochMovesTheDefaultTimes(t *testing.T) {
	captureLog(t)
	t.Cleanup(func() { SetDecoyEpoch(time.Time{}) })
	parse := func() DecoyFile {
		return ParseDecoyFiles(decoyConfig(textEntry("a.txt", "x"))).Files()[0]
	}
	before := parse().Modified
	fixed := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

	epoch := time.Date(2031, 3, 14, 15, 9, 26, 0, time.UTC)
	SetDecoyEpoch(epoch)
	moved := parse().Modified
	if got, want := moved.Sub(epoch), before.Sub(fixed); got != want {
		t.Errorf("offset from the epoch is %v, was %v from the fixed one", got, want)
	}
	if moved.After(epoch) || !moved.After(epoch.AddDate(0, 0, -300)) {
		t.Errorf("%v is not in the 300 days up to %v", moved, epoch)
	}

	SetDecoyEpoch(time.Time{})
	if got := parse().Modified; !got.Equal(before) {
		t.Errorf("the zero time did not restore the fixed epoch: %v, want %v", got, before)
	}
}

func TestDefaultDecoyTimesDifferInTimeOfDay(t *testing.T) {
	t.Cleanup(func() { SetDecoyEpoch(time.Time{}) })
	for _, epoch := range []time.Time{
		time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2031, 3, 14, 15, 9, 26, 0, time.UTC),
	} {
		SetDecoyEpoch(epoch)
		seen := map[time.Duration]string{}
		for i := 0; i < 500; i++ {
			name := fmt.Sprintf("file%d.txt", i)
			m := defaultDecoyModified(name)
			if again := defaultDecoyModified(name); !again.Equal(m) {
				t.Fatalf("%s: %v then %v", name, m, again)
			}
			back := epoch.Sub(m)
			if back < 0 || back >= 300*24*time.Hour {
				t.Fatalf("%s: %v is not in the 300 days up to %v", name, m, epoch)
			}
			// The whole days back are the first four bytes of the seed's
			// HMAC of the name.
			mac := hmac.New(sha256.New, fixedDecoySeed[:])
			mac.Write([]byte("modified\x00" + name))
			sum := mac.Sum(nil)
			if days := time.Duration(binary.BigEndian.Uint32(sum[:4])%300) * 24 * time.Hour; back.Truncate(24*time.Hour) != days {
				t.Fatalf("%s: %v back, want %v and part of a day", name, back, days)
			}
			seen[back%(24*time.Hour)] = name
		}
		// 500 draws from 86,400 seconds: a few collisions would be chance,
		// fewer than 450 distinct times of day would not.
		if len(seen) < 450 {
			t.Errorf("epoch %v: 500 files share %d times of day", epoch, len(seen))
		}
	}
	a, b := defaultDecoyModified("a.txt"), defaultDecoyModified("b.txt")
	if a.Sub(a.Truncate(24*time.Hour)) == b.Sub(b.Truncate(24*time.Hour)) {
		t.Errorf("a.txt and b.txt share the time of day %v", a.Format("15:04:05"))
	}
}

func TestLoadDecoyEpoch(t *testing.T) {
	logs := captureLog(t)
	start := time.Date(2030, 1, 2, 3, 4, 5, 600, time.FixedZone("x", 3600))
	ks := keystore.Open(t.TempDir())

	first := LoadDecoyEpoch(ks, start)
	if want := time.Date(2030, 1, 2, 2, 4, 5, 0, time.UTC); !first.Equal(want) {
		t.Fatalf("first load: %v, want %v", first, want)
	}
	if again := LoadDecoyEpoch(ks, start.Add(48*time.Hour)); !again.Equal(first) {
		t.Errorf("second load: %v, want the stored %v", again, first)
	}
	if logs.Len() != 0 {
		t.Errorf("a good load logged: %s", logs)
	}

	// A value that does not parse, or names a year outside 1980 to 2099,
	// falls back to the start time and is replaced by it.
	for _, garbage := range []string{"not a time", "1970-01-01T00:00:00Z", ""} {
		logs.Reset()
		if err := ks.Replace(decoyEpochKey, []byte(garbage)); err != nil {
			t.Fatal(err)
		}
		later := start.Add(time.Hour)
		want := later.UTC().Truncate(time.Second)
		if got := LoadDecoyEpoch(ks, later); !got.Equal(want) {
			t.Errorf("%q: %v, want the start time %v", garbage, got, want)
		}
		if n := strings.Count(logs.String(), "\n"); n != 1 {
			t.Errorf("%q: logged %d lines, want 1: %s", garbage, n, logs)
		}
		if got := LoadDecoyEpoch(ks, later.Add(time.Hour)); !got.Equal(want) {
			t.Errorf("%q: the start time was not stored: %v, want %v", garbage, got, want)
		}
	}

	logs.Reset()
	if got, want := LoadDecoyEpoch(nil, start), start.UTC().Truncate(time.Second); !got.Equal(want) {
		t.Errorf("no store: %v, want %v", got, want)
	}
	if n := strings.Count(logs.String(), "\n"); n != 1 {
		t.Errorf("no store: logged %d lines, want 1: %s", n, logs)
	}
}

func TestValidDecoyName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", "a\\b", "c:x", "a*", "a?", `a"b`, "a<b", "a>b", "a|b",
		" a", "a ", "a.", "é.txt", "a\x00b", "a\x7fb", strings.Repeat("n", 65),
		"con", "PRN", "Aux.txt", "nul.tar.gz", "com1", "COM9.log", "lpt1", "Lpt9.doc", "con .txt"} {
		if validDecoyName(name) {
			t.Errorf("validDecoyName(%q) = true", name)
		}
	}
	for _, name := range []string{"Q3 forecast (final).docx", "a", ".profile", "a..b", strings.Repeat("n", 64),
		"console.txt", "com10", "lpt0", "com", "nul_backup.txt", "acon.txt"} {
		if !validDecoyName(name) {
			t.Errorf("validDecoyName(%q) = false", name)
		}
	}
}

func TestDecoyFSFilesIsACopy(t *testing.T) {
	captureLog(t)
	fs := ParseDecoyFiles(decoyConfig(textEntry("a.txt", "x")))
	fs.Files()[0].Name = "changed"
	if f, ok := fs.Lookup("a.txt"); !ok || f.Name != "a.txt" {
		t.Errorf("a caller's change reached the DecoyFS: %+v", fs.Files())
	}
}

// The decoy seed is 32 random bytes kept in the key store: the same at the
// next start, another for another agent; with no store, one for the run.
func TestLoadDecoySeed(t *testing.T) {
	logs := captureLog(t)
	dir := t.TempDir()
	a := LoadDecoySeed(keystore.Open(dir))
	if b := LoadDecoySeed(keystore.Open(dir)); a != b || a == ([32]byte{}) {
		t.Errorf("% x then % x", a, b)
	}
	if c := LoadDecoySeed(keystore.Open(t.TempDir())); c == a {
		t.Error("two stores give one seed")
	}
	if logs.Len() != 0 {
		t.Errorf("a good load logged: %s", logs)
	}
	if x, y := LoadDecoySeed(nil), LoadDecoySeed(nil); x == y || x == ([32]byte{}) {
		t.Errorf("no store: % x and % x", x, y)
	}
	if !strings.Contains(logs.String(), "decoy-seed") {
		t.Errorf("no store was not logged: %s", logs)
	}
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:])
}

// A token's file carries the SHA-256 of its bytes. The parser serves no
// file whose bytes do not hash to it, and refuses the forms the API never
// sends: text with a token or a hash, a hash without the bytes.
func TestParseDecoyFilesChecksTheSHA256(t *testing.T) {
	logs := captureLog(t)
	b := []byte("quarterly figures")
	sum := hexSHA256(b)
	data := base64.StdEncoding.EncodeToString(b)
	art := func(extra map[string]interface{}) map[string]interface{} {
		m := map[string]interface{}{"artifact_of": "abc23456", "sha256": sum, "data": data}
		for k, v := range extra {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	fs := ParseDecoyFiles(decoyConfig(
		art(map[string]interface{}{"name": "good.bin"}),
		art(map[string]interface{}{"name": "nohash.bin", "sha256": nil}),
		art(map[string]interface{}{"name": "wrong.bin", "sha256": hexSHA256([]byte("other"))}),
		art(map[string]interface{}{"name": "upper.bin", "sha256": strings.ToUpper(sum)}),
		art(map[string]interface{}{"name": "short.bin", "sha256": sum[:62]}),
		art(map[string]interface{}{"name": "num.bin", "sha256": 7}),
		art(map[string]interface{}{"name": "nodata.bin", "data": nil}),
		map[string]interface{}{"name": "text-ref.txt", "text": "x", "artifact_of": "abc23456"},
		map[string]interface{}{"name": "text-hash.txt", "text": "x", "sha256": hexSHA256([]byte("x"))},
		textEntry("plain.txt", "x"),
	))
	var names []string
	for _, f := range fs.Files() {
		names = append(names, f.Name)
	}
	if want := "good.bin,nohash.bin,plain.txt"; strings.Join(names, ",") != want {
		t.Fatalf("kept %q, want %s", names, want)
	}
	if f, _ := fs.Lookup("good.bin"); !bytes.Equal(f.Data, b) {
		t.Errorf("good.bin holds %q", f.Data)
	}
	if n := strings.Count(logs.String(), "dropped"); n != 7 {
		t.Errorf("logged %d dropped entries, want 7: %q", n, logs.String())
	}
	if strings.Contains(logs.String(), "quarterly") {
		t.Errorf("the log quotes a file's content: %q", logs.String())
	}
}

// The API stamps a time on each file it delivers (stampModified in
// apps/api/src/decoy-files.ts): the agent shows that time, to the second,
// so both sides give a file the same time. This one is the API's stamp for
// f0.txt of sensor token "tok" saved at 2026-06-15T12:00:00Z, the time of
// day past the 65,535 seconds a 16-bit offset reached; the agent's own
// default, for a file with none, also reaches any second of the day.
func TestDecoyModifiedTimeIsTheAPIsAndAnySecondOfTheDay(t *testing.T) {
	captureLog(t)
	const stamped = "2026-01-28T16:31:09Z"
	got := ParseDecoyFiles(map[string]interface{}{"files": []interface{}{
		map[string]interface{}{"name": "f0.txt", "text": "x", "modified": stamped},
	}}).Files()
	if len(got) != 1 || got[0].Modified.Format(time.RFC3339) != stamped {
		t.Fatalf("delivered %s, shown %v", stamped, got)
	}
	epoch := currentDecoyEpoch()
	late := 0
	for i := 0; i < 64; i++ {
		back := epoch.Sub(defaultDecoyModified(fmt.Sprintf("f%d.txt", i)))
		if s := int(back/time.Second) % 86400; s > 65535 {
			late++
		}
	}
	if late == 0 {
		t.Error("no default time of day past 65,535 seconds in 64 files")
	}
}
