// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
)

// marker is text placed in every corrupt manifest: no error may repeat it.
const marker = "zq7marker"

func entryJSON(path, hash, kind string) string {
	return fmt.Sprintf(`{"path":%q,"sha256":%q,"created":"2026-12-12T00:00:00Z","origin":"deployment:%s","kind":%q}`, path, hash, marker, kind)
}

func TestACorruptManifestIsUnreadable(t *testing.T) {
	platform := PlatformOf(runtime.GOOS)
	abs := "/home/alice/" + marker
	if platform == "windows" {
		abs = `C:\Users\alice\` + marker
	}
	hash := decoyhash.Of([]byte("x"))
	many := make([]string, MaxEntries+1)
	for i := range many {
		many[i] = entryJSON(fmt.Sprintf("%s%d", abs, i), hash, KindCreated)
	}
	valid := `{"version":1,"entries":[` + entryJSON(abs, hash, KindCreated) + `]}`
	if _, err := parseManifest([]byte(valid), platform); err != nil {
		t.Fatalf("the valid manifest: %v", err)
	}
	// A path the rule denies (the deny lists grow between releases) is read:
	// the writer sets the entry aside (TestARecordedPathNowDeniedIsSetAside).
	denied := `{"version":1,"entries":[` + entryJSON(filepath.Join(filepath.Dir(abs), ".ssh", "authorized_keys"), hash, KindCreated) + "," + entryJSON(abs, hash, KindCreated) + `]}`
	if e, err := parseManifest([]byte(denied), platform); err != nil || len(e) != 2 {
		t.Fatalf("a manifest with a denied path: %d entries, %v", len(e), err)
	}
	for name, data := range map[string]string{
		"truncated":       valid[:len(valid)/2],
		"empty":           "",
		"not JSON":        marker,
		"a bad character": `{"version":1,"entries":[]}` + "\x00" + marker,
		"trailing value":  valid + ` {"` + marker + `":1}`,
		"version 2":       `{"version":2,"entries":[]}`,
		"no version":      `{"entries":[]}`,
		"no entries":      `{"version":1}`,
		"null entries":    `{"version":1,"entries":null}`,
		"unknown field":   `{"version":1,"entries":[],"` + marker + `":1}`,
		"wrong type":      `{"version":"` + marker + `","entries":[]}`,
		"relative path":   `{"version":1,"entries":[` + entryJSON(marker, hash, KindCreated) + `]}`,
		"unclean denied":  `{"version":1,"entries":[` + entryJSON(filepath.Dir(abs)+string(filepath.Separator)+string(filepath.Separator)+filepath.Join(".ssh", "authorized_keys"), hash, KindCreated) + `]}`,
		"unclean path":    `{"version":1,"entries":[` + entryJSON(abs+string(filepath.Separator)+string(filepath.Separator)+"x", hash, KindCreated) + `]}`,
		"bad hash":        `{"version":1,"entries":[` + entryJSON(abs, strings.ToUpper(hash), KindCreated) + `]}`,
		"bad kind":        `{"version":1,"entries":[` + entryJSON(abs, hash, "adopted") + `]}`,
		"bad origin":      `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), "deployment:", "\\u0007", 1) + `]}`,
		"no time":         `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `"created":"2026-12-12T00:00:00Z",`, "", 1) + `]}`,
		"duplicate path":  `{"version":1,"entries":[` + entryJSON(abs, hash, KindCreated) + "," + entryJSON(abs, hash, KindPresent) + `]}`,
		"257 entries":     `{"version":1,"entries":[` + strings.Join(many, ",") + `]}`,
		"over the size":   `{"version":1,"entries":[]}` + strings.Repeat(" ", MaxManifestBytes),
		// A field named twice, or in another case, is refused at every
		// level: encoding/json would keep the last one, or match the case
		// loosely, and a manifest read two ways is not read at all.
		"entries twice":        `{"version":1,"entries":[` + entryJSON(abs, hash, KindCreated) + `],"entries":[]}`,
		"version twice":        `{"version":1,"version":1,"entries":[]}`,
		"kind twice":           `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"kind":"present",`, 1) + `]}`,
		"path twice":           `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"path":"/home/alice/`+marker+`2",`, 1) + `]}`,
		"an escaped twin":      `{"version":1,"vers\u0069on":1,"entries":[]}`,
		"VERSION":              `{"VERSION":1,"entries":[]}`,
		"Entries":              `{"version":1,"Entries":[]}`,
		"an entry's Kind":      `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `"kind"`, `"Kind"`, 1) + `]}`,
		"an entry's SHA256":    `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `"sha256"`, `"SHA256"`, 1) + `]}`,
		"unknown entry field":  `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"`+marker+`":1,`, 1) + `]}`,
		"an object in a field": `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"origin":{"`+marker+`":1},`, 1) + `]}`,
		"trailing garbage":     valid + marker,
		// A leftover is the entry's path and a temporary suffix, with the
		// hash of what the agent made there; nothing else is removed at
		// start.
		"a leftover elsewhere":    `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover":"`+jsonPath(filepath.Join(filepath.Dir(abs), "other.1a2b3c4d.tmp"))+`","leftover_sha256":"`+hash+`",`, 1) + `]}`,
		"a leftover not .tmp":     `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover":"`+jsonPath(abs+".1a2b3c4d")+`","leftover_sha256":"`+hash+`",`, 1) + `]}`,
		"a leftover in upper hex": `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover":"`+jsonPath(abs+".1A2B3C4D.tmp")+`","leftover_sha256":"`+hash+`",`, 1) + `]}`,
		"a leftover without hash": `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover":"`+jsonPath(abs+".1a2b3c4d.tmp")+`",`, 1) + `]}`,
		"a hash without leftover": `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover_sha256":"`+hash+`",`, 1) + `]}`,
		"a bad leftover hash":     `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindCreated), `{`, `{"leftover":"`+jsonPath(abs+".1a2b3c4d.tmp")+`","leftover_sha256":"`+marker+`",`, 1) + `]}`,
		"a leftover of a present": `{"version":1,"entries":[` + strings.Replace(entryJSON(abs, hash, KindPresent), `{`, `{"leftover":"`+jsonPath(abs+".1a2b3c4d.tmp")+`","leftover_sha256":"`+hash+`",`, 1) + `]}`,
		"trailing array":          valid + `[]`,
		"trailing brace":          valid + `}`,
		"two manifests":           valid + valid,
		"an array at the top":     `[` + valid + `]`,
		"a string at the top":     `"` + marker + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseManifest([]byte(data), platform)
			if err == nil {
				t.Fatal("parsed")
			}
			if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "alice") {
				t.Fatalf("the error repeats the content: %v", err)
			}
		})
	}
}

// jsonPath is p as a JSON string's content.
func jsonPath(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }

func TestEncodeManifestRoundTrips(t *testing.T) {
	platform := PlatformOf(runtime.GOOS)
	p := "/home/alice/notes.txt"
	if platform == "windows" {
		p = `C:\Users\alice\notes.txt`
	}
	in := []Entry{
		{Path: p, SHA256: decoyhash.Of([]byte("x")), Created: time.Date(2026, 12, 12, 1, 2, 3, 4, time.UTC), Origin: "breadcrumb:bc_1", Kind: KindPresent},
		{Path: p + "2", SHA256: decoyhash.Of([]byte("y")), Created: time.Date(2026, 12, 12, 1, 2, 3, 4, time.UTC), Origin: "deployment:d1", Kind: KindCreated, Leftover: p + "2.0a1b2c3d.tmp", LeftoverSHA256: decoyhash.Of([]byte("z"))},
	}
	data, err := encodeManifest(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := parseManifest(data, platform)
	if err != nil || len(out) != 2 || out[0] != in[0] || out[1] != in[1] {
		t.Fatalf("%+v %v", out, err)
	}
	empty, _ := encodeManifest(nil)
	if !bytes.Equal(empty, []byte(`{"version":1,"entries":[]}`)) {
		t.Fatalf("%s", empty)
	}
}

// The manifest is read through the key store: a link, a hard link or a file
// over the limit at its name is unreadable, and left alone.
func TestAManifestThatIsALinkIsUnreadable(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(t *testing.T, f *fixture, mp string)
	}{
		{"symlink", func(t *testing.T, f *fixture, mp string) {
			target := filepath.Join(f.tmp, "elsewhere.json")
			os.WriteFile(target, []byte(`{"version":1,"entries":[]}`), 0o600)
			symlinkOrSkip(t, target, mp)
		}},
		{"hard link", func(t *testing.T, f *fixture, mp string) {
			target := filepath.Join(f.tmp, "elsewhere.json")
			os.WriteFile(target, []byte(`{"version":1,"entries":[]}`), 0o600)
			if runtime.GOOS == "windows" {
				t.Skip("the key store does not count hard links on Windows")
			}
			if err := os.Link(target, mp); err != nil {
				t.Skipf("no hard links: %v", err)
			}
		}},
		{"over the limit", func(t *testing.T, f *fixture, mp string) {
			os.WriteFile(mp, bytes.Repeat([]byte(" "), MaxManifestBytes+1), 0o600)
		}},
		{"a directory", func(t *testing.T, f *fixture, mp string) {
			os.Mkdir(mp, 0o700)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			mp := filepath.Join(f.keys, ManifestName)
			c.make(t, f, mp)
			before, _ := os.Lstat(mp)
			w := f.open()
			if st := w.Status(); st.State != "unreadable" {
				t.Fatalf("status %+v", st)
			}
			_, err := w.Create(f.path("x"), []byte("x"), "deployment:t1")
			refusal(t, err, "manifest_unreadable")
			after, _ := os.Lstat(mp)
			if !os.SameFile(before, after) || before.Size() != after.Size() {
				t.Fatal("the manifest was replaced")
			}
		})
	}
}

// FuzzParseManifest: whatever the file holds, the parser returns, and a
// manifest it accepts is one it writes back the same way.
func FuzzParseManifest(f *testing.F) {
	platform := PlatformOf(runtime.GOOS)
	abs := "/home/alice/notes.txt"
	if platform == "windows" {
		abs = `C:\Users\alice\notes.txt`
	}
	hash := decoyhash.Of([]byte("x"))
	e := entryJSON(abs, hash, KindCreated)
	valid := `{"version":1,"entries":[` + e + `]}`
	for _, seed := range []string{
		valid,
		`{"version":1,"entries":[]}`,
		valid[:len(valid)/2],
		`{"version":1,"entries":[` + strings.Repeat(e+",", 300) + e + `]}`,
		`{"version":1,"entries":[` + e + `],"entries":[]}`,
		`{"version":1,"entries":[` + strings.Replace(e, `{`, `{"kind":"present",`, 1) + `]}`,
		`{"VERSION":1,"entries":[]}`,
		`{"version":"1","entries":{}}`,
		`{"version":1,"entries":[{"path":1,"sha256":[],"created":true,"origin":null,"kind":{}}]}`,
		valid + `{}`,
		strings.Replace(valid, "notes", "a&b<c>", 1),
	} {
		f.Add([]byte(seed))
	}
	// The largest manifest the writer can make (its paths are unix ones).
	if worst, err := encodeManifest(worstEntries(MaxEntries)); err == nil {
		f.Add(worst)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseManifest(data, platform)
		if err != nil {
			return
		}
		again, err := encodeManifest(entries)
		if err != nil {
			t.Fatalf("an accepted manifest does not encode: %v", err)
		}
		back, err := parseManifest(again, platform)
		if err != nil || len(back) != len(entries) {
			t.Fatalf("an accepted manifest does not read back: %v", err)
		}
		for i := range back {
			if !back[i].Created.Equal(entries[i].Created) {
				t.Fatalf("entry %d: the time changed", i+1)
			}
			back[i].Created, entries[i].Created = time.Time{}, time.Time{}
			if back[i] != entries[i] {
				t.Fatalf("entry %d changed: %+v, %+v", i+1, back[i], entries[i])
			}
		}
	})
}

// worstEntries is n entries as long as the manifest allows when encoded:
// a 400-code-point path of characters outside the BMP (four bytes each,
// the most any character the rule lets through takes in JSON), each with
// a leftover beside it, an origin of 200 quotes (two bytes each once
// escaped) and the longest time encoding/json writes.
func worstEntries(n int) []Entry {
	created := time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.FixedZone("", -(23*3600+59*60)))
	hash := decoyhash.Of([]byte("x"))
	out := make([]Entry, n)
	for i := range out {
		p := "/" + fmt.Sprintf("%03d", i%1000) + strings.Repeat("\U0001D49C", MaxPathChars-4)
		out[i] = Entry{Path: p, SHA256: hash, Created: created, Origin: strings.Repeat(`"`, maxOrigin), Kind: KindCreated,
			Leftover: p + ".0123abcd.tmp", LeftoverSHA256: hash}
	}
	return out
}

// MaxEntries of the longest entries fit, with a fifth of the cap to
// spare, and read back.
func TestTheManifestHoldsMaxEntriesOfTheLongestEntriesWithRoomToSpare(t *testing.T) {
	entries := worstEntries(MaxEntries)
	for _, e := range entries[:1] {
		if n, err := CheckPath("unix", e.Path); err != nil || n != e.Path {
			t.Fatalf("premise: the path is not one the rule takes: %v", err)
		}
	}
	data, err := encodeManifest(entries)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d entries: %d bytes, the cap %d", MaxEntries, len(data), MaxManifestBytes)
	if len(data) > MaxManifestBytes*4/5 {
		t.Fatalf("%d bytes for %d entries: less than a fifth of the %d-byte cap to spare", len(data), MaxEntries, MaxManifestBytes)
	}
	got, err := parseManifest(data, "unix")
	if err != nil || len(got) != MaxEntries {
		t.Fatalf("read back %d entries: %v", len(got), err)
	}
}

// & < > are written as they are, not as six-byte \u escapes.
func TestTheManifestIsWrittenWithoutHTMLEscaping(t *testing.T) {
	e := worstEntries(1)[0]
	e.Path, e.Leftover, e.Origin = "/home/a&b<c>", "", "deployment:a&b"
	e.LeftoverSHA256 = ""
	data, err := encodeManifest([]Entry{e})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("/home/a&b<c>")) || bytes.Contains(data, []byte("\\u0026")) {
		t.Fatalf("escaped: %s", data)
	}
	if _, err := parseManifest(data, "unix"); err != nil {
		t.Fatal(err)
	}
}

// A manifest that would not fit is a typed refusal, manifest_full.
func TestAManifestThatWouldNotFitIsManifestFull(t *testing.T) {
	n := 2 * MaxManifestBytes / len(mustEncode(t, worstEntries(1)))
	_, err := encodeManifest(worstEntries(n))
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "manifest_full" {
		t.Fatalf("%d entries: %v (%T); want manifest_full", n, err, err)
	}
}

func mustEncode(t *testing.T, entries []Entry) []byte {
	t.Helper()
	data, err := encodeManifest(entries)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
