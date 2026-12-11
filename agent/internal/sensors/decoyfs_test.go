// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"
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
			"artifact_of": "tok",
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
	if files[1].Name != "doc.docx" || files[1].ArtifactOf != "tok" || !bytes.Equal(files[1].Data, []byte{1, 2, 3}) {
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
		"not an object",
	))
	var names []string
	for _, f := range fs.Files() {
		names = append(names, f.Name)
	}
	want := []string{strings.Repeat("n", maxDecoyName), "inline.txt"}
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
	other := parse("agent-b", textEntry("a.txt", "x"))
	for i := range first {
		if !first[i].Modified.Equal(again[i].Modified) {
			t.Errorf("%s: %v then %v", first[i].Name, first[i].Modified, again[i].Modified)
		}
		m := first[i].Modified
		if m.After(base) || m.Before(base.AddDate(0, 0, -299)) || m.Truncate(24*time.Hour) != m {
			t.Errorf("%s: %v is not a whole day in the 300 days up to %v", first[i].Name, m, base)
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
	)
	if want := time.Date(2024, 2, 3, 2, 5, 6, 0, time.UTC); !given[0].Modified.Equal(want) {
		t.Errorf("set.txt: %v, want %v", given[0].Modified, want)
	}
	if given[1].Modified.After(base) {
		t.Errorf("bad.txt: %v is after %v", given[1].Modified, base)
	}
}

func TestValidDecoyName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", "a\\b", "c:x", "a*", "a?", `a"b`, "a<b", "a>b", "a|b",
		" a", "a ", "a.", "é.txt", "a\x00b", "a\x7fb", strings.Repeat("n", 65)} {
		if validDecoyName(name) {
			t.Errorf("validDecoyName(%q) = true", name)
		}
	}
	for _, name := range []string{"Q3 forecast (final).docx", "a", ".profile", "a..b", strings.Repeat("n", 64)} {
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
