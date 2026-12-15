// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The one table both rule implementations are held to: packages/shared/src/host-path.test.ts reads it too.
type sharedTable struct {
	Deny    map[string]DenyList `json:"deny"`
	Folds   map[string]string   `json:"folds"`
	Vectors []struct {
		Platform   string `json:"platform"`
		Path       string `json:"path"`
		OK         bool   `json:"ok"`
		Reason     string `json:"reason"`
		Normalized string `json:"normalized"`
	} `json:"vectors"`
}

func readSharedTable(t *testing.T) sharedTable {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "shared", "test-vectors", "host-paths.json"))
	if err != nil {
		t.Fatalf("the shared vectors must be present: %v", err)
	}
	var table sharedTable
	if err := json.Unmarshal(b, &table); err != nil {
		t.Fatalf("decoding the shared vectors: %v", err)
	}
	return table
}

func TestCheckPathAgreesWithTheSharedVectors(t *testing.T) {
	table := readSharedTable(t)
	if len(table.Vectors) < 200 {
		t.Fatalf("only %d vectors", len(table.Vectors))
	}
	for _, v := range table.Vectors {
		label := v.Platform + " " + strconv.QuoteToASCII(v.Path)
		got, err := CheckPath(v.Platform, v.Path)
		if (err == nil) != v.OK {
			t.Errorf("%s: ok = %v, want %v (err %v)", label, err == nil, v.OK, err)
			continue
		}
		if err != nil {
			var r *Refusal
			if !errors.As(err, &r) {
				t.Errorf("%s: error %T is not a *Refusal", label, err)
				continue
			}
			if r.Reason != v.Reason {
				t.Errorf("%s: reason %q, want %q (%s)", label, r.Reason, v.Reason, r.Detail)
			}
			continue
		}
		if v.Normalized != "" && got != v.Normalized {
			t.Errorf("%s: normalised %q, want %q", label, got, v.Normalized)
		}
	}
}

func TestDenyListsAreTheSharedTable(t *testing.T) {
	table := readSharedTable(t)
	if !reflect.DeepEqual(Deny, table.Deny) {
		t.Fatalf("Deny differs from the shared table:\n got %#v\nwant %#v", Deny, table.Deny)
	}
}

func TestFoldsAreTheSharedTable(t *testing.T) {
	table := readSharedTable(t)
	if !reflect.DeepEqual(Folds, table.Folds) {
		t.Fatalf("Folds differs from the shared table:\n got %#v\nwant %#v", Folds, table.Folds)
	}
	for from, to := range table.Folds {
		if got := fold(from); got != to {
			t.Errorf("fold(%q) = %q, want %q", from, got, to)
		}
	}
	if got := fold("ABCXYZ\u00e9"); got != "abcxyz\u00e9" {
		t.Errorf("fold kept %q", got)
	}
}

// Every rune whose case mapping or simple case folding (Go's own Unicode
// tables) reaches an ASCII letter is in Folds. TypeScript checks the same
// against its runtime's tables, NFC and the full upper-case mappings
// included.
func TestFoldsCoverGoCaseMappings(t *testing.T) {
	ascii := func(r rune) bool { return r < utf8.RuneSelf }
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		mapped := []rune{unicode.ToLower(r), unicode.ToUpper(r)}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			mapped = append(mapped, f)
		}
		for _, m := range mapped {
			if ascii(m) {
				if want := string(unicode.ToLower(m)); Folds[string(r)] != want {
					t.Errorf("U+%04X reaches %q; Folds has %q", r, want, Folds[string(r)])
				}
			}
		}
	}
}

func TestCheckPathCountsRunesNotBytes(t *testing.T) {
	head := "/home/a/"
	fill := func(n int) string { return head + strings.Repeat("\U0001F600", n-len(head)) }
	if _, err := CheckPath("unix", fill(MaxPathChars)); err != nil {
		t.Fatalf("400 characters: %v", err)
	}
	_, err := CheckPath("unix", fill(MaxPathChars+1))
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "too_long" {
		t.Fatalf("401 characters: %v, want too_long", err)
	}
}

func TestCheckPathRefusesInvalidUTF8(t *testing.T) {
	// JSON cannot carry these bytes, so they are tested here; TypeScript's analogue is the lone surrogate vector.
	for _, p := range []string{"/home/alice/x\xffy", "/home/alice/\xc0\xaf", "/home/alice/\xed\xa0\x80"} {
		for _, platform := range []string{"unix", "darwin"} {
			_, err := CheckPath(platform, p)
			var r *Refusal
			if !errors.As(err, &r) || r.Reason != "bad_character" {
				t.Errorf("%s %q: %v, want bad_character", platform, p, err)
			}
		}
	}
	_, err := CheckPath("windows", "C:\\Users\\alice\\x\xff")
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "bad_character" {
		t.Errorf("windows: %v, want bad_character", err)
	}
}

func TestRefusalNamesNoAttackerText(t *testing.T) {
	for _, c := range [][2]string{
		{"unix", "/home/alice/\u202eEVIL\n"},
		{"windows", "C:\\Users\\EVIL:x"},
		{"windows", "C:\\Users\\EVIL~1"},
		{"unix", "/etc/EVIL"},
		{"unix", "/home/EVIL\xff"},
	} {
		_, err := CheckPath(c[0], c[1])
		if err == nil || strings.Contains(err.Error(), "EVIL") {
			t.Errorf("%s %q: %v", c[0], c[1], err)
		}
	}
}

func TestRefusalError(t *testing.T) {
	r := &Refusal{Reason: "denied", Detail: "under /etc"}
	if r.Error() != "path refused (denied): under /etc" {
		t.Fatalf("%q", r.Error())
	}
}

func TestCheckPathRefusesAnUnknownPlatform(t *testing.T) {
	_, err := CheckPath("plan9", "/x")
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "denied" {
		t.Fatalf("%v", err)
	}
}

func TestPlatformOf(t *testing.T) {
	for goos, want := range map[string]string{"windows": "windows", "darwin": "darwin", "linux": "unix", "freebsd": "unix", "openbsd": "unix", "netbsd": "unix"} {
		if got := PlatformOf(goos); got != want {
			t.Errorf("PlatformOf(%q) = %q, want %q", goos, got, want)
		}
	}
}
