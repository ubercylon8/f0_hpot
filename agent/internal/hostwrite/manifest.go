// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
)

const (
	// ManifestName is the manifest's name in the key store (<state dir>/keys,
	// beside the host keys).
	ManifestName = "host-writes.json"
	// MaxEntries is the most files the manifest records. At the cap a new
	// file is refused; nothing is ever evicted.
	MaxEntries = 256
	// MaxManifestBytes is the key store's limit for the manifest
	// (keystore.OpenSized), and the reader's. The longest entry the
	// manifest can hold is about 3,850 bytes once encoded (without HTML
	// escaping): a path of 400 code points at four bytes each (a character
	// outside the BMP; the rule refuses every character JSON writes in six),
	// its leftover beside it, an origin of 200 quotes (two bytes each),
	// the hashes and the longest time. MaxEntries of them are 986,393 bytes
	// (TestTheManifestHoldsMaxEntriesOfTheLongestEntriesWithRoomToSpare):
	// 1.5 MiB leaves over a third to spare.
	MaxManifestBytes = 3 << 19
)

const (
	// KindCreated is a file the agent wrote.
	KindCreated = "created"
	// KindPresent is a file found at the path with exactly the bytes asked
	// for: the agent never wrote it, and never overwrites or removes it.
	KindPresent = "present"
)

// maxOrigin bounds an entry's origin, in bytes.
const maxOrigin = 200

// Entry is one file in the manifest.
type Entry struct {
	Path    string    `json:"path"`
	SHA256  string    `json:"sha256"` // decoyhash form: 64 lowercase hex
	Created time.Time `json:"created"`
	Origin  string    `json:"origin"` // "deployment:<id>", "sensor:planted_credential", "breadcrumb:<id>"
	Kind    string    `json:"kind"`   // "created": the agent wrote it; "present": found with identical bytes, never written by the agent
	// Leftover is a file the agent is about to make beside Path, recorded
	// before it is made: a replacement's temporary file or a removal's
	// aside, always Path + ".<8 hex>.tmp". LeftoverSHA256 is the hash of
	// what the agent puts there. A crash can leave it: the next start
	// removes it if it still holds exactly those bytes, and leaves it in
	// place otherwise.
	Leftover       string `json:"leftover,omitempty"`
	LeftoverSHA256 string `json:"leftover_sha256,omitempty"`
}

type manifest struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// validOrigin: non-empty, at most maxOrigin bytes of UTF-8 without control
// characters.
func validOrigin(s string) bool {
	if s == "" || len(s) > maxOrigin || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || badRune(r) {
			return false
		}
	}
	return true
}

// parseManifest reads the manifest. An error names what is wrong by
// position and field, never by the file's content: it goes to the log and
// to the console.
func parseManifest(data []byte, platform string) ([]Entry, error) {
	if len(data) > MaxManifestBytes {
		return nil, fmt.Errorf("%d bytes, over the %d-byte limit", len(data), MaxManifestBytes)
	}
	if err := strictFields(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m manifest
	if err := dec.Decode(&m); err != nil {
		return nil, describeJSONError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("not JSON: something follows the value")
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("version %d, not 1", m.Version)
	}
	if m.Entries == nil {
		return nil, errors.New("no entries list")
	}
	if len(m.Entries) > MaxEntries {
		return nil, fmt.Errorf("%d entries, more than %d", len(m.Entries), MaxEntries)
	}
	seen := make(map[string]int, len(m.Entries))
	for i, e := range m.Entries {
		n := i + 1
		// A path the rule denies is read (the deny lists grow between
		// releases): the writer sets the entry aside. Any other refusal of
		// a recorded path is a corrupt manifest.
		normalized, err := normalForm(platform, e.Path)
		if err != nil {
			var r *Refusal
			if errors.As(err, &r) {
				return nil, fmt.Errorf("entry %d: the path is not valid (%s)", n, r.Reason)
			}
			return nil, fmt.Errorf("entry %d: the path is not valid", n)
		}
		if normalized != e.Path {
			return nil, fmt.Errorf("entry %d: the path is not in its normal form", n)
		}
		if !decoyhash.Valid(e.SHA256) {
			return nil, fmt.Errorf("entry %d: the hash is not 64 lowercase hex characters", n)
		}
		if e.Kind != KindCreated && e.Kind != KindPresent {
			return nil, fmt.Errorf("entry %d: the kind is neither %q nor %q", n, KindCreated, KindPresent)
		}
		if !validOrigin(e.Origin) {
			return nil, fmt.Errorf("entry %d: the origin is not valid", n)
		}
		if e.Created.IsZero() {
			return nil, fmt.Errorf("entry %d: no creation time", n)
		}
		if (e.Leftover != "" || e.LeftoverSHA256 != "") && (e.Kind != KindCreated || !leftoverOf(e.Path, e.Leftover) || !decoyhash.Valid(e.LeftoverSHA256)) {
			return nil, fmt.Errorf("entry %d: the leftover is not a temporary file of the entry's own, with its hash", n)
		}
		if first, dup := seen[e.Path]; dup {
			return nil, fmt.Errorf("entries %d and %d name the same path", first, n)
		}
		seen[e.Path] = n
	}
	return m.Entries, nil
}

// leftoverOf says whether leftover is a temporary name the agent gives a
// file beside path: path + "." + 8 lowercase hex digits + ".tmp".
func leftoverOf(path, leftover string) bool {
	suffix, ok := strings.CutPrefix(leftover, path+".")
	if !ok || len(suffix) != 12 || !strings.HasSuffix(suffix, ".tmp") {
		return false
	}
	for _, c := range suffix[:8] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// The fields a manifest and an entry may have, exactly as they are spelt:
// from the json tags, so a field added to Entry is allowed with it.
var (
	manifestFields = jsonFields(manifest{})
	entryFields    = jsonFields(Entry{})
)

func jsonFields(v any) map[string]bool {
	t := reflect.TypeOf(v)
	fields := make(map[string]bool, t.NumField())
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		fields[name] = true
	}
	return fields
}

// strictFields reads data token by token before it is decoded, and refuses
// what encoding/json lets through: a field named twice in one object (it
// keeps the last), a field in another case than its own (it matches case
// loosely), a field that is not the manifest's at any level, and anything
// after the value. A manifest that could be read two ways is not read.
func strictFields(data []byte) error {
	type frame struct {
		object  bool
		allowed map[string]bool // an object's fields; nil: none
		seen    map[string]bool
		wantKey bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame
	done := false // the top-level value is complete
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) && done {
			return nil
		}
		if err != nil {
			return describeJSONError(err)
		}
		if done {
			return errors.New("not JSON: something follows the value")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
			} else {
				key, _ := tok.(string)
				if !top.allowed[key] {
					return fmt.Errorf("a field that is not part of the manifest, or not in its own case (byte %d)", dec.InputOffset())
				}
				if top.seen[key] {
					return fmt.Errorf("a field named twice in one object (byte %d)", dec.InputOffset())
				}
				top.seen[key] = true
				top.wantKey = false
				continue
			}
		} else {
			switch tok {
			case json.Delim('{'):
				var allowed map[string]bool
				switch {
				case len(stack) == 0:
					allowed = manifestFields
				case len(stack) == 2 && !top.object && stack[0].object:
					allowed = entryFields // an object in the top object's array
				}
				stack = append(stack, &frame{object: true, allowed: allowed, seen: map[string]bool{}, wantKey: true})
				continue
			case json.Delim('['):
				stack = append(stack, &frame{})
				continue
			case json.Delim(']'):
				stack = stack[:len(stack)-1]
			}
		}
		// A value is complete: a scalar, or an object or array just closed.
		if len(stack) == 0 {
			done = true
		} else if parent := stack[len(stack)-1]; parent.object {
			parent.wantKey = true
		}
	}
}

// describeJSONError says what kind of JSON error err is and where, without
// the bytes it found there.
func describeJSONError(err error) error {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("not JSON: the file ends before the value does (truncated?)")
	case errors.As(err, &syntax):
		return fmt.Errorf("not JSON: a syntax error at byte %d", syntax.Offset)
	case errors.As(err, &typ):
		return fmt.Errorf("a value of the wrong type at %q (byte %d)", typ.Field, typ.Offset)
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return errors.New("a field that is not part of the manifest")
	default:
		return errors.New("not a manifest")
	}
}

// encodeManifest is the manifest's bytes. entries is never written as null.
func encodeManifest(entries []Entry) ([]byte, error) {
	if entries == nil {
		entries = []Entry{}
	}
	// Without HTML escaping: & < > would take six bytes each.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(manifest{Version: 1, Entries: entries}); err != nil {
		return nil, err
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(data) > MaxManifestBytes {
		return nil, &Refusal{Reason: "manifest_full", Detail: fmt.Sprintf("the record of the files this agent wrote would be %d bytes, over its %d-byte limit; retire or delete some", len(data), MaxManifestBytes)}
	}
	return data, nil
}
