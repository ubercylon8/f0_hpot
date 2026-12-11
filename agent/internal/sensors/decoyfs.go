// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// The decoy file model: the few read-only files an SMB share and the SSH
// shell serve, read from a sensor's config["files"]. The bounds are those of
// DECOY_FILE_LIMITS in packages/shared/src/agent.ts.
const (
	maxDecoyFiles    = 16
	maxDecoyInline   = 8 << 10
	maxDecoyArtifact = 256 << 10
	maxDecoyName     = 64
	// maxTokenID and tokenIDAlphabet are TOKEN_ID_MAX_LENGTH and
	// TOKEN_ID_ALPHABET in packages/shared/src/token.ts: artifact_of is a
	// token id.
	maxTokenID      = 64
	tokenIDAlphabet = "23456789abcdefghjkmnpqrstuvwxyz"
	// A modified time is taken in these years (UTC) only, as
	// decoyFileSchema takes it.
	minDecoyYear = 1980
	maxDecoyYear = 2099
)

// fixedDecoyEpoch is the decoy epoch until SetDecoyEpoch sets one. main
// sets each agent's own, so the fixed one is for tests.
var fixedDecoyEpoch = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

var (
	decoyEpochMu sync.Mutex
	decoyEpoch   = fixedDecoyEpoch
)

// SetDecoyEpoch sets the newest time a file without a configured one is
// given: the files are dated in the 300 days up to it. A fixed epoch would
// be the same for every deployment, so main sets the time the agent was
// first set up (LoadDecoyEpoch). Call it before StartAll; the zero time
// restores the fixed epoch.
func SetDecoyEpoch(t time.Time) {
	if t.IsZero() {
		t = fixedDecoyEpoch
	}
	decoyEpochMu.Lock()
	defer decoyEpochMu.Unlock()
	decoyEpoch = t.UTC()
}

func currentDecoyEpoch() time.Time {
	decoyEpochMu.Lock()
	defer decoyEpochMu.Unlock()
	return decoyEpoch
}

// fixedDecoySeed is the decoy seed until SetDecoySeed sets one. main sets
// each agent's own, so the fixed one is for tests.
var fixedDecoySeed = sha256.Sum256([]byte("decoy files: the fixed seed of tests"))

var decoySeed = fixedDecoySeed

// SetDecoySeed sets the seed the default file times are derived from. A
// fixed seed would date the files alike on every deployment, and the agent
// id is shown in the console, logs and API, so main sets the random seed
// kept in the key store (LoadDecoySeed). Call it before StartAll; the zero
// seed restores the fixed one.
func SetDecoySeed(seed [32]byte) {
	if seed == ([32]byte{}) {
		seed = fixedDecoySeed
	}
	decoyEpochMu.Lock()
	defer decoyEpochMu.Unlock()
	decoySeed = seed
}

func currentDecoySeed() [32]byte {
	decoyEpochMu.Lock()
	defer decoyEpochMu.Unlock()
	return decoySeed
}

// A DecoyFile is one file as an intruder sees it. Its size is len(Data).
type DecoyFile struct {
	Name       string
	Data       []byte
	Modified   time.Time
	ArtifactOf string // the token whose file this is, or ""
}

// DecoyFS is a sensor's decoy files. It is immutable once ParseDecoyFiles
// returns it and safe for concurrent readers. A nil *DecoyFS holds no
// files. The Data of a file it returns is shared and must not be modified.
type DecoyFS struct {
	files  []DecoyFile
	byName map[string]int // asciiLower(name) → index in files
}

// ParseDecoyFiles reads cfg["files"], a list of entries each a map with a
// valid name and exactly one of text (a string of at most 8 KiB) or data
// (standard base64 of at most 256 KiB), an optional RFC 3339 modified time,
// and with data only, an optional artifact_of token id and an optional
// sha256 (64 lowercase hex characters) that the bytes must hash to. An
// entry that breaks a rule, repeats a name (ignoring ASCII case) or comes
// after the sixteenth is dropped and logged; the rest stand. It never fails
// and never returns nil.
func ParseDecoyFiles(cfg map[string]interface{}) *DecoyFS {
	fs := &DecoyFS{byName: map[string]int{}}
	entries, _ := cfg["files"].([]interface{})
	for i, entry := range entries {
		if i == maxDecoyFiles {
			// One line for the lot: the list can be as long as the
			// config's request limit allows.
			log.Printf("[decoyfs] entry %d dropped: more than %d files (with the %d after it)",
				i+1, maxDecoyFiles, len(entries)-i-1)
			break
		}
		file, err := parseDecoyFile(entry)
		if err == nil {
			if _, dup := fs.byName[asciiLower(file.Name)]; dup {
				err = fmt.Errorf("the name %q is taken, ignoring case", file.Name)
			}
		}
		if err != nil {
			log.Printf("[decoyfs] entry %d dropped: %v", i+1, err)
			continue
		}
		fs.byName[asciiLower(file.Name)] = len(fs.files)
		fs.files = append(fs.files, file)
	}
	return fs
}

func parseDecoyFile(entry interface{}) (DecoyFile, error) {
	m, ok := entry.(map[string]interface{})
	if !ok {
		return DecoyFile{}, fmt.Errorf("not an object")
	}
	name, _ := m["name"].(string)
	if !validDecoyName(name) {
		return DecoyFile{}, fmt.Errorf("not a valid file name")
	}
	file := DecoyFile{Name: name}

	text, hasText := m["text"]
	data, hasData := m["data"]
	_, hasRef := m["artifact_of"]
	sum, hasSum := m["sha256"]
	switch {
	case hasText && (hasRef || hasSum):
		// The API never sends it: text names no token and has no hash.
		return DecoyFile{}, fmt.Errorf("text with artifact_of or sha256")
	case hasSum && !hasData:
		return DecoyFile{}, fmt.Errorf("sha256 without data")
	case hasText == hasData:
		return DecoyFile{}, fmt.Errorf("wants exactly one of text and data")
	case hasText:
		s, ok := text.(string)
		if !ok || len(s) > maxDecoyInline {
			return DecoyFile{}, fmt.Errorf("text is not a string of at most %d bytes", maxDecoyInline)
		}
		file.Data = []byte(s)
	default:
		s, ok := data.(string)
		// Checked before decoding, so an oversized value is not decoded.
		if !ok || len(s) > base64.StdEncoding.EncodedLen(maxDecoyArtifact) {
			return DecoyFile{}, fmt.Errorf("data is not base64 of at most %d bytes", maxDecoyArtifact)
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) > maxDecoyArtifact {
			return DecoyFile{}, fmt.Errorf("data is not base64 of at most %d bytes", maxDecoyArtifact)
		}
		if hasSum {
			// Checked here, where the sensor takes the bytes, as well as
			// where they were received: a file is never served with bytes
			// that are not the ones the console named.
			want, ok := sum.(string)
			if !ok || !validSHA256(want) {
				return DecoyFile{}, fmt.Errorf("sha256 is not 64 lowercase hex characters")
			}
			got := sha256.Sum256(b)
			if hex.EncodeToString(got[:]) != want {
				return DecoyFile{}, fmt.Errorf("data does not hash to its sha256")
			}
		}
		file.Data = b
	}

	if ref, present := m["artifact_of"]; present {
		s, ok := ref.(string)
		if !ok || !validTokenID(s) {
			return DecoyFile{}, fmt.Errorf("artifact_of is not a token id")
		}
		file.ArtifactOf = s
	}

	if s, ok := m["modified"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil && decoyYear(t) {
			file.Modified = t.UTC()
		}
	}
	if file.Modified.IsZero() {
		file.Modified = defaultDecoyModified(name)
	}
	return file, nil
}

// decoyYear reports whether t falls in the years a modified time may name.
func decoyYear(t time.Time) bool {
	y := t.UTC().Year()
	return y >= minDecoyYear && y <= maxDecoyYear
}

// defaultDecoyModified is a time in the 300 days up to the decoy epoch,
// never after it, chosen by the decoy seed and the name: a whole number of
// days back (fewer than 300, the first four bytes of the seed's HMAC of the
// name) and a number of seconds less than a day further (the next four),
// so files do not share a time of day. It is stable across restarts,
// differs between files and between agents, and is never the current time.
func defaultDecoyModified(name string) time.Time {
	seed := currentDecoySeed()
	mac := hmac.New(sha256.New, seed[:])
	mac.Write([]byte("modified\x00" + name))
	sum := mac.Sum(nil)
	days := binary.BigEndian.Uint32(sum[0:4]) % 300
	secs := binary.BigEndian.Uint32(sum[4:8]) % 86400
	return currentDecoyEpoch().AddDate(0, 0, -int(days)).Add(-time.Duration(secs) * time.Second)
}

// validSHA256 is the rule of decoySha256Schema: 64 lowercase hex
// characters.
func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// validTokenID is the rule of tokenIdSchema.
func validTokenID(id string) bool {
	if len(id) == 0 || len(id) > maxTokenID {
		return false
	}
	for i := 0; i < len(id); i++ {
		if strings.IndexByte(tokenIDAlphabet, id[i]) < 0 {
			return false
		}
	}
	return true
}

// windowsDevices are the names Windows opens as a device whatever the
// extension; a share or a shell that listed one would show what no real
// Windows file system holds.
var windowsDevices = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// validDecoyName is the rule of decoyFileNameSchema: 1 to 64 printable ASCII
// characters, none of \ / : * ? " < > |, no leading or trailing space, no
// trailing dot (which also refuses "." and "..") and not a Windows device
// name: the part before the first dot, trailing spaces dropped, in any
// case.
func validDecoyName(name string) bool {
	if len(name) == 0 || len(name) > maxDecoyName {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c > 0x7e || strings.IndexByte(`\/:*?"<>|`, c) >= 0 {
			return false
		}
	}
	if name[0] == ' ' || name[len(name)-1] == ' ' || name[len(name)-1] == '.' {
		return false
	}
	stem, _, _ := strings.Cut(name, ".")
	return !windowsDevices[asciiLower(strings.TrimRight(stem, " "))]
}

// asciiLower lowercases A-Z only. strings.ToLower would fold some non-ASCII
// runes onto ASCII letters (U+212A, the Kelvin sign, onto "k").
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Files returns the files in configuration order.
func (f *DecoyFS) Files() []DecoyFile {
	if f == nil || len(f.files) == 0 {
		return nil
	}
	return append([]DecoyFile(nil), f.files...)
}

// Lookup finds a file by name, ignoring ASCII case.
func (f *DecoyFS) Lookup(name string) (DecoyFile, bool) {
	if f == nil || len(name) > maxDecoyName {
		return DecoyFile{}, false
	}
	i, ok := f.byName[asciiLower(name)]
	if !ok {
		return DecoyFile{}, false
	}
	return f.files[i], true
}

// Len is the number of files.
func (f *DecoyFS) Len() int {
	if f == nil {
		return 0
	}
	return len(f.files)
}
