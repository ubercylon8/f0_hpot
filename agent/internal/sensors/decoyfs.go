// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"strings"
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
	// maxDecoyRef bounds artifact_of, the id of the token a file belongs to.
	maxDecoyRef = 64
)

// decoyEpoch is the newest time a file without a configured one is given.
var decoyEpoch = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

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
// (standard base64 of at most 256 KiB), an optional artifact_of string and
// an optional RFC 3339 modified time. An entry that breaks a rule, repeats a
// name (ignoring ASCII case) or comes after the sixteenth is dropped and
// logged; the rest stand. It never fails and never returns nil.
func ParseDecoyFiles(cfg map[string]interface{}) *DecoyFS {
	fs := &DecoyFS{byName: map[string]int{}}
	entries, _ := cfg["files"].([]interface{})
	agentID, _ := cfg["agent_id"].(string)
	for i, entry := range entries {
		if i == maxDecoyFiles {
			// One line for the lot: the list can be as long as the
			// config's request limit allows.
			log.Printf("[decoyfs] entry %d dropped: more than %d files (with the %d after it)",
				i+1, maxDecoyFiles, len(entries)-i-1)
			break
		}
		file, err := parseDecoyFile(entry, agentID)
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

func parseDecoyFile(entry interface{}, agentID string) (DecoyFile, error) {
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
	switch {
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
		file.Data = b
	}

	if ref, present := m["artifact_of"]; present {
		s, ok := ref.(string)
		if !ok || len(s) > maxDecoyRef {
			return DecoyFile{}, fmt.Errorf("artifact_of is not a string of at most %d bytes", maxDecoyRef)
		}
		file.ArtifactOf = s
	}

	if s, ok := m["modified"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			file.Modified = t.UTC()
		}
	}
	if file.Modified.IsZero() {
		file.Modified = defaultDecoyModified(agentID, name)
	}
	return file, nil
}

// defaultDecoyModified is a whole day in the 300 up to decoyEpoch, chosen
// by the agent and the name: stable across restarts, different between
// files and between agents, and never the current time.
func defaultDecoyModified(agentID, name string) time.Time {
	sum := sha256.Sum256([]byte(agentID + "\x00" + name))
	days := binary.BigEndian.Uint32(sum[:4]) % 300
	return decoyEpoch.AddDate(0, 0, -int(days))
}

// validDecoyName is the rule of decoyFileNameSchema: 1 to 64 printable ASCII
// characters, none of \ / : * ? " < > |, no leading or trailing space and no
// trailing dot (which also refuses "." and "..").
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
	return name[0] != ' ' && name[len(name)-1] != ' ' && name[len(name)-1] != '.'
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
