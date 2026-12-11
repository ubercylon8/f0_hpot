// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// Every per-sensor value an SMB client can see (the server GUID, the
// volume's serial, size, free space and creation time, the file ids) is
// derived from 32 random bytes kept in the agent's key store, with
// HMAC-SHA-256 and a label per value. So the values are stable across
// restarts, differ between sensors, and none can be computed from another
// or from anything a client or the source of this repository shows.

const smbSeedSize = 32

var (
	// smbFallbackKeys holds the seed of a sensor whose key store cannot
	// give or keep it, so the sensor runs on one seed for the process.
	smbFallbackKeys = keystore.Memory()
	// smbFallbackLogged records the names whose fallback has been logged.
	smbFallbackLogged sync.Map
)

// errSMBStore marks a key store failure.
var errSMBStore = errors.New("key store")

// smbSensorSetup is what an SMB sensor serves with: its identity, whose
// GUID comes from the seed kept in ks under smb-<port>.seed, and its
// share, which keeps the seed for the other values.
func smbSensorSetup(cfg map[string]interface{}, ks KeyStore) (Identity, smbConfig) {
	id := Resolve(cfg, "smb")
	smb := parseSMBConfig(cfg)
	smb.seed = smbLoadSeed(ks, sensorKeyName("smb", intVal(cfg, "port", 445), "seed"))
	id.GUID = smbServerGUID(smb.seed)
	return id, smb
}

// smbLoadSeed returns the seed kept in ks under name; the first call makes
// it. A stored value of another size is replaced by a new seed. When ks
// cannot give or keep the seed, it is kept in memory for this process
// instead (the one just made, if one was), and that is logged once.
func smbLoadSeed(ks KeyStore, name string) [smbSeedSize]byte {
	if ks != KeyStore(smbFallbackKeys) {
		seed, made, err := smbSeedFrom(ks, name)
		if err == nil {
			return seed
		}
		if _, logged := smbFallbackLogged.LoadOrStore(name, true); !logged {
			log.Printf("[smb] %s: %v; the seed is kept in memory until the agent restarts", name, err)
		}
		if made != nil {
			_, _, _ = smbFallbackKeys.LoadOrCreate(name, func() ([]byte, error) { return made, nil })
		}
	}
	seed, _, err := smbSeedFrom(smbFallbackKeys, name)
	if err != nil {
		// A memory store keeps whatever it is given; this is not reached.
		panic(fmt.Sprintf("[smb] %s: %v", name, err))
	}
	return seed
}

// smbSeedFrom loads the seed under name, making and storing it when there
// is none or the stored one has another size. A store failure is an
// errSMBStore, with the seed made for it, if any.
func smbSeedFrom(ks KeyStore, name string) (seed [smbSeedSize]byte, made []byte, err error) {
	fresh := func() ([]byte, error) {
		made = make([]byte, smbSeedSize)
		_, err := rand.Read(made)
		return made, err
	}
	raw, _, err := ks.LoadOrCreate(name, fresh)
	if err != nil {
		return seed, made, fmt.Errorf("%w: %v", errSMBStore, err)
	}
	if len(raw) != smbSeedSize {
		if raw, err = fresh(); err != nil {
			return seed, nil, err
		}
		if err := ks.Replace(name, raw); err != nil {
			return seed, made, fmt.Errorf("%w: it holds no usable seed and cannot be replaced: %v", errSMBStore, err)
		}
		log.Printf("[smb] %s held no usable seed; it now holds a new one", name)
	}
	copy(seed[:], raw)
	return seed, nil, nil
}

// smbDerive is the seed's value for label.
func smbDerive(seed [smbSeedSize]byte, label string) []byte {
	mac := hmac.New(sha256.New, seed[:])
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// smbServerGUID is the sensor's ServerGuid: a random (version 4) GUID, as
// a Windows server makes one, in its wire byte order.
func smbServerGUID(seed [smbSeedSize]byte) [16]byte {
	var g [16]byte
	copy(g[:], smbDerive(seed, "server guid"))
	g[7] = g[7]&0x0f | 0x40 // the version, in Data3's high byte
	g[8] = g[8]&0x3f | 0x80 // the variant
	return g
}

// smbVolumeLabels are labels a file server's data volume carries: Disk
// Management's default, and what administrators name one. A label of
// three characters or more: smbclient's volume command fails on a shorter
// answer than 24 bytes, which an unlabelled volume gives.
var smbVolumeLabels = []string{"New Volume", "Data", "DATA", "Shares", "Files", "Storage", "FileShare", "Volume1", "Data1", "UserData"}

// smbVolume is the disk the share's files live on.
type smbVolume struct {
	label       string
	serial      uint32
	total, free uint64 // in 4 KiB clusters
	created     time.Time
}

const smbGiBUnits = 1 << 30 / smbAllocationQuantum

// smbVolumeOf is the seed's volume: 100 GiB to 1 TiB, not a round number
// of them, 16 to 70 per cent free (less up to one per cent of that), formatted 400 days to four years before
// the decoy epoch (so before every file dated from it) and never after
// now, with a serial of its own.
func smbVolumeOf(seed [smbSeedSize]byte) smbVolume {
	size := smbDerive(seed, "volume size")
	gib := 100 + uint64(binary.LittleEndian.Uint16(size[0:2]))%924
	total := gib*smbGiBUnits + uint64(binary.LittleEndian.Uint32(size[2:6]))%smbGiBUnits
	percent := 16 + uint64(size[6])%55
	free := total * percent / 100
	free -= uint64(binary.LittleEndian.Uint32(size[7:11])) % (free / 100)

	age := smbDerive(seed, "volume created")
	days := 400 + int(binary.LittleEndian.Uint16(age[0:2]))%1061
	secs := time.Duration(binary.LittleEndian.Uint32(age[2:6])%86400) * time.Second
	from := currentDecoyEpoch()
	if now := time.Now().UTC(); from.After(now) {
		from = now
	}
	labels := smbDerive(seed, "volume label")
	return smbVolume{
		label:   smbVolumeLabels[binary.LittleEndian.Uint32(labels)%uint32(len(smbVolumeLabels))],
		serial:  binary.LittleEndian.Uint32(smbDerive(seed, "volume serial")),
		total:   total,
		free:    free,
		created: from.AddDate(0, 0, -days).Add(-secs).Truncate(time.Second),
	}
}

// smbRootReference is the NTFS file reference of a volume's root
// directory (record 5, sequence 5): the parent of the share's folder.
const smbRootReference = 0x0005000000000005

// decoyIndex is the 64-bit file id of name ("" the share's folder, ".."
// its parent, the volume's root) as NTFS gives one: a sequence number in
// the high 16 bits over a file record number, both from the seed.
func decoyIndex(seed [smbSeedSize]byte, name string) uint64 {
	if name == ".." {
		return smbRootReference
	}
	d := smbDerive(seed, "file id\x00"+name)
	record := 0x9000 + uint64(binary.LittleEndian.Uint32(d[0:4]))%0x2F0000
	sequence := 1 + uint64(d[4])%16
	return sequence<<48 | record
}
