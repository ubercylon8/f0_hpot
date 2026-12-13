// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// Package spool keeps triggers on disk until the console has them. A sensor
// hands an incident to Put, which writes one file and returns; Run sends the
// files oldest first, deleting each only once the console has answered for
// it. A host cut off from the console therefore keeps its evidence.
//
// The files hold attacker-supplied data (captured usernames, request
// details) in clear. A captured credential's value (the fields Open and
// Memory are given: sensors.CapturedFields) never reaches the disk: the
// file says only its name and length, and the value is held in memory
// under the event id and sent with the event (held.go). After a restart
// the event is sent with that entry marked lost. Names read back from the
// directory are untrusted: only regular files whose names match the exact
// pattern are touched, symlinks are never followed, and no path is built
// from content.
package spool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
)

const (
	MaxFiles     = 10000
	MaxBytes     = 20 << 20
	MaxAge       = 7 * 24 * time.Hour
	memQueueSize = 256

	// maxEventBytes refuses one event that could take the spool by itself.
	maxEventBytes = 64 << 10
	// maxFileBytes is the largest spool file read back: a file of an
	// earlier release rewritten at Open may be a few bytes over what Put
	// writes (an entry in `captured` for the value it no longer holds).
	maxFileBytes = maxEventBytes + 1<<10
	// maxOverflowTokens bounds overflow.json; further tokens are counted
	// together under overflowOther.
	maxOverflowTokens = 1000
	overflowOther     = "*"
	overflowName      = "overflow.json"
	maxOverflowBytes  = 1 << 20

	pruneEvery         = time.Hour
	overflowFlushEvery = time.Second
	failLogEvery       = time.Minute
	backoffMin         = time.Second
	backoffMax         = 60 * time.Second
)

// namePattern is <unix nanos, 19 digits>-<8 hex>.json; lexical order is
// time order.
var namePattern = regexp.MustCompile(`^[0-9]{19}-[0-9a-f]{8}\.json$`)

// Sender delivers one incident. The error is for "no answer"; a
// ReportResult without Done means "try again later".
type Sender func(api.Incident) (api.ReportResult, error)

// Option configures a Spool; the options exist for tests.
type Option func(*Spool)

// WithLimits replaces MaxFiles and MaxBytes.
func WithLimits(files int, bytes int64) Option {
	return func(s *Spool) { s.maxFiles, s.maxBytes = files, bytes }
}

// WithClock replaces time.Now for file names, ages and throttles.
func WithClock(now func() time.Time) Option { return func(s *Spool) { s.now = now } }

// WithBackoff replaces the retry delay; attempt counts from 0.
func WithBackoff(f func(attempt int) time.Duration) Option {
	return func(s *Spool) { s.backoff = f }
}

// WithHeldLimits replaces MaxHeldEntries and MaxHeldBytes.
func WithHeldLimits(entries, bytes int) Option {
	return func(s *Spool) { s.held.maxEntries, s.held.maxBytes = entries, bytes }
}

// overflowRecord counts the events dropped for one token.
type overflowRecord struct {
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Spool is a directory of pending incidents plus the in-memory fallback
// used when the directory cannot be written.
type Spool struct {
	dir      string
	maxFiles int
	maxBytes int64
	now      func() time.Time
	backoff  func(attempt int) time.Duration

	wake chan struct{}
	mem  chan api.Incident // stripped events: their values are in held

	heldFields []string
	held       *heldValues

	mu            sync.Mutex
	files         int   // spool files on disk, plus writes in progress
	bytes         int64 // their total size
	overflow      map[string]*overflowRecord
	overflowDirty bool
	overflowSaved time.Time
	lastFailLog   time.Time
	lastHeldLog   time.Time

	// persistMu orders overflow.json writes so an older snapshot never
	// lands after a newer one.
	persistMu sync.Mutex
}

// Open prepares dir (created 0700), removes leftover temp files and files
// older than MaxAge, rewrites the files of an earlier release that still
// hold a value of a held field, counts what remains and loads
// overflow.json. held names the `detail` fields whose values are kept off
// the disk (sensors.CapturedFields).
func Open(dir string, held []string, opts ...Option) (*Spool, error) {
	if dir == "" {
		return nil, errors.New("spool: empty directory name")
	}
	s := newSpool(dir, held, opts)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("spool: %s is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		if filepath.Ext(name) == ".tmp" {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	files, bytes, dropped := s.scan()
	if dropped > 0 {
		log.Printf("spool: dropped %d trigger(s) older than %s", dropped, MaxAge)
	}
	s.files, s.bytes = files, bytes
	s.rewriteEarlierFiles()
	s.loadOverflow()
	return s, nil
}

// Memory returns a spool with no directory: every trigger takes the
// 256-slot memory queue (overflow counted and summarised as usual) and is
// lost if the process exits. It is the last resort when no directory can
// be opened, so the agent keeps reporting rather than stopping. held is
// as for Open.
func Memory(held []string, opts ...Option) *Spool { return newSpool("", held, opts) }

func newSpool(dir string, held []string, opts []Option) *Spool {
	s := &Spool{
		dir:        dir,
		maxFiles:   MaxFiles,
		maxBytes:   MaxBytes,
		now:        time.Now,
		backoff:    defaultBackoff,
		wake:       make(chan struct{}, 1),
		mem:        make(chan api.Incident, memQueueSize),
		overflow:   map[string]*overflowRecord{},
		heldFields: append([]string(nil), held...),
		held:       newHeldValues(MaxHeldEntries, MaxHeldBytes),
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

var errNoDir = errors.New("no spool directory")

// scan lists the spool, removing files older than MaxAge, and returns the
// count and size of the rest.
func (s *Spool) scan() (files int, bytes int64, dropped int) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		log.Printf("spool: list %s: %v", s.dir, err)
		return 0, 0, 0
	}
	now := s.now()
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !namePattern.MatchString(name) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if s.tooOld(name, now) {
			if err := os.Remove(filepath.Join(s.dir, name)); err == nil {
				dropped++
				continue
			}
		}
		files++
		bytes += info.Size()
	}
	return files, bytes, dropped
}

// tooOld reads the age from the name. A timestamp that does not parse
// (19 digits past the int64 range) cannot have come from Put: drop it.
func (s *Spool) tooOld(name string, now time.Time) bool {
	nanos, err := strconv.ParseInt(name[:19], 10, 64)
	if err != nil {
		return true
	}
	return now.Sub(time.Unix(0, nanos)) > MaxAge
}

// Len is the number of triggers on disk waiting to be sent.
func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.files
}

// Put spools one incident and wakes the sender. It sets EventID when empty,
// so every retry of this trigger carries the same id. The held fields'
// values leave the event before it is written or queued, and are held
// under that id (marked lost at once when the held values are full). It
// never touches the network and never waits for the sender.
func (s *Spool) Put(inc api.Incident) {
	if inc.EventID == "" {
		inc.EventID = api.NewEventID()
	}
	held := s.holdCaptured(&inc)
	drop := func() {
		if held {
			s.held.forget(inc.EventID)
		}
		s.recordOverflow(inc.TokenID)
	}
	data, err := json.Marshal(inc)
	if err != nil {
		log.Printf("spool: cannot encode trigger for token %q: %v", inc.TokenID, err)
		drop()
		return
	}
	if len(data) > maxEventBytes {
		log.Printf("spool: trigger for token %q is %d bytes, over the %d-byte limit; dropped", inc.TokenID, len(data), maxEventBytes)
		drop()
		return
	}
	size := int64(len(data))

	s.mu.Lock()
	if s.files+1 > s.maxFiles || s.bytes+size > s.maxBytes {
		s.mu.Unlock()
		drop()
		return
	}
	// Reserve the space before writing so concurrent Puts cannot overshoot.
	s.files++
	s.bytes += size
	s.mu.Unlock()

	if err := s.write(data); err != nil {
		s.mu.Lock()
		s.files--
		s.bytes -= size
		if s.now().Sub(s.lastFailLog) >= failLogEvery {
			s.lastFailLog = s.now()
			log.Printf("spool: cannot write to %q, holding triggers in memory until it can: %v", s.dir, err)
		}
		s.mu.Unlock()
		select {
		case s.mem <- inc:
		default:
			drop()
			return
		}
	}
	s.signal()
}

// holdCaptured takes the held fields' values out of inc's event and holds
// them under its id. It reports whether anything is held; when the held
// values are full, the entries are marked lost and the limit is logged at
// most once a minute.
func (s *Spool) holdCaptured(inc *api.Incident) bool {
	if len(s.heldFields) == 0 {
		return false
	}
	event, ok := eventObject(inc.Event)
	if !ok {
		return false
	}
	out, values := strip(event, s.heldFields)
	if values == nil {
		return false
	}
	inc.Event = out
	if s.held.hold(inc.EventID, values) {
		return true
	}
	markLost(out)
	s.logHeldFull()
	return false
}

func (s *Spool) logHeldFull() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().Sub(s.lastHeldLog) < failLogEvery {
		return
	}
	s.lastHeldLog = s.now()
	log.Printf("spool: captured values held in memory are at their limit (%d triggers, %d bytes); a trigger's captured value is sent without it, marked lost",
		s.held.maxEntries, s.held.maxBytes)
}

// rewriteEarlierFiles rewrites, in place, each spool file whose event still
// has a held field in its detail (a release before held values wrote it):
// the value leaves the file and is held, as Put would have done. The new
// file is written as write does (a temp file holding no value, synced,
// renamed over the old one), so a crash midway leaves either the old file
// or the new one, never a second copy of the value and never no event. A
// file whose value cannot be held (the held values are full, or it has no
// event id) or that cannot be rewritten is left as it was, its value on
// disk, and sent as it is: the upgrade never destroys a value. The number
// left for each reason is logged once.
func (s *Spool) rewriteEarlierFiles() {
	if len(s.heldFields) == 0 {
		return
	}
	left, full := 0, 0
	var firstErr error
	for _, name := range s.listPending(nil) {
		data, err := readRegular(filepath.Join(s.dir, name), maxFileBytes)
		if err != nil {
			continue // Run discards or skips it, as before
		}
		var rec stored
		if json.Unmarshal(data, &rec) != nil || rec.Event == nil {
			continue
		}
		event, ok := decodeObject(rec.Event)
		if !ok {
			continue
		}
		out, values := strip(event, s.heldFields)
		if values == nil {
			continue
		}
		if rec.EventID == "" || !s.held.hold(rec.EventID, values) {
			full++
			continue
		}
		if rec.Event, err = json.Marshal(out); err == nil {
			var rewritten []byte
			if rewritten, err = json.Marshal(rec); err == nil {
				if err = s.writeAtomic(name, "put-*.tmp", rewritten); err == nil {
					s.bytes += int64(len(rewritten) - len(data))
					continue
				}
			}
		}
		s.held.forget(rec.EventID)
		left++
		if firstErr == nil {
			firstErr = err
		}
	}
	if full > 0 {
		log.Printf("spool: %d trigger(s) written by an earlier release keep their captured value on disk and are sent with it: it cannot be held in memory (at most %d triggers, %d bytes, each with an event id)",
			full, s.held.maxEntries, s.held.maxBytes)
	}
	if left > 0 {
		log.Printf("spool: %d trigger(s) written by an earlier release still hold a captured value on disk and are sent as they are: %v", left, firstErr)
	}
}

func (s *Spool) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// write stores data under a new name: temp file, sync, rename, then a
// best-effort sync of the directory so the rename itself survives a crash.
func (s *Spool) write(data []byte) error {
	if s.dir == "" {
		return errNoDir
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	nanos := s.now().UnixNano()
	if nanos < 0 {
		nanos = 0
	}
	name := fmt.Sprintf("%019d-%s.json", nanos, hex.EncodeToString(suffix[:]))
	return s.writeAtomic(name, "put-*.tmp", data)
}

func (s *Spool) writeAtomic(name, tmpPattern string, data []byte) error {
	f, err := os.CreateTemp(s.dir, tmpPattern) // created 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return err
	}
	ok = true
	s.syncDir()
	return nil
}

func (s *Spool) syncDir() {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// --- overflow accounting ---

func (s *Spool) recordOverflow(token string) {
	s.mu.Lock()
	now := s.now()
	key := token
	if key == "" {
		key = overflowOther
	}
	rec, ok := s.overflow[key]
	if !ok && key != overflowOther && s.realOverflowTokens() >= maxOverflowTokens {
		key = overflowOther
		rec, ok = s.overflow[key]
	}
	if !ok {
		rec = &overflowRecord{First: now}
		s.overflow[key] = rec
	}
	rec.Count++
	rec.Last = now
	s.overflowDirty = true
	due := now.Sub(s.overflowSaved) >= overflowFlushEvery
	s.mu.Unlock()
	if due {
		s.persistOverflow()
	}
}

// realOverflowTokens counts entries other than the catch-all. Caller holds mu.
func (s *Spool) realOverflowTokens() int {
	n := len(s.overflow)
	if _, ok := s.overflow[overflowOther]; ok {
		n--
	}
	return n
}

// persistOverflow writes the current counts to overflow.json, or removes
// the file when there are none.
func (s *Spool) persistOverflow() {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	snap := make(map[string]overflowRecord, len(s.overflow))
	for k, v := range s.overflow {
		snap[k] = *v
	}
	s.overflowDirty = false
	s.overflowSaved = s.now()
	s.mu.Unlock()

	if s.dir == "" {
		return // memory-only: the counts live in s.overflow alone
	}
	path := filepath.Join(s.dir, overflowName)
	if len(snap) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("spool: remove %s: %v", overflowName, err)
		}
		return
	}
	data, err := json.Marshal(snap)
	if err == nil {
		err = s.writeAtomic(overflowName, "overflow-*.tmp", data)
	}
	if err != nil {
		s.mu.Lock()
		s.overflowDirty = true
		if s.now().Sub(s.lastFailLog) >= failLogEvery {
			s.lastFailLog = s.now()
			log.Printf("spool: cannot save %s: %v", overflowName, err)
		}
		s.mu.Unlock()
	}
}

func (s *Spool) flushOverflowIfDue() {
	s.mu.Lock()
	due := s.overflowDirty && s.now().Sub(s.overflowSaved) >= overflowFlushEvery
	s.mu.Unlock()
	if due {
		s.persistOverflow()
	}
}

func (s *Spool) loadOverflow() {
	data, err := readRegular(filepath.Join(s.dir, overflowName), maxOverflowBytes)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("spool: ignoring %s: %v", overflowName, err)
		}
		return
	}
	var saved map[string]overflowRecord
	if err := json.Unmarshal(data, &saved); err != nil {
		log.Printf("spool: ignoring %s: %v", overflowName, err)
		return
	}
	keys := make([]string, 0, len(saved))
	for k := range saved {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rec := saved[k]
		if rec.Count <= 0 {
			continue
		}
		key := k
		if key == "" || (key != overflowOther && s.realOverflowTokens() >= maxOverflowTokens) {
			key = overflowOther
		}
		if have, ok := s.overflow[key]; ok {
			have.Count += rec.Count
			if rec.First.Before(have.First) {
				have.First = rec.First
			}
			if rec.Last.After(have.Last) {
				have.Last = rec.Last
			}
			continue
		}
		r := rec
		s.overflow[key] = &r
	}
}

// overflowIncident is the summary reported for one token's dropped events.
func overflowIncident(tokenID string, rec overflowRecord) api.Incident {
	return api.Incident{EventID: api.NewEventID(), TokenID: tokenID, Severity: "high", Event: map[string]interface{}{
		"kind": "agent", "tokenHint": tokenID, "timestamp": rec.Last.Format(time.RFC3339), "sourceIp": "",
		"detail": map[string]interface{}{"sensor": "agent", "event": "spool_overflow",
			"dropped": rec.Count, "first": rec.First.Format(time.RFC3339), "last": rec.Last.Format(time.RFC3339)},
	}}
}

// --- reading the directory back ---

// errTooLarge marks a file that is bigger than anything Put writes.
var errTooLarge = errors.New("file too large")

// readRegular reads a regular file of at most limit bytes without following
// a symlink: the file opened must be the one Lstat saw.
func readRegular(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("%s changed while being opened", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

// stored is a spool file's content. Event stays raw so the bytes posted
// are the bytes Put wrote.
type stored struct {
	TokenID  string          `json:"tokenId"`
	Severity string          `json:"severity"`
	EventID  string          `json:"eventId"`
	Event    json.RawMessage `json:"event"`
}

func (st stored) incident() api.Incident {
	inc := api.Incident{TokenID: st.TokenID, Severity: st.Severity, EventID: st.EventID}
	if st.Event != nil {
		inc.Event = st.Event
	}
	return inc
}

// listPending returns spool file names, oldest first, minus those in skip.
func (s *Spool) listPending(skip map[string]struct{}) []string {
	if s.dir == "" {
		return nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		log.Printf("spool: list %s: %v", s.dir, err)
		return nil
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !namePattern.MatchString(name) {
			continue
		}
		if _, skipped := skip[name]; skipped {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// remove deletes a spool file and reports whether it is gone.
func (s *Spool) remove(name string, size int64) bool {
	_, gone := s.removeFile(name, size)
	return gone
}

// removeFile deletes a spool file. Only the call that actually deleted it
// takes it off the counts, so Prune beside Run (or two Prunes) cannot
// count one file twice; a file already gone is reported gone, not deleted.
func (s *Spool) removeFile(name string, size int64) (deleted, gone bool) {
	err := os.Remove(filepath.Join(s.dir, name))
	switch {
	case err == nil:
		s.forget(size)
		return true, true
	case errors.Is(err, fs.ErrNotExist):
		return false, true
	default:
		log.Printf("spool: remove %s: %v", name, err)
		return false, false
	}
}

func (s *Spool) forget(size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files--
	s.bytes -= size
	if s.files < 0 {
		s.files = 0
	}
	if s.bytes < 0 {
		s.bytes = 0
	}
}

// --- the sender ---

// runState is the sender's memory, kept across a recovered panic.
type runState struct {
	attempt    int
	queue      []string            // spool files to send, oldest first
	skip       map[string]struct{} // unreadable files, retried after the next prune
	warned     map[string]struct{} // unreadable files already logged
	pendingMem *api.Incident       // taken from the memory queue, not yet Done
	summaries  []summary           // overflow reports being sent
	lastPrune  time.Time
}

type summary struct {
	token string
	rec   overflowRecord
	inc   api.Incident
}

// item is the next thing to send and what to do once it is Done.
type item struct {
	inc  api.Incident
	done func()
}

// Run sends spooled triggers until ctx is done: spool files oldest first,
// then the memory queue, then (once the spool is empty) one summary per
// token whose triggers were dropped. Each is retried until the console
// answers Done. A panic in send is logged and the loop restarts.
func (s *Spool) Run(ctx context.Context, send Sender) {
	st := &runState{
		skip:      map[string]struct{}{},
		warned:    map[string]struct{}{},
		lastPrune: s.now(),
	}
	defer s.stop(st)
	for ctx.Err() == nil {
		if s.runOnce(ctx, send, st) {
			return
		}
		if !sleep(ctx, s.retryDelay(st, api.ReportResult{})) {
			return
		}
	}
}

// runOnce is the send loop; it reports false when it ended in a panic.
func (s *Spool) runOnce(ctx context.Context, send Sender, st *runState) (stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("spool: sender panicked, restarting: %v\n%s", r, debug.Stack())
			stopped = false
		}
	}()
	for ctx.Err() == nil {
		if s.now().Sub(st.lastPrune) >= pruneEvery {
			s.prune(st)
		}
		s.flushOverflowIfDue()
		next, ok := s.next(st)
		if !ok {
			s.idle(ctx, st)
			continue
		}
		res, err := send(next.inc)
		if err == nil && res.Done {
			next.done()
			st.attempt = 0
			continue
		}
		delay := s.retryDelay(st, res)
		if err != nil {
			log.Printf("spool: send failed, retrying in %s (%d queued): %v", delay.Round(time.Millisecond), s.Len(), err)
		} else {
			log.Printf("spool: console answered %d, retrying in %s (%d queued)", res.Status, delay.Round(time.Millisecond), s.Len())
		}
		if !sleep(ctx, delay) {
			break
		}
	}
	return true
}

// retryDelay is RetryAfter when the console set one, else the backoff.
func (s *Spool) retryDelay(st *runState, res api.ReportResult) time.Duration {
	d := s.backoff(st.attempt)
	st.attempt++
	if res.RetryAfter > 0 {
		d = res.RetryAfter
	}
	return d
}

func defaultBackoff(attempt int) time.Duration {
	d := backoffMax
	if attempt < 6 { // 1s << 6 is past the cap
		d = min(backoffMin<<attempt, backoffMax)
	}
	jitter := 0.8 + 0.4*mathrand.Float64()
	return time.Duration(float64(d) * jitter)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// idle waits for a Put, the next prune, a due overflow flush, or ctx.
func (s *Spool) idle(ctx context.Context, st *runState) {
	wait := pruneEvery - s.now().Sub(st.lastPrune)
	s.mu.Lock()
	if s.overflowDirty {
		wait = min(wait, overflowFlushEvery)
	}
	s.mu.Unlock()
	if wait <= 0 {
		wait = time.Millisecond
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-s.wake:
	case <-t.C:
	}
}

// next picks what to send: spool files, then the memory queue, then
// overflow summaries.
func (s *Spool) next(st *runState) (item, bool) {
	if it, ok := s.nextFile(st); ok {
		return it, true
	}
	if st.pendingMem == nil {
		select {
		case inc := <-s.mem:
			st.pendingMem = &inc
		default:
		}
	}
	if st.pendingMem != nil {
		inc := *st.pendingMem
		return item{inc: s.restoredMemory(inc), done: func() {
			s.held.forget(inc.EventID)
			st.pendingMem = nil
		}}, true
	}
	return s.nextSummary(st)
}

func (s *Spool) nextFile(st *runState) (item, bool) {
	for {
		if len(st.queue) == 0 {
			st.queue = s.listPending(st.skip)
			if len(st.queue) == 0 {
				return item{}, false
			}
		}
		name := st.queue[0]
		data, err := readRegular(filepath.Join(s.dir, name), maxFileBytes)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			st.queue = st.queue[1:]
			continue
		case errors.Is(err, errTooLarge):
			log.Printf("spool: discarding %s: larger than %d bytes", name, maxFileBytes)
			size := int64(-1)
			if fi, err := os.Lstat(filepath.Join(s.dir, name)); err == nil {
				size = fi.Size()
			}
			s.finishFile(st, name, size, "")
			continue
		case err != nil:
			if _, logged := st.warned[name]; !logged {
				st.warned[name] = struct{}{}
				log.Printf("spool: skipping unreadable %s: %v", name, err)
			}
			st.skip[name] = struct{}{}
			st.queue = st.queue[1:]
			continue
		}
		size := int64(len(data))
		// A file that does not decode as a whole may still name its event
		// (a field of the wrong type): its held values are forgotten too.
		var rec stored
		decodeErr := json.Unmarshal(data, &rec)
		if s.tooOld(name, s.now()) {
			if s.finishFile(st, name, size, rec.EventID) {
				log.Printf("spool: dropped 1 trigger older than %s", MaxAge)
			}
			continue
		}
		if decodeErr != nil {
			log.Printf("spool: discarding %s: not valid JSON: %v", name, decodeErr)
			s.finishFile(st, name, size, rec.EventID)
			continue
		}
		return item{inc: s.restoredFile(rec), done: func() { s.finishFile(st, name, size, rec.EventID) }}, true
	}
}

// restoredFile is a spool file's incident as it is sent: an event that
// lists captured entries gets their held values back (restore); any other
// keeps the bytes Put wrote.
func (s *Spool) restoredFile(rec stored) api.Incident {
	inc := rec.incident()
	event, ok := decodeObject(rec.Event)
	if !ok {
		return inc
	}
	if _, has := event[capturedKey]; !has {
		return inc
	}
	values, _ := s.held.take(rec.EventID)
	inc.Event = restore(event, values, s.heldFields)
	return inc
}

// restoredMemory is a memory-queued incident as it is sent (restore).
func (s *Spool) restoredMemory(inc api.Incident) api.Incident {
	event, ok := inc.Event.(map[string]interface{})
	if !ok {
		return inc
	}
	values, _ := s.held.take(inc.EventID)
	inc.Event = restore(event, values, s.heldFields)
	return inc
}

// finishFile takes the head of the queue off the spool and forgets the
// values held for its event (id, when known). A file that cannot be
// deleted is skipped until the next prune rather than picked up again at
// once: re-sending or re-reading it in a tight loop helps nothing. A size
// below zero means it is unknown, so the file is only skipped.
func (s *Spool) finishFile(st *runState, name string, size int64, id string) bool {
	s.held.forget(id)
	st.queue = st.queue[1:]
	if size >= 0 && s.remove(name, size) {
		return true
	}
	st.skip[name] = struct{}{}
	return false
}

func (s *Spool) nextSummary(st *runState) (item, bool) {
	if len(st.summaries) == 0 {
		s.mu.Lock()
		tokens := make([]string, 0, len(s.overflow))
		for k := range s.overflow {
			if k != overflowOther {
				tokens = append(tokens, k)
			}
		}
		sort.Strings(tokens)
		for _, k := range tokens {
			rec := *s.overflow[k]
			st.summaries = append(st.summaries, summary{token: k, rec: rec, inc: overflowIncident(k, rec)})
		}
		_, other := s.overflow[overflowOther]
		s.mu.Unlock()
		if len(st.summaries) == 0 {
			if other {
				s.finishOverflow()
			}
			return item{}, false
		}
	}
	sm := st.summaries[0]
	return item{inc: sm.inc, done: func() {
		st.summaries = st.summaries[1:]
		s.mu.Lock()
		if rec, ok := s.overflow[sm.token]; ok {
			if rec.Count > sm.rec.Count {
				// More were dropped while this summary was in flight; they
				// are reported next time, from the last one counted here.
				rec.Count -= sm.rec.Count
				rec.First = sm.rec.Last
			} else {
				delete(s.overflow, sm.token)
			}
		}
		s.overflowDirty = true
		s.mu.Unlock()
		if len(st.summaries) == 0 {
			s.finishOverflow()
		}
	}}, true
}

// finishOverflow runs once every summary is Done. The catch-all bucket
// cannot be reported (the API needs a real token id), so it is logged and
// cleared, and overflow.json is rewritten or removed.
func (s *Spool) finishOverflow() {
	s.mu.Lock()
	if rec, ok := s.overflow[overflowOther]; ok {
		log.Printf("spool: %d event(s) for tokens beyond the first %d were dropped between %s and %s; not reportable per token",
			rec.Count, maxOverflowTokens, rec.First.Format(time.RFC3339), rec.Last.Format(time.RFC3339))
		delete(s.overflow, overflowOther)
	}
	s.mu.Unlock()
	s.persistOverflow()
}

// Prune deletes spool files older than MaxAge, keeps the counts in step,
// forgets the values held for their events, and returns how many it
// deleted. Run calls it hourly; call it yourself
// while Run is stopped (a retired agent) so captured data still ages out.
// It is safe alongside Put, Run and another Prune.
func (s *Spool) Prune() int {
	dropped := 0
	now := s.now()
	for _, name := range s.listPending(nil) {
		if !s.tooOld(name, now) {
			continue
		}
		fi, err := os.Lstat(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		id := s.fileEventID(name)
		if deleted, _ := s.removeFile(name, fi.Size()); deleted {
			s.held.forget(id)
			dropped++
		}
	}
	if dropped > 0 {
		log.Printf("spool: dropped %d trigger(s) older than %s", dropped, MaxAge)
	}
	return dropped
}

// fileEventID is the event id a spool file names, or "" when it cannot be
// read.
func (s *Spool) fileEventID(name string) string {
	data, err := readRegular(filepath.Join(s.dir, name), maxFileBytes)
	if err != nil {
		return ""
	}
	var rec struct {
		EventID string `json:"eventId"`
	}
	_ = json.Unmarshal(data, &rec)
	return rec.EventID
}

// prune is Run's hourly pass: Prune, then let skipped files be retried.
func (s *Spool) prune(st *runState) {
	st.lastPrune = s.now()
	s.Prune()
	present := map[string]struct{}{}
	for _, name := range s.listPending(nil) {
		present[name] = struct{}{}
	}
	for name := range st.warned {
		if _, ok := present[name]; !ok {
			delete(st.warned, name)
		}
	}
	st.skip = map[string]struct{}{}
	st.queue = nil
}

// stop saves the overflow counts and reports what the memory queue loses.
func (s *Spool) stop(st *runState) {
	s.mu.Lock()
	dirty := s.overflowDirty
	s.mu.Unlock()
	if dirty {
		s.persistOverflow()
	}
	lost := len(s.mem)
	if st.pendingMem != nil {
		lost++
	}
	if lost > 0 {
		log.Printf("spool: stopping with %d trigger(s) held only in memory; they are lost", lost)
	}
}
