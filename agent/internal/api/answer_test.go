// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// readAnswerAll is how a heartbeat answer was read before readAnswer: the
// reference its bytes and its errors must match.
func readAnswerAll(body io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(body, limit+1))
}

// failingReader gives data, then fails with err.
type failingReader struct {
	data []byte
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// trickleReader gives at most n bytes a read.
type trickleReader struct {
	r io.Reader
	n int
}

func (t *trickleReader) Read(p []byte) (int, error) { return t.r.Read(p[:min(len(p), t.n)]) }

// readAnswer reads what io.ReadAll over the limited body read, byte for
// byte and error for error, whatever length the answer declared: the
// limit itself, one byte over, trailing bytes, a body cut short or failing
// partway, a length declared too small or too large.
func TestReadAnswerReadsWhatReadAllRead(t *testing.T) {
	const limit = 200 << 10
	ramp := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('a' + i%26)
		}
		return b
	}
	broken := errors.New("connection reset")
	for _, n := range []int{0, 1, 511, 512, 513, answerChunk - 1, answerChunk, answerChunk + 1, 3*answerChunk + 7, limit - 1, limit, limit + 1, limit + answerChunk} {
		data := ramp(n)
		declared := []int64{-1, 0, int64(n), int64(n) - 1, int64(n) + 1, limit, limit + 1}
		for _, d := range declared {
			for _, fail := range []bool{false, true} {
				for _, trickle := range []int{1 << 30, 100} {
					mk := func() io.Reader {
						var r io.Reader = bytes.NewReader(data)
						if fail {
							r = &failingReader{data: data, err: broken}
						}
						return &trickleReader{r: r, n: trickle}
					}
					want, wantErr := readAnswerAll(mk(), limit)
					got, gotErr := readAnswer(mk(), d, limit)
					name := fmt.Sprintf("%d bytes, declared %d, failing %v, trickle %d", n, d, fail, trickle)
					if !errors.Is(gotErr, wantErr) || (gotErr == nil) != (wantErr == nil) {
						t.Fatalf("%s: err %v; want %v", name, gotErr, wantErr)
					}
					if wantErr == nil && !bytes.Equal(got, want) {
						t.Fatalf("%s: read %d bytes; want the %d ReadAll read", name, len(got), len(want))
					}
				}
			}
		}
	}
}

// heartbeatAnswer is a heartbeat answer of about size bytes: an SMB
// sensor with files decoy files of bytes each, and one deployment that
// brings the answer to size.
func heartbeatAnswer(t testing.TB, size, files, bytesEach int) []byte {
	t.Helper()
	var entries []interface{}
	for i := 0; i < files; i++ {
		b := make([]byte, bytesEach)
		for j := range b {
			b[j] = byte(i*31 + j*7)
		}
		entries = append(entries, tokenFile(fmt.Sprintf("q%d-figures.xlsx", i), b, true))
	}
	build := func(pad int) []byte {
		p := base64.StdEncoding.EncodeToString(make([]byte, pad))
		raw, err := json.Marshal(map[string]interface{}{
			"poll_interval_seconds": 60,
			"sensors":               smbSpec(entries...),
			"deployments":           []Deployment{{ID: "dep_1", Kind: "file", TargetDir: "/srv/share", Filename: "budget.xlsx", Payload: &p}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := build(0)
	if pad := (size - len(raw)) * 3 / 4; pad > 0 {
		raw = build(pad)
	}
	return raw
}

// answerServer answers every heartbeat with body, declaring its length
// when declare.
func answerServer(t *testing.T, body []byte, declare bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		if declare {
			w.Header().Set("content-length", strconv.Itoa(len(body)))
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An answer of exactly the limit is read and applied, declared or not;
// one byte over is refused as before; bytes after the value, or an answer
// malformed partway, are refused and nothing of them is applied.
func TestHeartbeatReadsUpToTheLimitAndNoMore(t *testing.T) {
	valid := heartbeatAnswer(t, 6<<20, 16, 256<<10)
	pad := func(n int) []byte {
		// The answer padded with whitespace to n bytes: still one value.
		return append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), n-len(valid))...)
	}
	cases := []struct {
		name    string
		body    []byte
		tooBig  bool
		decode  bool // refused as undecodable
		sensors int
	}{
		{"exactly the limit", pad(maxHeartbeatAnswer), false, false, 1},
		{"one byte over", pad(maxHeartbeatAnswer + 1), true, false, 0},
		{"trailing bytes", append(append([]byte(nil), valid...), " {}"...), false, true, 0},
		{"malformed partway", valid[:len(valid)/2], false, true, 0},
	}
	for _, c := range cases {
		for _, declare := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, declared %v", c.name, declare), func(t *testing.T) {
				captureLog(t)
				ans, err := New(answerServer(t, c.body, declare).URL, "a", "k").Heartbeat(HeartbeatReport{})
				switch {
				case c.tooBig:
					if !errors.Is(err, ErrHeartbeatTooLarge) {
						t.Fatalf("err = %v; want ErrHeartbeatTooLarge", err)
					}
				case c.decode:
					var syntax *json.SyntaxError
					if !errors.As(err, &syntax) || !strings.HasPrefix(err.Error(), "heartbeat decode: ") {
						t.Fatalf("err = %v; want a decode error", err)
					}
				default:
					if err != nil {
						t.Fatal(err)
					}
				}
				if len(ans.Sensors) != c.sensors || (c.sensors == 0 && !reflect.DeepEqual(ans, HeartbeatAnswer{})) {
					t.Fatalf("applied %+v", ans.Sensors)
				}
				if c.sensors > 0 && len(filesOf(t, ans.Sensors)) != 16 {
					t.Fatalf("%d files; want 16", len(filesOf(t, ans.Sensors)))
				}
			})
		}
	}
}

// heapPeak is the most the heap's objects grew above where they were
// while f ran, sampled every few microseconds with the collector set to
// run on almost any growth, so that what is counted is close to what was
// live.
func heapPeak(f func()) uint64 {
	defer debug.SetGCPercent(debug.SetGCPercent(1))
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	runtime.GC()
	metrics.Read(sample)
	base := sample[0].Value.Uint64()
	var peak atomic.Uint64
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		for !stop.Load() {
			metrics.Read(s)
			if v := s[0].Value.Uint64(); v > peak.Load() {
				peak.Store(v)
			}
			time.Sleep(10 * time.Microsecond)
		}
	}()
	time.Sleep(time.Millisecond)
	f()
	stop.Store(true)
	<-done
	if p := peak.Load(); p > base {
		return p - base
	}
	return 0
}

// answerBody is what a heartbeat answer is decoded into.
type answerBody struct {
	PollIntervalSeconds int          `json:"poll_interval_seconds"`
	Sensors             []SensorSpec `json:"sensors"`
	Deployments         []Deployment `json:"deployments"`
}

var heldAnswer answerBody

// allocated is the bytes f allocates (the TotalAlloc delta, which no
// collection or scheduling changes), the least of three runs: a goroutine
// a previous test left can only add to one.
func allocated(f func()) uint64 {
	best := uint64(0)
	for i := 0; i < 3; i++ {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; i == 0 || d < best {
			best = d
		}
		heldAnswer = answerBody{}
	}
	return best
}

// What reading and decoding a 6 MiB answer with 16 decoy files allocates:
// reading it, the answer's bytes and a page when it declares its length,
// at most twice them and a piece when it does not, and less than
// io.ReadAll either way; reading and decoding it, less than io.ReadAll
// and json.Unmarshal. Asserted on bytes allocated, which are the same run
// to run. The heap's live high-water (sampled with GOGC=1) is logged, not
// asserted: a sampler that is not scheduled misses it. A json.Decoder over
// the body is logged too: it holds the whole value in a buffer grown by
// doubling before it decodes any of it, so it holds about what the old
// path did (with Go 1.26.5, a little less live and more allocated).
func TestHeartbeatAnswerAllocation(t *testing.T) {
	raw := heartbeatAnswer(t, 6<<20, 16, 256<<10)
	limit := int64(maxHeartbeatAnswer)
	reads := []struct {
		name string
		read func(io.Reader) []byte
	}{
		{"readall", func(r io.Reader) []byte { b, _ := readAnswerAll(r, limit); return b }},
		{"declared", func(r io.Reader) []byte { b, _ := readAnswer(r, int64(len(raw)), limit); return b }},
		{"undeclared", func(r io.Reader) []byte { b, _ := readAnswer(r, -1, limit); return b }},
	}
	var held []byte
	readOnly := map[string]uint64{}
	decoded := map[string]uint64{}
	for _, p := range reads {
		readOnly[p.name] = allocated(func() {
			held = p.read(bytes.NewReader(raw))
			if !bytes.Equal(held, raw) {
				t.Errorf("%s: read other bytes", p.name)
			}
			held = nil
		})
		run := func() {
			var out answerBody
			if err := json.Unmarshal(p.read(bytes.NewReader(raw)), &out); err != nil {
				t.Error(err)
			}
			heldAnswer = out
		}
		decoded[p.name] = allocated(run)
		t.Logf("%-12s read %9d B, read and decode %9d B, live high-water at GOGC=1 %9d B (answer %d B)",
			p.name, readOnly[p.name], decoded[p.name], heapPeak(run), len(raw))
		heldAnswer = answerBody{}
	}
	decoder := func() {
		var out answerBody
		if err := json.NewDecoder(io.LimitReader(bytes.NewReader(raw), limit+1)).Decode(&out); err != nil {
			t.Error(err)
		}
		heldAnswer = out
	}
	t.Logf("%-12s read and decode %9d B, live high-water at GOGC=1 %9d B", "json.Decoder", allocated(decoder), heapPeak(decoder))
	heldAnswer = answerBody{}

	n := uint64(len(raw))
	if got, most := readOnly["declared"], n+1+4<<10; got > most {
		t.Errorf("declared: the read allocated %d B; want at most %d", got, most)
	}
	if got, most := readOnly["undeclared"], 2*n+answerChunk; got > most {
		t.Errorf("undeclared: the read allocated %d B; want at most %d", got, most)
	}
	for _, name := range []string{"declared", "undeclared"} {
		if readOnly[name] >= readOnly["readall"] {
			t.Errorf("%s: the read allocated %d B; want less than io.ReadAll's %d", name, readOnly[name], readOnly["readall"])
		}
		if decoded[name] >= decoded["readall"] {
			t.Errorf("%s: read and decode allocated %d B; want less than io.ReadAll's %d", name, decoded[name], decoded["readall"])
		}
	}
}
