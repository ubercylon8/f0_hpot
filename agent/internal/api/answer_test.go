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

// The heap's high-water while a 6 MiB answer with 16 decoy files is read
// and decoded, against what the decoded answer holds: twice it when the
// answer declares its length, and below the old path's when it does not.
// A json.Decoder over the body is measured too: it holds the whole value
// in a buffer it grows by doubling before it decodes any of it, so it
// does worse than either.
func TestHeartbeatAnswerHeapHighWater(t *testing.T) {
	raw := heartbeatAnswer(t, 6<<20, 16, 256<<10)
	limit := int64(maxHeartbeatAnswer)
	decodeWith := func(read func(io.Reader) []byte) func() {
		return func() {
			var out answerBody
			if err := json.Unmarshal(read(bytes.NewReader(raw)), &out); err != nil {
				t.Error(err)
			}
			heldAnswer = out
		}
	}
	paths := []struct {
		name string
		run  func()
	}{
		{"readall", decodeWith(func(r io.Reader) []byte { b, _ := readAnswerAll(r, limit); return b })},
		{"declared", decodeWith(func(r io.Reader) []byte { b, _ := readAnswer(r, int64(len(raw)), limit); return b })},
		{"undeclared", decodeWith(func(r io.Reader) []byte { b, _ := readAnswer(r, -1, limit); return b })},
		{"json.Decoder", func() {
			var out answerBody
			if err := json.NewDecoder(io.LimitReader(bytes.NewReader(raw), limit+1)).Decode(&out); err != nil {
				t.Error(err)
			}
			heldAnswer = out
		}},
	}
	// What the decoded answer holds: the heap with it held less the heap
	// once it is dropped, the least of three (memory a previous test
	// leaves behind may be freed between the two readings, never added).
	decoded := uint64(0)
	for i := 0; i < 3; i++ {
		var held, dropped runtime.MemStats
		paths[0].run()
		runtime.GC()
		runtime.ReadMemStats(&held)
		heldAnswer = answerBody{}
		runtime.GC()
		runtime.ReadMemStats(&dropped)
		if d := held.HeapAlloc - min(held.HeapAlloc, dropped.HeapAlloc); decoded == 0 || d < decoded {
			decoded = d
		}
	}
	if decoded < uint64(len(raw))/2 {
		t.Fatalf("the decoded answer measured %d bytes, for an answer of %d", decoded, len(raw))
	}

	peaks := map[string]uint64{}
	for _, p := range paths {
		// The lowest of three: garbage the collector has not reached yet
		// adds to a run's samples; buffers live for milliseconds, far
		// longer than a sample takes, so none is missed.
		best := uint64(0)
		for i := 0; i < 3; i++ {
			if v := heapPeak(p.run); best == 0 || v < best {
				best = v
			}
			heldAnswer = answerBody{}
		}
		peaks[p.name] = best
		t.Logf("%-12s peak %8d bytes = %.2f× the decoded answer (%d bytes; answer %d bytes)", p.name, best, float64(best)/float64(decoded), decoded, len(raw))
	}
	// Twice is the floor for any reader before json.Unmarshal (the
	// answer's bytes, then those beside what is decoded from them); the
	// declared path measures 1.99×. The bound leaves 5% for garbage the
	// collector has yet to reach.
	if peaks["declared"] > 2*decoded+decoded/20 {
		t.Errorf("declared: peak %d; want about twice the decoded answer, %d", peaks["declared"], 2*decoded)
	}
	if peaks["undeclared"] >= peaks["readall"] {
		t.Errorf("undeclared: peak %d; want below io.ReadAll's %d", peaks["undeclared"], peaks["readall"])
	}
}
