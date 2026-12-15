// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
)

// shellBase64Copying is base64 as it was, with a clean copy of the input
// to decode and the whole encoding made before it is cut into lines: the
// output the copy-free one must keep, byte for byte.
func shellBase64Copying(data []byte, decode, garbage bool, out, errw io.Writer) int {
	if decode {
		clean := make([]byte, 0, len(data))
		for _, c := range data {
			switch {
			case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=':
				clean = append(clean, c)
			case c == '\n' || c == '\r' || garbage:
			default:
				fmt.Fprint(errw, "base64: invalid input\n")
				return 1
			}
		}
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, err := base64.StdEncoding.Decode(dec, clean)
		_, _ = out.Write(dec[:n])
		if err != nil {
			fmt.Fprint(errw, "base64: invalid input\n")
			return 1
		}
		return 0
	}
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		fmt.Fprintln(out, enc[:76])
		enc = enc[76:]
	}
	if enc != "" {
		fmt.Fprintln(out, enc)
	}
	return 0
}

// base64 prints what it printed before, for every input: the encodings'
// line breaks at 57 input bytes (76 output columns), and every way a
// decode ends (padding, none, garbage, CR LF, an error partway).
func TestShellBase64PrintsAsBefore(t *testing.T) {
	ramp := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*7 + 3)
		}
		return b
	}
	var inputs [][]byte
	for _, n := range []int{0, 1, 2, 3, 4, 56, 57, 58, 75, 76, 77, 113, 114, 115, 171, 1000, 4096, 48 << 10, shellMaxPipe} {
		inputs = append(inputs, ramp(n))
	}
	for _, s := range []string{
		"", "\n", "\r\n", "QQ==", "QQ==\n", "QUI=", "QUJD", "QUJD\r\nREVG\r\n", "QQ", "QQ=", "Q", "QUJDRA",
		"QU JD", "QU\tJD", "QUJD!", "QUJD\x00", "QUJD\xff", "QQ==QQ==", "QUJD=REVG", "====", "=",
		"aGVsbG8gd29ybGQK\n", "aGVsbG8g\nd29y\r\nbGQK", "aGVsbG8*gd29ybGQK", "-_-_", "QUJD\n\n\n",
	} {
		inputs = append(inputs, []byte(s))
	}
	enc := base64.StdEncoding.EncodeToString(ramp(3000))
	var wrapped strings.Builder
	for i := 0; i < len(enc); i += 76 {
		wrapped.WriteString(enc[i:min(i+76, len(enc))] + "\r\n")
	}
	inputs = append(inputs, []byte(enc), []byte(wrapped.String()), []byte(wrapped.String()+"QQ"), []byte(enc[:len(enc)-1]))

	for _, args := range [][]string{{"base64"}, {"base64", "-d"}, {"base64", "-di"}, {"base64", "-i", "-d"}, {"base64", "-w", "0"}, {"base64", "--decode"}} {
		decode, garbage := false, false
		flags, _ := shellOptions(args[1:], "w")
		_, decode = flags['d']
		_, garbage = flags['i']
		for i, in := range inputs {
			var wantOut, wantErr bytes.Buffer
			wantStatus := shellBase64Copying(in, decode, garbage, &wantOut, &wantErr)
			env := testShellEnv(t, "alice")
			var gotOut, gotErr bytes.Buffer
			gotStatus := env.base64(args[1:], &shellIO{stdin: in, piped: true, out: &gotOut, err: &gotErr})
			if gotStatus != wantStatus || !bytes.Equal(gotOut.Bytes(), wantOut.Bytes()) || gotErr.String() != wantErr.String() {
				t.Errorf("%q, input %d (%d bytes %.20q): status %d out %.40q err %q; want %d %.40q %q",
					args, i, len(in), in, gotStatus, gotOut.Bytes(), gotErr.String(), wantStatus, wantOut.Bytes(), wantErr.String())
			}
		}
	}
}

// BenchmarkShellBase64Chain runs pipelines of base64 stages in one
// session: what each stage allocates for its pipe and its coding.
func BenchmarkShellBase64Chain(b *testing.B) {
	files := strings.Repeat(" /proc/cpuinfo", 10)
	for _, c := range []struct{ name, line string }{
		{"encode", "cat" + files + strings.Repeat(" | base64", shellMaxStages-2) + " | wc -c"},
		{"roundtrip", "cat" + files + strings.Repeat(" | base64 | base64 -d", (shellMaxStages-2)/2) + " | wc -c"},
	} {
		b.Run(c.name, func(b *testing.B) {
			shortDelays(b, 0, 0, 0)
			env := testShellEnv(b, "alice")
			runShellIO(env, "", strings.NewReader(""), io.Discard, func(shellEvent) {})
			s := env.sess
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				env.workLines, env.work, env.dropped = 0, 0, false
				s.out.budget.left, s.out.budget.full = shellMaxOutput, false
				s.runLine(c.line)
			}
		})
	}
}

// A chain of base64 stages allocates about what its pipes hold: two
// buffers of shellMaxPipe serve every stage, and base64 codes without a
// copy of its input or of its whole output.
func TestShellBase64ChainAllocatesLittle(t *testing.T) {
	files := strings.Repeat(" /proc/cpuinfo", 10)
	for _, c := range []struct{ name, line string }{
		{"encode", "cat" + files + strings.Repeat(" | base64", shellMaxStages-2) + " | wc -c"},
		{"roundtrip", "cat" + files + strings.Repeat(" | base64 | base64 -d", (shellMaxStages-2)/2) + " | wc -c"},
	} {
		_, alloc := pipeHeap(t, c.line)
		t.Logf("%s: %d bytes", c.name, alloc)
		if alloc > 2<<20 {
			t.Errorf("%s: allocated %d bytes; want at most %d", c.name, alloc, 2<<20)
		}
	}
}
