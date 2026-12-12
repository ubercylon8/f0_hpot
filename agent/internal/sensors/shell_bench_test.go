// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"io"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// shellCollateCopying is shellCollate as it was, making a key of each
// name: the order the allocation-free one must keep.
func shellCollateCopying(a, b string) bool {
	key := func(s string) string {
		var k []byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c >= 'A' && c <= 'Z':
				k = append(k, c+'a'-'A')
			case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80:
				k = append(k, c)
			}
		}
		return string(k)
	}
	if ka, kb := key(a), key(b); ka != kb {
		return ka < kb
	}
	return a < b
}

func TestShellCollateOrdersAsBefore(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alphabet := "aAbB09._-~ é\x80\xff"
	word := func() string {
		var b strings.Builder
		for n := r.Intn(8); n > 0; n-- {
			b.WriteByte(alphabet[r.Intn(len(alphabet))])
		}
		return b.String()
	}
	for i := 0; i < 200000; i++ {
		a, b := word(), word()
		if shellCollate(a, b) != shellCollateCopying(a, b) {
			t.Fatalf("%q < %q: %v, was %v", a, b, shellCollate(a, b), shellCollateCopying(a, b))
		}
	}
	if n := testing.AllocsPerRun(100, func() { shellCollate("Documents.old", "documents-new") }); n != 0 {
		t.Errorf("%v allocations per comparison", n)
	}
}

func BenchmarkShellCollateSort(b *testing.B) {
	env := testShellEnv(b, "alice")
	nodes, _, _ := env.dir("/proc")
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.name)
	}
	for _, n := range []string{"ls", "cat", "Makefile", "README.md", "a.out", "x_y", ".bashrc"} {
		names = append(names, n)
	}
	work := make([]string, len(names))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		copy(work, names)
		sort.SliceStable(work, func(i, j int) bool { return shellCollate(work[i], work[j]) })
	}
}

// BenchmarkShellLine runs a bot's usual line in one session, again and
// again: the per-line path.
func BenchmarkShellLine(b *testing.B) {
	for _, line := range []string{
		"uname -a; cat /proc/cpuinfo | grep name | wc -l; free -m; ls -la /etc",
		"cd /tmp; ls -la; ps aux | grep -v grep | sort | uniq -c | head",
		"echo $(whoami) $((1+2)); w; id; crontab -l; last | head -3",
	} {
		b.Run(strings.Fields(line)[0], func(b *testing.B) {
			shortDelays(b, 0, 0, 0)
			env := testShellEnv(b, "alice")
			runShellIO(env, "", strings.NewReader(""), io.Discard, func(shellEvent) {})
			s := env.sess
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				env.workLines, env.work, env.dropped = 0, 0, false
				s.out.budget.left, s.out.budget.full = shellMaxOutput, false
				s.runLine(line)
			}
		})
	}
}
