// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"fmt"
	"sync"
	"testing"
)

// One writer is shared by the heartbeat (deployments, removals, the status)
// and every planted sensor, which all start at once: each public method may
// run beside any other. Run with -race.
func TestTheWriterIsSafeForConcurrentUse(t *testing.T) {
	f := setup(t)
	// Paths in a denied place make check consult the entries (set aside or
	// not), as Gone does for a removal there.
	denied := f.path("denied")
	replace(t, &pathDenied, func() []string { return []string{denied} })
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				p := f.path(fmt.Sprintf("g%d", g), fmt.Sprintf("f%d.txt", i%4))
				switch (g + i) % 6 {
				case 0:
					_, _ = f.w.Create(p, []byte("x"), "deployment:t1")
				case 1:
					_, _ = f.w.Remove(p)
				case 2:
					_, _ = f.w.Gone(p)
					_, _ = f.w.Gone(f.path("denied", fmt.Sprintf("f%d.txt", i)))
				case 3:
					_ = f.w.Owns(p)
				case 4:
					_, _ = f.w.Stat(p)
				case 5:
					_ = f.w.Status()
				}
			}
		}()
	}
	wg.Wait()
}
