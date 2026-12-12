// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every fuzz target of this package runs in CI, and CI names none it does
// not declare (go test -fuzz with a pattern that matches nothing passes).
func TestEveryFuzzTargetRunsInCI(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yml"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no ci.yml here (the test binary runs outside the repository)")
	}
	if err != nil {
		t.Fatal(err)
	}
	const name = "- name: Fuzz the other agent parsers (10 s per target)"
	lines := strings.Split(string(raw), "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == name {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("ci.yml has no step %q", name)
	}
	indent := lines[start][:len(lines[start])-len(strings.TrimLeft(lines[start], " "))]
	inCI := map[string]bool{}
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, indent+"- ") {
			break
		}
		if f := strings.Fields(line); len(f) == 2 && f[0] == "hostwrite" {
			inCI[f[1]] = true
		}
	}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				declared[fn.Name.Name] = true
			}
		}
	}
	if len(declared) == 0 {
		t.Fatal("found no fuzz targets in this package")
	}
	for n := range declared {
		if !inCI[n] {
			t.Errorf("%s is not in the CI fuzz step", n)
		}
	}
	for n := range inCI {
		if !declared[n] {
			t.Errorf("the CI fuzz step names %s, which this package does not declare", n)
		}
	}
}
