// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Every file the console can make this agent write, time or remove goes
// through the host writer (internal/hostwrite), which creates only where
// nothing is and removes only what it created. The code the console's
// answers reach (the heartbeat client, the deployments, the sensors, the
// main loop) is read on every test run, and a direct file-system write
// added to it fails here. The writer itself, the key store, the spool, the
// state directory (internal/config), the self-update and the installers
// are the agent's own state or the operator's commands and are not read.

// guardWrites are package functions that write, make, move, remove or
// change the metadata of something on the host.
var guardWrites = map[string]bool{
	"os.WriteFile": true, "os.Create": true, "os.CreateTemp": true, "os.OpenFile": true, "os.NewFile": true,
	"os.Mkdir": true, "os.MkdirAll": true, "os.MkdirTemp": true, "os.Rename": true, "os.Remove": true,
	"os.RemoveAll": true, "os.Chown": true, "os.Lchown": true, "os.Chmod": true, "os.Chtimes": true,
	"os.Truncate": true, "os.Symlink": true, "os.Link": true, "os.OpenRoot": true, "os.OpenInRoot": true,
	"os.CopyFS": true, "os.DirFS": true,
}

// guardMethods are methods that change a file whatever value they are
// called on (an *os.File, an *os.Root, anything that wraps one).
var guardMethods = map[string]bool{"Chmod": true, "Chown": true, "Lchown": true, "Truncate": true, "Chtimes": true}

// guardImports reach the file system other than through package os.
var guardImports = []string{"io/ioutil", "golang.org/x/sys"}

// guardScope is the code read, and what each part may use beyond the rule.
type guardScope struct {
	files   []string        // globs, relative to the agent directory
	allow   map[string]bool // package functions this part may call anyway
	syscall bool            // may import syscall
	byName  map[string]bool // package functions refused in this part only
}

var guardScopes = []guardScope{
	{files: []string{"internal/api/*.go"}},
	{files: []string{"internal/deploy/*.go"}},
	// Package syscall is held to the types that read a file's times by
	// TestSensorsRunNoProcessAndDialNothing.
	{files: []string{"internal/sensors/*.go"}, syscall: true},
	// The planted-credential sensor reaches its file only through the
	// writer after creating it: by name, a link or FIFO swapped in would
	// be followed (or block).
	{files: []string{"internal/sensors/planted.go"}, syscall: true, byName: map[string]bool{
		"os.Stat": true, "os.Lstat": true, "os.Open": true, "os.ReadFile": true,
	}},
	// main.go: a fresh private spool directory in the system temp directory
	// when the state directory cannot hold the spool (openSpool), removed
	// if its access cannot be restricted. The agent's own state; its name
	// comes from no one. syscall: the signals it stops on.
	{files: []string{"main.go"}, syscall: true, allow: map[string]bool{"os.MkdirTemp": true, "os.Remove": true}},
}

func TestConsoleReachableCodeWritesOnlyThroughTheHostWriter(t *testing.T) {
	fset := token.NewFileSet()
	checked, reported := map[string]bool{}, map[string]bool{}
	for _, scope := range guardScopes {
		var files []string
		for _, g := range scope.files {
			m, err := filepath.Glob(g)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, m...)
		}
		sort.Strings(files)
		n := 0
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			n++
			checked[name] = true
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, msg := range guardFile(fset, f, scope) {
				if !reported[msg] { // a file in two scopes says a write once
					reported[msg] = true
					t.Error(msg)
				}
			}
		}
		if n == 0 {
			t.Fatalf("%v: no source file was read", scope.files)
		}
	}
	for _, must := range []string{"main.go", "internal/api/client.go", "internal/deploy/deploy.go", "internal/sensors/planted.go", "internal/sensors/filewatch.go"} {
		if !checked[filepath.FromSlash(must)] {
			t.Errorf("%s was not read", must)
		}
	}
}

// guardFile is what f does that scope does not allow, one message each.
func guardFile(fset *token.FileSet, f *ast.File, scope guardScope) []string {
	var out []string
	// The package each import is known by in this file, so an alias
	// (`import o "os"`) is read as what it is.
	local := map[string]string{}
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		name := filepath.Base(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = path
		at := fset.Position(imp.Pos())
		if name == "." {
			out = append(out, at.String()+": dot-imports "+path)
		}
		if path == "syscall" && !scope.syscall {
			out = append(out, at.String()+": imports syscall")
		}
		for _, bad := range guardImports {
			if path == bad || strings.HasPrefix(path, bad+"/") {
				out = append(out, at.String()+": imports "+path)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			x, ok := n.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkg, isPkg := local[x.Name]
			if !isPkg {
				return true
			}
			name := pkg + "." + n.Sel.Name
			switch {
			case scope.byName[name]:
				out = append(out, fset.Position(n.Pos()).String()+": uses "+name+": this code reaches its file only through the host writer")
			case guardWrites[name] && !scope.allow[name]:
				out = append(out, fset.Position(n.Pos()).String()+": uses "+name+": only the host writer writes where the console points")
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || !guardMethods[sel.Sel.Name] {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok {
				if _, isPkg := local[x.Name]; isPkg {
					return true // a package function: the selector case above
				}
			}
			// t.Truncate(time.Second) is a time's, not a file's: the guard
			// has no types, so a Truncate given a constant of package time
			// is taken for one. Any other Truncate is reported.
			if sel.Sel.Name == "Truncate" && len(n.Args) == 1 {
				if a, ok := n.Args[0].(*ast.SelectorExpr); ok {
					if x, ok := a.X.(*ast.Ident); ok && local[x.Name] == "time" {
						return true
					}
				}
			}
			out = append(out, fset.Position(n.Pos()).String()+": calls ."+sel.Sel.Name+"(): only the host writer changes a file")
		}
		return true
	})
	return out
}

// The guard catches what it is for: each of these is reported.
func TestTheWriteGuardCatchesEachForm(t *testing.T) {
	cases := map[string]string{
		"package function":      "package x\nimport \"os\"\nfunc f() { _ = os.WriteFile(\"p\", nil, 0) }\n",
		"aliased import":        "package x\nimport o \"os\"\nfunc f() { _ = o.Chtimes(\"p\", t, t) }\n",
		"function as a value":   "package x\nimport \"os\"\nvar w = os.Remove\n",
		"method on a file":      "package x\nfunc f(h interface{ Chmod(int) error }) { _ = h.Chmod(0) }\n",
		"truncate on a field":   "package x\nfunc f(s struct{ f interface{ Truncate(int64) error } }) { _ = s.f.Truncate(0) }\n",
		"truncate, not a time":  "package x\nimport \"time\"\nfunc f(h interface{ Truncate(int64) error }) { _ = h.Truncate(int64(time.Now().Unix())) }\n",
		"ioutil":                "package x\nimport \"io/ioutil\"\nvar _ = ioutil.Discard\n",
		"x/sys":                 "package x\nimport \"golang.org/x/sys/unix\"\nvar _ = unix.Unlink\n",
		"syscall where refused": "package x\nimport \"syscall\"\nvar _ = syscall.Getpid\n",
		"dot-import":            "package x\nimport . \"os\"\nvar _ = Getpid\n",
		"by name in one file":   "package x\nimport \"os\"\nfunc f() { _, _ = os.Stat(\"p\") }\n",
	}
	scope := guardScope{byName: map[string]bool{"os.Stat": true}}
	for name, src := range cases {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := guardFile(fset, f, scope); len(got) == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
	// And what it allows is not reported: a read, an allowed function, a
	// method of another name, a time's Truncate.
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", "package x\nimport (\"os\"; \"time\")\nfunc f(h interface{ Close() error }) { _, _ = os.Stat(\"p\"); _ = os.Remove(\"p\"); _ = h.Close(); _ = time.Now().Truncate(time.Second) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := guardFile(fset, f, guardScope{allow: map[string]bool{"os.Remove": true}}); len(got) != 0 {
		t.Fatalf("reported %v", got)
	}
}
