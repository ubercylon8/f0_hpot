// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This package is the only code of the agent that calls into a DLL by
// name, so what it may reach is held here, on every platform and on every
// `go test`: every file is read whatever its build tags. It loads
// wevtapi.dll and nothing else, through windows.NewLazySystemDLL (System32
// only, never the search path), takes the six procedures of a pull
// subscription and a bookmark from it, and has nothing that would run a
// process, open a connection or call an address. Semgrep's
// winevt-no-dynamic-dll and winevt-only-wevtapi say the same for the
// review; this test reads the same code without Semgrep.

// guardProcs are the procedures the package may take from wevtapi.dll.
var guardProcs = []string{
	"EvtClose", "EvtCreateBookmark", "EvtNext", "EvtRender", "EvtSubscribe", "EvtUpdateBookmark",
}

// guardDLL is the one DLL it may load.
const guardDLL = "wevtapi.dll"

// guardWindows is the one import from outside the standard library.
const guardWindows = "golang.org/x/sys/windows"

// guardUnsafeFile is the one file that may import unsafe: the binding
// hands the API pointers to its buffers.
const guardUnsafeFile = "winevt_windows.go"

// guardImports may not be imported by any file of the package (with every
// sub-package of net).
var guardImports = map[string]bool{
	"os/exec": true, "net": true, "plugin": true, "syscall": true,
	"golang.org/x/sys/unix": true, "runtime/cgo": true, "C": true,
}

// guardNames are selectors that load a DLL, look up a module or a
// procedure by name, or call an address: refused whatever they are
// selected from, called or taken as a value. NewProc and
// NewLazySystemDLL are checked on their own (guardFile).
var guardNames = map[string]bool{
	"NewLazyDLL": true, "LoadDLL": true, "MustLoadDLL": true, "LoadLibrary": true, "LoadLibraryEx": true,
	"GetProcAddress": true, "GetProcAddressByOrdinal": true, "GetModuleHandle": true, "GetModuleHandleEx": true,
	"FindProc": true, "MustFindProc": true, "FindProcByOrdinal": true, "MustFindProcByOrdinal": true,
	"SyscallN": true, "Syscall": true, "Syscall6": true, "Syscall9": true, "Syscall12": true,
	"Syscall15": true, "Syscall18": true, "RawSyscall": true, "RawSyscall6": true, "RawSyscallN": true,
	"NewCallback": true, "NewCallbackCDecl": true,
	"CreateProcess": true, "CreateProcessAsUser": true, "ShellExecute": true, "WinExec": true,
}

// guardResult is what one file holds: what it may not do, and the
// procedure and DLL names it uses.
type guardResult struct {
	findings []string
	procs    []string
	dlls     []string
}

// guardFile reads one file. name is its base name (for the unsafe rule).
func guardFile(fset *token.FileSet, name string, f *ast.File) guardResult {
	var r guardResult
	add := func(n ast.Node, format string, args ...any) {
		r.findings = append(r.findings, fmt.Sprintf("%s: %s", fset.Position(n.Pos()), fmt.Sprintf(format, args...)))
	}
	windowsName := "" // the local name of golang.org/x/sys/windows in this file
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			add(imp, "unreadable import %s", imp.Path.Value)
			continue
		}
		first, _, _ := strings.Cut(path, "/")
		switch {
		case guardImports[path] || path == "net" || strings.HasPrefix(path, "net/"):
			add(imp, "imports %s", path)
		case path == "unsafe" && name != guardUnsafeFile:
			add(imp, "imports unsafe outside %s", guardUnsafeFile)
		case path == guardWindows:
			windowsName = "windows"
		case strings.Contains(first, "."):
			add(imp, "imports %s: only the standard library and %s", path, guardWindows)
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case ".":
				add(imp, "dot-imports %s", path)
			case "_":
			default:
				if path == guardWindows {
					windowsName = imp.Name.Name
				}
			}
		}
	}
	// Selectors that are the function called by a call expression: any
	// other use of NewProc or NewLazySystemDLL is a function value.
	called := map[*ast.SelectorExpr]*ast.CallExpr{}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok {
				called[s] = c
			}
		}
		return true
	})
	literal := func(c *ast.CallExpr) (string, bool) {
		if len(c.Args) != 1 {
			return "", false
		}
		lit, ok := ast.Unparen(c.Args[0]).(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		sel := s.Sel.Name
		switch {
		case guardNames[sel]:
			add(s, "uses %s", sel)
		case sel == "NewProc":
			c := called[s]
			if c == nil {
				add(s, "takes NewProc as a value")
				break
			}
			p, ok := literal(c)
			if !ok {
				add(s, "NewProc with no string literal")
				break
			}
			r.procs = append(r.procs, p)
		case sel == "NewLazySystemDLL":
			if x, ok := s.X.(*ast.Ident); !ok || windowsName == "" || x.Name != windowsName {
				add(s, "NewLazySystemDLL from a package other than %s", guardWindows)
				break
			}
			c := called[s]
			if c == nil {
				add(s, "takes NewLazySystemDLL as a value")
				break
			}
			d, ok := literal(c)
			if !ok {
				add(s, "NewLazySystemDLL with no string literal")
				break
			}
			r.dlls = append(r.dlls, d)
		}
		return true
	})
	return r
}

// guardRead parses every non-test .go file of the package directory,
// whatever its build tags.
func guardRead(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
	}
	return fset, files
}

func TestTheBindingReachesOnlyWevtapiAndItsSixProcedures(t *testing.T) {
	fset, files := guardRead(t)
	for _, must := range []string{"winevt.go", "winevt_other.go", "winevt_windows.go"} {
		if files[must] == nil {
			t.Fatalf("%s was not read: the check is not reading the package", must)
		}
	}
	var procs, dlls []string
	for name, f := range files {
		r := guardFile(fset, name, f)
		for _, msg := range r.findings {
			t.Error(msg)
		}
		procs = append(procs, r.procs...)
		dlls = append(dlls, r.dlls...)
	}
	sort.Strings(procs)
	if got := slices.Compact(slices.Clone(procs)); !slices.Equal(got, guardProcs) {
		t.Errorf("procedures taken: %q, want exactly %q", got, guardProcs)
	}
	if len(procs) != len(guardProcs) {
		t.Errorf("procedures taken %d times (%q): each once", len(procs), procs)
	}
	if len(dlls) == 0 {
		t.Errorf("no windows.NewLazySystemDLL(%q) found", guardDLL)
	}
	for _, d := range dlls {
		if d != guardDLL {
			t.Errorf("loads %q: only %q", d, guardDLL)
		}
	}
}

// The check itself: each source must be refused.
func TestTheBindingGuardRefuses(t *testing.T) {
	for _, tc := range []struct{ name, file, src string }{
		{"exec", "x.go", `import "os/exec"; var _ = exec.Command`},
		{"net", "x.go", `import "net"; var _ = net.Dial`},
		{"net/http", "x.go", `import "net/http"; var _ = http.Get`},
		{"plugin", "x.go", `import "plugin"; var _ = plugin.Open`},
		{"syscall", "x.go", `import "syscall"; var _ = syscall.Getpid`},
		{"unix", "x.go", `import "golang.org/x/sys/unix"; var _ = unix.Getpid`},
		{"third party", "x.go", `import "example.test/lib"; var _ = lib.X`},
		{"unsafe elsewhere", "winevt.go", `import "unsafe"; var _ = unsafe.Pointer(nil)`},
		{"dot import", "x.go", `import . "strings"; var _ = HasPrefix`},
		{"another dll", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("EvtNext")`},
		{"dll as a value", "x.go", `import "golang.org/x/sys/windows"; var f = windows.NewLazySystemDLL`},
		{"dll by variable", "x.go", `import "golang.org/x/sys/windows"; var n = "kernel32.dll"; var _ = windows.NewLazySystemDLL(n)`},
		{"aliased dll", "x.go", `import w "golang.org/x/sys/windows"; var _ = w.NewLazySystemDLL("kernel32.dll")`},
		{"proc by variable", "x.go", `import "golang.org/x/sys/windows"; var n = "WinExec"; var _ = windows.NewLazySystemDLL("wevtapi.dll").NewProc(n)`},
		{"proc as a value", "x.go", `import "golang.org/x/sys/windows"; var f = windows.NewLazySystemDLL("wevtapi.dll").NewProc`},
		{"lazy dll", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.NewLazyDLL("wevtapi.dll")`},
		{"load dll", "x.go", `import "golang.org/x/sys/windows"; func f() { _, _ = windows.LoadDLL("wevtapi.dll") }`},
		{"find proc", "x.go", `import "golang.org/x/sys/windows"; func f(d *windows.DLL) { _, _ = d.FindProc("EvtNext") }`},
		{"proc address", "x.go", `import "golang.org/x/sys/windows"; func f(h windows.Handle) { _, _ = windows.GetProcAddress(h, "WinExec") }`},
		{"callback", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.NewCallback(nil)`},
		{"create process", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.CreateProcess`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.file, "package winevt\n"+tc.src+"\n", parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			r := guardFile(fset, tc.file, f)
			bad := len(r.findings) > 0
			for _, d := range r.dlls {
				bad = bad || d != guardDLL
			}
			for _, p := range r.procs {
				bad = bad || !slices.Contains(guardProcs, p)
			}
			if !bad {
				t.Errorf("not refused: %s", tc.src)
			}
		})
	}
	// And what the binding does is let through.
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, guardUnsafeFile, "package winevt\nimport (\"unsafe\"; \"golang.org/x/sys/windows\")\n"+
		"var d = windows.NewLazySystemDLL(\"wevtapi.dll\")\nvar p = d.NewProc(\"EvtNext\")\nvar _ = unsafe.Pointer(nil)\n", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if r := guardFile(fset, guardUnsafeFile, f); len(r.findings) > 0 || !slices.Equal(r.procs, []string{"EvtNext"}) || !slices.Equal(r.dlls, []string{guardDLL}) {
		t.Errorf("the binding's own use refused: %+v", r)
	}
}
