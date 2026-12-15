// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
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
// process, open a connection or call an address: no reflect, no
// //go:linkname or cgo, no DLL or procedure built other than by those two
// calls or named by a selector of its Name or System, nothing of
// x/sys/windows but what the binding uses (guardWindowsUses), and nothing
// in the directory but Go files. It reads syntax only: a guard for the
// review, not a sandbox. Semgrep's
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
// sub-package of net). reflect would call a method by name
// (MethodByName("NewProc")) without any of the selectors below.
var guardImports = map[string]bool{
	"os/exec": true, "net": true, "plugin": true, "syscall": true,
	"golang.org/x/sys/unix": true, "runtime/cgo": true, "C": true, "reflect": true,
}

// guardTypes are the types of x/sys/windows that name a DLL or a procedure:
// a value of one is had only from NewLazySystemDLL and NewProc. No
// selector may name one of them (as a type, an alias's or a defined type's
// base, an embedded field, a type argument, a variable's type, a literal or
// new's argument), whatever it is selected from, with one exception: the
// binding's list of its own procedures, guardProcList.
var guardTypes = map[string]bool{"LazyDLL": true, "LazyProc": true, "DLL": true, "Proc": true}

// guardFields are the fields of those types that name what is loaded. No
// selector of the package may select a field or method so named, whatever
// it is selected from (the binding selects none): set, read, or with its
// address taken, a name could be written through a pointer.
var guardFields = map[string]bool{"Name": true, "System": true}

// guardProcList is the one place a type of guardTypes may be named: the
// element type of a slice literal of pointers to procedures, whose elements
// are all plain identifiers (the binding's procedure variables):
// []*windows.LazyProc{procEvtSubscribe, procEvtNext, ...}. It returns that
// literal's selector of LazyProc, or nil if c is not one.
func guardProcList(c *ast.CompositeLit, windowsName string) *ast.SelectorExpr {
	a, ok := c.Type.(*ast.ArrayType)
	if !ok || a.Len != nil {
		return nil
	}
	star, ok := a.Elt.(*ast.StarExpr)
	if !ok {
		return nil
	}
	s, ok := star.X.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "LazyProc" {
		return nil
	}
	if x, ok := s.X.(*ast.Ident); !ok || windowsName == "" || x.Name != windowsName {
		return nil
	}
	for _, el := range c.Elts {
		if _, ok := el.(*ast.Ident); !ok {
			return nil
		}
	}
	return s
}

// guardDirectives are compiler directives no file of the package may
// carry, test files included: one would bind a name to any function of
// any package (linkname), or have the linker import a DLL procedure (cgo).
var guardDirectives = []string{"//go:linkname", "//go:cgo_"}

// guardDirectivesIn reports the directives and cgo of any file, a test
// file included.
func guardDirectivesIn(fset *token.FileSet, f *ast.File) []string {
	var out []string
	for _, g := range f.Comments {
		for _, c := range g.List {
			for _, d := range guardDirectives {
				if strings.HasPrefix(c.Text, d) {
					out = append(out, fmt.Sprintf("%s: carries %s", fset.Position(c.Pos()), d))
				}
			}
		}
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"C"` {
			out = append(out, fmt.Sprintf("%s: imports C", fset.Position(imp.Pos())))
		}
	}
	return out
}

// guardNames are selectors that load a DLL, look up a module or a
// procedure by name, call an address or start a process: refused whatever they are
// selected from, called or taken as a value. NewProc and
// NewLazySystemDLL are checked on their own (guardFile).
var guardNames = map[string]bool{
	"NewLazyDLL": true, "LoadDLL": true, "MustLoadDLL": true, "LoadLibrary": true, "LoadLibraryEx": true,
	"GetProcAddress": true, "GetProcAddressByOrdinal": true, "GetModuleHandle": true, "GetModuleHandleEx": true,
	"FindProc": true, "MustFindProc": true, "FindProcByOrdinal": true, "MustFindProcByOrdinal": true,
	"SyscallN": true, "Syscall": true, "Syscall6": true, "Syscall9": true, "Syscall12": true,
	"Syscall15": true, "Syscall18": true, "RawSyscall": true, "RawSyscall6": true, "RawSyscallN": true,
	"NewCallback": true, "NewCallbackCDecl": true,
	"CreateProcess": true, "CreateProcessAsUser": true, "ShellExecute": true, "WinExec": true, "StartProcess": true,
}

// guardWindowsUses are the only identifiers of golang.org/x/sys/windows the
// package may select (with LazyProc in guardProcList's form): what the
// binding uses, and nothing else of the package, so no Socket, Connect,
// WSAStartup, CreateProcess or any other function that a new use would
// reach. A new one is added here by name, with a reason.
var guardWindowsUses = map[string]bool{
	// The DLL, by its literal name (checked on its own, guardFile).
	"NewLazySystemDLL": true,
	// The signal event the subscription sets, and the wait on it.
	"CreateEvent": true, "ResetEvent": true, "CloseHandle": true, "WaitForSingleObject": true,
	"Handle": true, "WAIT_OBJECT_0": true, "WAIT_TIMEOUT": true,
	// The strings handed to the API.
	"UTF16PtrFromString": true,
	// The errors the binding tells apart.
	"Errno": true, "ERROR_NO_MORE_ITEMS": true, "ERROR_INVALID_OPERATION": true, "ERROR_TIMEOUT": true,
	"ERROR_INSUFFICIENT_BUFFER": true, "ERROR_EVT_QUERY_RESULT_STALE": true, "ERROR_EVT_QUERY_RESULT_INVALID_POSITION": true,
}

// guardResult is what one file holds: what it may not do, and the
// procedure and DLL names it uses.
type guardResult struct {
	findings []string
	procs    []string
	dlls     []string
}

// isIdent reports whether e is the identifier name (an identifier is never "").
func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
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
	// The selectors of LazyProc in the binding's list of its procedures.
	procList := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if s, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
				called[s] = x
			}
		case *ast.CompositeLit:
			if s := guardProcList(x, windowsName); s != nil {
				procList[s] = true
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
	for _, msg := range guardDirectivesIn(fset, f) {
		r.findings = append(r.findings, msg)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		sel := s.Sel.Name
		switch {
		case guardFields[sel]:
			add(s, "selects %s (what a DLL or a procedure loads: the binding selects none)", sel)
		case guardTypes[sel] && !procList[s]:
			add(s, "names %s (allowed only as []*windows.LazyProc{ident, ...})", sel)
		case guardTypes[sel]:
			// The binding's list of its procedures.
		case isIdent(s.X, windowsName) && !guardWindowsUses[sel]:
			add(s, "uses windows.%s: only %s", sel, strings.Join(slices.Sorted(maps.Keys(guardWindowsUses)), ", "))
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

// guardMust are the package's files the check must have read: without
// them it is not reading the package.
var guardMust = []string{"winevt.go", "winevt_other.go", "winevt_windows.go"}

// guardRead parses every .go file of dir, whatever its build tags: the
// non-test ones into files, and reports what the package may not hold
// (a file that is not Go source, such as .s or .syso, which the toolchain
// would build or link into the package; a sub-directory, a package the
// check would not read; a directive or cgo in a test file).
func guardRead(dir string) (fset *token.FileSet, files map[string]*ast.File, findings []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	fset = token.NewFileSet()
	files = map[string]*ast.File{}
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
			findings = append(findings, fmt.Sprintf("%s: a sub-directory (the check reads only this one)", name))
			continue
		case filepath.Ext(name) != ".go":
			findings = append(findings, fmt.Sprintf("%s: not a .go file (assembly, objects and the like are built into the package)", name))
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return nil, nil, nil, err
		}
		if strings.HasSuffix(name, "_test.go") {
			findings = append(findings, guardDirectivesIn(fset, f)...)
			continue
		}
		files[name] = f
	}
	return fset, files, findings, nil
}

func TestTheBindingReachesOnlyWevtapiAndItsSixProcedures(t *testing.T) {
	present := 0
	for _, must := range guardMust {
		if _, err := os.Stat(must); err == nil {
			present++
		}
	}
	if present == 0 {
		// go test runs in the package's directory; a test binary copied
		// elsewhere (the hand run on Windows) has no source to read.
		t.Skipf("the package's source files (%s) are not in the working directory: run go test in agent/internal/winevt to check them", strings.Join(guardMust, ", "))
	}
	fset, files, findings, err := guardRead(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, must := range guardMust {
		if files[must] == nil {
			t.Fatalf("%s was not read: the check is not reading the package", must)
		}
	}
	for _, msg := range findings {
		t.Error(msg)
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
		{"create process as user", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.CreateProcessAsUser`},
		{"shell execute", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.ShellExecute`},
		{"socket", "x.go", `import "golang.org/x/sys/windows"; func f() { _, _ = windows.Socket(2, 1, 0) }`},
		{"connect", "x.go", `import "golang.org/x/sys/windows"; func f(h windows.Handle, sa windows.Sockaddr) { _ = windows.Connect(h, sa) }`},
		{"wsa startup", "x.go", `import "golang.org/x/sys/windows"; func f(d *windows.WSAData) { _ = windows.WSAStartup(0x202, d) }`},
		{"any other windows function", "x.go", `import "golang.org/x/sys/windows"; func f() { _, _ = windows.CreateFile(nil, 0, 0, nil, 0, 0, 0) }`},
		{"any other windows function, aliased", "x.go", `import w "golang.org/x/sys/windows"; var _ = w.OpenProcess`},
		{"start process", "x.go", `import "os"; func f() { _, _ = os.StartProcess("x", nil, nil) }`},
		{"start process aliased", "x.go", `import o "os"; var _ = o.StartProcess`},
		{"exec aliased", "x.go", `import x "os/exec"; var _ = x.Command`},
		{"exec blank", "x.go", `import _ "os/exec"`},
		{"reflect", "x.go", `import "reflect"; var _ = reflect.ValueOf`},
		{"reflect aliased", "x.go", `import r "reflect"; var _ = r.ValueOf`},
		{"linkname", "x.go", "import _ \"unsafe\"\n//go:linkname loadLibrary golang.org/x/sys/windows.LoadLibrary\nfunc loadLibrary(string) (uintptr, error)"},
		{"linkname in the binding", guardUnsafeFile, "import _ \"unsafe\"\n//go:linkname f runtime.f\nfunc f()"},
		{"cgo directive", "x.go", "//go:cgo_import_dynamic f WinExec \"kernel32.dll\"\nvar _ = 0"},
		{"import C", "x.go", `import "C"; var _ = C.f`},
		{"LazyDLL literal", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.LazyDLL{Name: "kernel32.dll", System: true}`},
		{"LazyDLL literal by address", "x.go", `import "golang.org/x/sys/windows"; var _ = &windows.LazyDLL{Name: "kernel32.dll"}`},
		{"LazyDLL literals in a slice", "x.go", `import "golang.org/x/sys/windows"; var _ = []*windows.LazyDLL{{Name: "kernel32.dll"}}`},
		{"LazyProc literal", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.LazyProc{Name: "WinExec"}`},
		{"DLL literal", "x.go", `import "golang.org/x/sys/windows"; var _ = windows.DLL{Name: "kernel32.dll"}`},
		{"Proc literal", "x.go", `import "golang.org/x/sys/windows"; var _ = &windows.Proc{Name: "WinExec"}`},
		{"new LazyDLL", "x.go", `import "golang.org/x/sys/windows"; var _ = new(windows.LazyDLL)`},
		{"new LazyProc", "x.go", `import "golang.org/x/sys/windows"; var _ = new(windows.LazyProc)`},
		{"new DLL", "x.go", `import "golang.org/x/sys/windows"; var _ = new(windows.DLL)`},
		{"new Proc", "x.go", `import "golang.org/x/sys/windows"; var _ = new(windows.Proc)`},
		{"a DLL's name changed", "x.go", `import "golang.org/x/sys/windows"; func f() { d := windows.NewLazySystemDLL("wevtapi.dll"); d.Name = "kernel32.dll" }`},
		{"a zero LazyDLL named", "x.go", `import "golang.org/x/sys/windows"; func f() { var d windows.LazyDLL; d.Name, d.System = "kernel32.dll", true }`},
		// A name written through a pointer, or by any function given its
		// address: no .Name or .System is selected at all.
		{"a DLL's name through a pointer", "x.go", `func init() { n := &wevtapi.Name; *n = "kernel32.dll" }`},
		{"a procedure's name scanned into", "x.go", `import "fmt"; func init() { _, _ = fmt.Sscan("WinExec", &procEvtClose.Name) }`},
		{"a DLL's System read", "x.go", `var _ = wevtapi.System`},
		{"a DLL's System through a pointer", "x.go", `func init() { s := &wevtapi.System; *s = false }`},
		{"a name set by range", "x.go", `func init() { for wevtapi.Name = range map[string]int{"kernel32.dll": 0} {} }`},
		{"a name read", "x.go", `var _ = procEvtNext.Name`},
		// The types that name a DLL or a procedure, mentioned in any way.
		{"LazyDLL alias", "x.go", `import "golang.org/x/sys/windows"; type D = windows.LazyDLL; var _ = D{}`},
		{"LazyDLL defined type", "x.go", `import "golang.org/x/sys/windows"; type D windows.LazyDLL; var _ = D{}`},
		{"LazyDLL embedded", "x.go", `import "golang.org/x/sys/windows"; type D struct{ windows.LazyDLL }; var _ = D{}`},
		{"LazyDLL var", "x.go", `import "golang.org/x/sys/windows"; func f() { var d windows.LazyDLL; _ = &d }`},
		{"LazyDLL generic", "x.go", `import "golang.org/x/sys/windows"; func mk[T any]() *T { var t T; return &t }; var _ = mk[windows.LazyDLL]()`},
		{"LazyDLL parameter", "x.go", `import "golang.org/x/sys/windows"; func f(*windows.LazyDLL) {}`},
		{"DLL var", "x.go", `import "golang.org/x/sys/windows"; var d *windows.DLL`},
		{"Proc var", "x.go", `import "golang.org/x/sys/windows"; var p *windows.Proc`},
		{"DLL aliased import", "x.go", `import w "golang.org/x/sys/windows"; type D = w.DLL`},
		{"LazyProc var", "x.go", `import "golang.org/x/sys/windows"; var p *windows.LazyProc`},
		{"LazyProc alias", "x.go", `import "golang.org/x/sys/windows"; type P = windows.LazyProc`},
		{"LazyProc generic", "x.go", `import "golang.org/x/sys/windows"; func mk[T any]() *T { var t T; return &t }; var _ = mk[windows.LazyProc]()`},
		{"LazyProc values in a slice", "x.go", `import "golang.org/x/sys/windows"; var _ = []windows.LazyProc{}`},
		{"LazyProc array", "x.go", `import "golang.org/x/sys/windows"; var _ = [1]*windows.LazyProc{procEvtNext}`},
		{"LazyProc map", "x.go", `import "golang.org/x/sys/windows"; var _ = map[string]*windows.LazyProc{"a": procEvtNext}`},
		{"LazyProc slice of a call", "x.go", `import "golang.org/x/sys/windows"; func f() *windows.LazyProc { return nil }; var _ = []*windows.LazyProc{f()}`},
		{"LazyProc slice of an address", "x.go", `import "golang.org/x/sys/windows"; var p = *procEvtNext; var _ = []*windows.LazyProc{&p}`},
		{"LazyProc slice type", "x.go", `import "golang.org/x/sys/windows"; var _ []*windows.LazyProc`},
		{"LazyDLL in the list's form", "x.go", `import "golang.org/x/sys/windows"; var _ = []*windows.LazyDLL{wevtapi}`},
		{"LazyProc of another package", "x.go", `import w "golang.org/x/sys/windows"; var _ = []*windows.LazyProc{procEvtNext}; var _ = w.Handle(0)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.file, "package winevt\n"+tc.src+"\n", parser.SkipObjectResolution|parser.ParseComments)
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
		"var d = windows.NewLazySystemDLL(\"wevtapi.dll\")\nvar p = d.NewProc(\"EvtNext\")\nvar _ = unsafe.Pointer(nil)\n"+
		"func f() error { for _, q := range []*windows.LazyProc{p, p} { if err := q.Find(); err != nil { return err } }; return nil }\n", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if r := guardFile(fset, guardUnsafeFile, f); len(r.findings) > 0 || !slices.Equal(r.procs, []string{"EvtNext"}) || !slices.Equal(r.dlls, []string{guardDLL}) {
		t.Errorf("the binding's own use refused: %+v", r)
	}
}

// The directory: anything in it but .go files is refused, and so is a
// directive or cgo in a test file.
func TestTheBindingGuardRefusesWhatTheDirectoryHolds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string // "" content: a directory
	}{
		{"assembly", map[string]string{"call_amd64.s": "TEXT ·f(SB),0,$0\n"}},
		{"object", map[string]string{"rsrc_windows_amd64.syso": "x"}},
		{"C source", map[string]string{"x.c": "int f(void) { return 0; }\n"}},
		{"any other file", map[string]string{"notes.txt": "x"}},
		{"sub-directory", map[string]string{"sub": ""}},
		// A directory with a .go name passes the extension check: only
		// IsDir refuses it (and the parser is never handed it).
		{"sub-directory named like a Go file", map[string]string{"sub.go": ""}},
		{"linkname in a test file", map[string]string{"x_test.go": "package winevt\nimport _ \"unsafe\"\n//go:linkname f runtime.f\nfunc f()\n"}},
		{"import C in a test file", map[string]string{"x_test.go": "package winevt\nimport \"C\"\nvar _ = C.f\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "winevt.go"), []byte("package winevt\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, content := range tc.files {
				p := filepath.Join(dir, name)
				var err error
				if content == "" {
					err = os.Mkdir(p, 0o700)
				} else {
					err = os.WriteFile(p, []byte(content), 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			_, files, findings, err := guardRead(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) == 0 {
				t.Errorf("not refused: %v", tc.files)
			}
			if files["winevt.go"] == nil {
				t.Errorf("winevt.go not read")
			}
		})
	}
	// A directory of .go files only, test files without directives, passes.
	dir := t.TempDir()
	for name, content := range map[string]string{"winevt.go": "package winevt\n", "x_test.go": "package winevt\n// go:linkname in prose is not a directive\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, findings, err := guardRead(dir); err != nil || len(findings) > 0 {
		t.Errorf("a clean directory refused: %v %q", err, findings)
	}
}
