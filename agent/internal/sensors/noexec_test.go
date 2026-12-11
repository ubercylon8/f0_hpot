// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The sensors run no process and open no connection for anyone: an
// intruder's text is answered, never run, and a honeypot is never a way
// out. The package's own code is read on every test run, so a change that
// starts a process or dials out fails here as well as in Semgrep.

// noexecImports may not be imported by the package's code.
var noexecImports = map[string]string{
	"os/exec":           "runs processes",
	"plugin":            "loads code",
	"net/http/httputil": "holds a reverse proxy",
}

// noexecSyscallTypes are the only names of package syscall the code may
// use: types that read a file's times. Anything else (Exec, ForkExec,
// StartProcess, Syscall) starts or controls a process.
var noexecSyscallTypes = map[string]bool{"Stat_t": true, "Win32FileAttributeData": true}

// noexecSelectors may not be used: each dials somewhere or is a client
// that does.
var noexecSelectors = map[string]bool{
	"net.Dial": true, "net.DialTimeout": true, "net.DialTCP": true, "net.DialUDP": true, "net.DialIP": true, "net.DialUnix": true,
	"tls.Dial": true, "tls.DialWithDialer": true,
	"http.Get": true, "http.Post": true, "http.Head": true, "http.PostForm": true, "http.DefaultClient": true,
	"gossh.Dial": true, "ssh.Dial": true,
	"os.StartProcess": true,
}

// noexecLiterals may not be built: a dialer or a client.
var noexecLiterals = map[string]bool{"net.Dialer": true, "http.Client": true, "http.Transport": true}

func TestSensorsRunNoProcessAndDialNothing(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	files, shellFiles := 0, 0
	for _, pkg := range pkgs {
		for fname, file := range pkg.Files {
			files++
			shell := strings.HasPrefix(filepath.Base(fname), "shell")
			if shell {
				shellFiles++
			}
			// The local names of the imports, so an alias is caught.
			local := map[string]string{}
			for _, imp := range file.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				if why, banned := noexecImports[path]; banned {
					t.Errorf("%s imports %s, which %s", fset.Position(imp.Pos()), path, why)
				}
				// The shell answers from memory: it opens no file at all.
				if shell && (path == "os" || path == "path/filepath" || path == "io/ioutil" || path == "syscall") {
					t.Errorf("%s: the shell imports %s", fset.Position(imp.Pos()), path)
				}
				parts := strings.Split(path, "/")
				name := parts[len(parts)-1]
				if imp.Name != nil {
					name = imp.Name.Name
				}
				switch path {
				case "golang.org/x/crypto/ssh":
					local[name] = "gossh"
				case "crypto/tls":
					local[name] = "tls"
				default:
					local[name] = parts[len(parts)-1]
				}
			}
			qualified := func(e ast.Expr) string {
				sel, ok := e.(*ast.SelectorExpr)
				if !ok {
					return ""
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok {
					return ""
				}
				pkg, ok := local[id.Name]
				if !ok {
					return ""
				}
				return pkg + "." + sel.Sel.Name
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					q := qualified(n)
					if noexecSelectors[q] {
						t.Errorf("%s uses %s", fset.Position(n.Pos()), q)
					}
					if strings.HasPrefix(q, "syscall.") && !noexecSyscallTypes[strings.TrimPrefix(q, "syscall.")] {
						t.Errorf("%s uses %s", fset.Position(n.Pos()), q)
					}
					if n.Sel.Name == "DialContext" {
						t.Errorf("%s calls a DialContext", fset.Position(n.Pos()))
					}
				case *ast.CompositeLit:
					if q := qualified(n.Type); noexecLiterals[q] {
						t.Errorf("%s builds a %s", fset.Position(n.Pos()), q)
					}
				}
				return true
			})
		}
	}
	if files < 20 || shellFiles != 4 {
		t.Fatalf("read %d files, %d of the shell: the check is not reading the package", files, shellFiles)
	}
}
