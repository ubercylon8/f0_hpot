// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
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
	"net/smtp":          "sends mail",
	"log/syslog":        "dials a syslog server",
	"net/rpc":           "dials an RPC server",
	"net/textproto":     "dials a text protocol server",
}

// noexecSyscallTypes are the only names of package syscall the code may
// use: types that read a file's times. Anything else (Exec, ForkExec,
// StartProcess, Syscall) starts or controls a process.
var noexecSyscallTypes = map[string]bool{"Stat_t": true, "Win32FileAttributeData": true}

// noexecSelectors may not be used: each dials somewhere, resolves a name,
// or is a client, dialer or resolver that does. The types are refused
// wherever they appear (a variable, a field, new, a literal). Every
// net.Dial* and net.Lookup* is refused as well (noexecPrefixes).
var noexecSelectors = map[string]bool{
	"tls.Dial": true, "tls.DialWithDialer": true,
	"http.Get": true, "http.Post": true, "http.Head": true, "http.PostForm": true, "http.DefaultClient": true,
	"http.Client": true, "http.Transport": true, "http.DefaultTransport": true,
	"net.Dialer": true, "net.Resolver": true, "net.DefaultResolver": true,
	"gossh.Dial": true, "ssh.Dial": true,
	"os.StartProcess": true,
	// A datagram socket sends to any address it is given: no sensor
	// listens on UDP.
	"net.ListenPacket": true, "net.ListenUDP": true,
}

// noexecMethods may not be called on anything: each sends a datagram to
// an address of the caller's choosing.
var noexecMethods = map[string]bool{"WriteTo": true, "WriteToUDP": true, "WriteMsgUDP": true}

// noexecPrefixes are the families of functions that may not be called.
var noexecPrefixes = []string{"net.Dial", "net.Lookup"}

// noexecShellImports may not be imported by the shell's files: the shell
// answers from memory, so it opens no file, makes no system call, has no
// use for the network, and reads nothing of the host it runs on (its
// users, its CPUs, its system: runtime and its sub-packages).
var noexecShellImports = map[string]bool{
	"os": true, "path/filepath": true, "io/ioutil": true, "syscall": true,
	"golang.org/x/sys/unix": true, "golang.org/x/sys/windows": true,
	"net": true, "net/http": true, "os/user": true,
}

// noexecShellSelectors may not be used by the shell's files: each reads
// the host's time zone.
var noexecShellSelectors = map[string]bool{"time.Local": true, "time.LoadLocation": true}

func TestSensorsRunNoProcessAndDialNothing(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	files, shellFiles := 0, map[string]bool{}
	for _, pkg := range pkgs {
		for fname, file := range pkg.Files {
			files++
			if noexecShellFile(fname) {
				shellFiles[filepath.Base(fname)] = true
			}
			for _, f := range noexecFile(fset, fname, file) {
				t.Errorf("%s %s", f.at, f.what)
			}
		}
	}
	if files < 20 || len(shellFiles) < 9 {
		t.Fatalf("read %d files, %d of the shell: the check is not reading the package", files, len(shellFiles))
	}
	// Every shell*.go is read as the shell's, whatever its build tags.
	all, err := filepath.Glob("shell*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		if !strings.HasSuffix(f, "_test.go") && !shellFiles[f] {
			t.Errorf("%s was not read as one of the shell's files", f)
		}
	}
}

// noexecShellFile reports whether fname is one of the shell's files, which
// answer from memory and so may not even open a file.
func noexecShellFile(fname string) bool {
	return strings.HasPrefix(filepath.Base(fname), "shell")
}

// noexecFinding is a use the check refuses, and where it is.
type noexecFinding struct {
	at   token.Position
	what string
}

// noexecFile answers every use in file that the package may not make.
func noexecFile(fset *token.FileSet, fname string, file *ast.File) []noexecFinding {
	var found []noexecFinding
	add := func(n ast.Node, format string, args ...interface{}) {
		found = append(found, noexecFinding{fset.Position(n.Pos()), fmt.Sprintf(format, args...)})
	}
	shell := noexecShellFile(fname)
	// The local names of the imports, so an alias is caught.
	local := map[string]string{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if why, banned := noexecImports[path]; banned {
			add(imp, "imports %s, which %s", path, why)
		}
		if shell && (noexecShellImports[path] || path == "runtime" || strings.HasPrefix(path, "runtime/")) {
			add(imp, "the shell imports %s", path)
		}
		// A dot-import would let a banned name be called unqualified.
		if imp.Name != nil && imp.Name.Name == "." {
			add(imp, "dot-imports %s", path)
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
				add(n, "uses %s", q)
			}
			for _, p := range noexecPrefixes {
				if strings.HasPrefix(q, p) {
					add(n, "uses %s", q)
				}
			}
			if strings.HasPrefix(q, "syscall.") && !noexecSyscallTypes[strings.TrimPrefix(q, "syscall.")] {
				add(n, "uses %s", q)
			}
			if n.Sel.Name == "DialContext" {
				add(n, "calls a DialContext")
			}
			if noexecMethods[n.Sel.Name] {
				add(n, "calls a %s", n.Sel.Name)
			}
			if shell && noexecShellSelectors[q] {
				add(n, "the shell uses %s", q)
			}
			// t.Local() converts to the host's time zone.
			if shell && q == "" && n.Sel.Name == "Local" {
				add(n, "the shell calls a Local")
			}
		}
		return true
	})
	return found
}

// The check itself refuses each banned form: every line marked "want" in
// these sources is found, and no other.
func TestNoexecFindsEveryBannedForm(t *testing.T) {
	sources := map[string]string{
		// A sensor's own file: it may listen and serve HTTP, but builds no
		// dialer, resolver or client and looks up no name.
		"tcp_canary.go": `package sensors

import (
	"context"
	"net"
	"net/http"
	"net/smtp" // want: sends mail
	"log/syslog" // want: dials a syslog server
	"net/rpc" // want: a client dials
	"net/textproto" // want: dials
	. "strings" // want: a dot-import hides what is called
)

var _ = smtp.SendMail
var _ = syslog.Dial
var _ = rpc.Dial
var _ = textproto.Dial

var _ = HasPrefix
var dialer net.Dialer   // want
var resolver = &net.Resolver{} // want
var client *http.Client // want
var transport = http.Transport{} // want

func canary(ctx context.Context) {
	_, _ = net.Listen("tcp", "127.0.0.1:0")
	_ = http.ListenAndServe
	_, _ = net.LookupHost("example.test") // want
	_, _ = net.LookupIP("example.test") // want
	_, _ = net.DefaultResolver.LookupHost(ctx, "example.test") // want
	_, _ = net.DialIP("ip4:1", nil, nil) // want
	_, _ = net.Dial("tcp", "198.51.100.7:1") // want
	_ = new(net.Dialer) // want
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0") // want
	_, _ = net.ListenUDP("udp", nil) // want
	_, _ = pc.WriteTo(nil, nil) // want
	var u *net.UDPConn
	_, _ = u.WriteToUDP(nil, nil) // want
	_, _, _ = u.WriteMsgUDP(nil, nil, nil) // want
	_, _ = u.Write(nil)
}
`,
		// A shell file answers from memory: no network, no system calls.
		"shell_canary.go": `package sensors

import (
	"net" // want
	web "net/http" // want
	"golang.org/x/sys/unix" // want
	"os/user" // want
	"runtime" // want
	"runtime/debug" // want
	"time"
)

var _ = net.ParseIP
var _ = web.StatusOK
var _ = unix.Getpid
var _, _ = user.Current()
var _ = runtime.NumCPU()
var _ = debug.Stack
var _ = time.Local // want
var _, _ = time.LoadLocation("UTC") // want
var _ = time.Now().Local() // want
var _ = time.Now().UTC()
`,
	}
	for name, src := range sources {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		found := map[int][]string{}
		for _, f := range noexecFile(fset, name, file) {
			found[f.at.Line] = append(found[f.at.Line], f.what)
		}
		for i, line := range strings.Split(src, "\n") {
			want := strings.Contains(line, "// want")
			if got := found[i+1]; want != (len(got) > 0) {
				t.Errorf("%s:%d %q: found %q", name, i+1, strings.TrimSpace(line), got)
			}
		}
	}
}
