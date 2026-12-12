// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"net"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The console seals a captured credential at ingest, but the agent's own
// log is a file on the host: the password must not land there.
func TestSSHPasswordIsNotLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	pw := fmt.Sprintf("pw-%d-%s", time.Now().UnixNano(), strings.Repeat("z", 5))
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 40000}
	var got []Trigger
	recordSSHPassword("root", pw, remote, "SSH-2.0-test", "tok1", func(tr Trigger) { got = append(got, tr) })

	if strings.Contains(buf.String(), pw) {
		t.Fatalf("the agent log holds the password:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), fmt.Sprintf("pass_len=%d", len(pw))) {
		t.Fatalf("the log line does not give pass_len=%d:\n%s", len(pw), buf.String())
	}
	if len(got) != 1 {
		t.Fatalf("reported %d trigger(s), want 1", len(got))
	}
	tr := got[0]
	if tr.Detail["password"] != pw {
		t.Fatalf("the reported trigger's password = %v, want the attempted one", tr.Detail["password"])
	}
	if tr.Sensor != "ssh" || tr.TokenID != "tok1" || tr.Severity != "high" ||
		tr.Detail["event"] != "credential_attempt" || tr.Detail["user"] != "root" ||
		tr.Detail["source_ip"] != "192.0.2.7" || tr.Detail["client_version"] != "SSH-2.0-test" {
		t.Fatalf("trigger = %+v", tr)
	}
}

// notCredentials are event-detail keys that match credentialKey but hold
// no credential.
var notCredentials = map[string]string{
	"password_len": "the length of the HTTP login form's password, not the password",
	// A flag on an SSH command event: a password it delivered past the
	// ninth was masked and not reported.
	"password_not_captured": "a flag, true when a password the command delivered was masked and not reported",
	// The SSH shell's tables of commands and options (shell_*.go) are map
	// literals: their keys name commands, not event details.
	"passwd":     "the passwd command, in the SSH shell's command table",
	"chpasswd":   "the chpasswd command, in the SSH shell's command table",
	"hash":       "bash's hash builtin, in the SSH shell's table of builtins",
	"--password": "a wget option the SSH shell skips over with its value",
}

var credentialKey = regexp.MustCompile(`(?i)pass|secret|hash|cred|ntlm|key|token`)

// A sensor that starts sending a credential under a new key would bypass
// the console's sealing, which only knows the listed names. Every key that
// looks like one must be listed, or allowed above with a reason.
func TestSensorsEmitNoUnlistedCredentialField(t *testing.T) {
	keys := detailKeys(t)
	for _, must := range []string{"password", "hashcat", "password_len"} {
		if _, ok := keys[must]; !ok {
			t.Fatalf("the scan did not find %q, which the sensors emit; it is not reading what they send", must)
		}
	}
	listed := map[string]bool{}
	for _, f := range CapturedFields {
		listed[f] = true
	}
	for key, at := range keys {
		if !credentialKey.MatchString(key) || listed[key] {
			continue
		}
		if _, ok := notCredentials[key]; ok {
			continue
		}
		t.Errorf("%s: detail key %q looks like a credential but is not in CapturedFields (if it holds one, add it there and to CAPTURED_CREDENTIAL_FIELDS in packages/shared/src/security.ts; if not, to notCredentials with what it holds)", at, key)
	}
}

// detailKeys returns every string key of a map literal, and every string
// index assigned to, in the package's non-test files, with where it is.
func detailKeys(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	add := func(e ast.Expr) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatalf("%s: %v", fset.Position(lit.Pos()), err)
		}
		keys[s] = fset.Position(lit.Pos()).String()
	}
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CompositeLit:
					if _, ok := n.Type.(*ast.MapType); ok {
						for _, elt := range n.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								add(kv.Key)
							}
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if ix, ok := lhs.(*ast.IndexExpr); ok {
							add(ix.Index)
						}
					}
				}
				return true
			})
		}
	}
	return keys
}

// The console's list and the agent's list are one list kept in two
// languages.
func TestCapturedFieldsMatchTheSharedList(t *testing.T) {
	const path = "../../../packages/shared/src/security.ts"
	src, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		// A missing file must fail, not skip: a skipped comparison would
		// let the two lists drift apart unnoticed.
		t.Fatalf("%s is missing: the shared list cannot be compared", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	const marker = "CAPTURED_CREDENTIAL_FIELDS = ["
	i := bytes.Index(src, []byte(marker))
	if i < 0 {
		t.Fatalf("%s has no %q", path, marker)
	}
	rest := src[i+len(marker):]
	end := bytes.IndexByte(rest, ']')
	if end < 0 {
		t.Fatalf("%s: the CAPTURED_CREDENTIAL_FIELDS array is not closed", path)
	}
	var shared []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllSubmatch(rest[:end], -1) {
		shared = append(shared, string(m[1]))
	}
	got := append([]string(nil), CapturedFields...)
	sort.Strings(got)
	sort.Strings(shared)
	if !reflect.DeepEqual(got, shared) {
		t.Fatalf("CapturedFields = %v, CAPTURED_CREDENTIAL_FIELDS = %v; keep them in step", CapturedFields, shared)
	}
}
