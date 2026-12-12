package deploy

import (
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

func strptr(s string) *string { return &s }

// fixture is a host writer whose manifest is in a temporary state
// directory, and an existing directory beside it to deploy into. The paths
// are resolved (on a Mac the temporary directory is behind /var →
// /private/var), so they are the ones the writer records.
type fixture struct {
	keys, target string
	w            *hostwrite.Writer
}

func setup(t *testing.T) *fixture {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{keys: filepath.Join(tmp, "state", "keys"), target: filepath.Join(tmp, "target")}
	for _, d := range []string{f.keys, f.target} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.w = hostwrite.Open(keystore.OpenSized(f.keys, hostwrite.MaxManifestBytes))
	return f
}

// manifest is the entries the writer keeps on disk.
func (f *fixture) manifest(t *testing.T) []hostwrite.Entry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.keys, hostwrite.ManifestName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Entries []hostwrite.Entry }
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("the manifest does not parse: %v", err)
	}
	return m.Entries
}

func fileDeployment(id, dir, name string, data []byte) api.Deployment {
	return api.Deployment{ID: id, Kind: "file", TargetDir: dir, Filename: name, Payload: strptr(base64.StdEncoding.EncodeToString(data))}
}

// existing writes data at p with a modification time an hour back and
// returns what Lstat says of it.
func existing(t *testing.T, p string, data []byte) os.FileInfo {
	t.Helper()
	if err := os.WriteFile(p, data, 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// untouched fails unless p still holds data with the mode and mtime of was.
func untouched(t *testing.T, p string, data []byte, was os.FileInfo) {
	t.Helper()
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatalf("%s now holds %q; want %q", p, got, data)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(was.ModTime()) || fi.Mode() != was.Mode() {
		t.Fatalf("%s: mode %v mtime %v, was %v %v", p, fi.Mode(), fi.ModTime(), was.Mode(), was.ModTime())
	}
}

func TestExecuteFileDeployment(t *testing.T) {
	f := setup(t)
	content := []byte("PK\x03\x04 docx bytes")
	results := Execute([]api.Deployment{fileDeployment("dep1", f.target, "quarterly_report.docx", content)}, f.w)
	if len(results) != 1 || !results[0].OK || results[0].Note != "" {
		t.Fatalf("expected success, got %+v", results)
	}
	got, err := os.ReadFile(filepath.Join(f.target, "quarterly_report.docx"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("content mismatch: %q", got)
	}
}

func TestExecuteShortcutDeployment(t *testing.T) {
	f := setup(t)
	d := api.Deployment{
		ID:        "dep2",
		Kind:      "shortcut",
		TargetDir: f.target,
		Filename:  "abc123.url",
		URL:       strptr("http://gw.example.com/abc123/pixel.gif"),
	}
	results := Execute([]api.Deployment{d}, f.w)
	if !results[0].OK {
		t.Fatalf("expected success, got %+v", results)
	}
	got, err := os.ReadFile(filepath.Join(f.target, "abc123.url"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "URL=http://gw.example.com/abc123/pixel.gif") {
		t.Fatalf("shortcut content wrong: %q", got)
	}
	if e := f.manifest(t); len(e) != 1 || e[0].Origin != "deployment:dep2" {
		t.Fatalf("manifest = %+v", e)
	}
}

func TestExecuteRejectsTraversalAndUnknownKind(t *testing.T) {
	f := setup(t)
	results := Execute([]api.Deployment{
		{ID: "dep3", Kind: "file", TargetDir: f.target, Filename: "../evil.txt", Payload: strptr("eA==")},
		{ID: "dep4", Kind: "teleport", TargetDir: f.target, Filename: "x"},
	}, f.w)
	if results[0].OK || !strings.Contains(results[0].Error, "unsafe filename") {
		t.Fatalf("traversal should fail: %+v", results[0])
	}
	if results[1].OK || !strings.Contains(results[1].Error, "unknown deployment kind") {
		t.Fatalf("unknown kind should fail: %+v", results[1])
	}
	if _, err := os.Stat(filepath.Join(f.target, "..", "evil.txt")); err == nil {
		t.Fatal("traversal file was written")
	}
	if e := f.manifest(t); len(e) != 0 {
		t.Fatalf("a refused deployment was recorded: %+v", e)
	}
}

// The console takes a result error of at most 500 characters and refuses
// the whole heartbeat over that, so the agent would resend it for ever.
func TestExecuteBoundsTheReportedError(t *testing.T) {
	f := setup(t)
	long := "../" + strings.Repeat("\u00e9\u6f22", 300) // 2- and 3-byte runes
	res := Execute([]api.Deployment{{ID: "dep5", Kind: "file", TargetDir: f.target, Filename: long, Payload: strptr("eA==")}}, f.w)[0]
	if res.OK {
		t.Fatalf("want a failure: %+v", res)
	}
	if len(res.Error) > maxResultError {
		t.Fatalf("error is %d bytes, over %d", len(res.Error), maxResultError)
	}
	if len(res.Error) < maxResultError-3 {
		t.Fatalf("error is %d bytes: cut further than one rune needs", len(res.Error))
	}
	if !utf8.ValidString(res.Error) {
		t.Fatalf("cut inside a rune: %q", res.Error[len(res.Error)-8:])
	}
	if !strings.HasPrefix(res.Error, "unsafe filename") {
		t.Fatalf("the start of the message is kept: %q", res.Error[:40])
	}
}

func TestBoundError(t *testing.T) {
	if got := boundError("short"); got != "short" {
		t.Fatalf("a short message is unchanged: %q", got)
	}
	exact := strings.Repeat("a", maxResultError)
	if got := boundError(exact); got != exact {
		t.Fatal("a message of exactly the limit is unchanged")
	}
	// 499 ASCII bytes, then a 3-byte rune that straddles the limit.
	got := boundError(strings.Repeat("a", maxResultError-1) + "\u6f22" + "tail")
	if got != strings.Repeat("a", maxResultError-1) {
		t.Fatalf("want the cut before the straddling rune, got %d bytes", len(got))
	}
}

// Acceptance 6: a deployment over a file the agent did not create is
// refused, and the file keeps its bytes, mode and modification time.
func TestADeploymentOverAFileTheAgentDidNotCreateIsRefusedAndTheFileIsUnchanged(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.target, "report.docx")
	was := existing(t, p, []byte("theirs"))
	res := Execute([]api.Deployment{fileDeployment("dep6", f.target, "report.docx", []byte("ours"))}, f.w)[0]
	if res.OK || !strings.Contains(res.Error, "exists_not_ours") {
		t.Fatalf("want a refusal naming exists_not_ours, got %+v", res)
	}
	untouched(t, p, []byte("theirs"), was)
	if e := f.manifest(t); len(e) != 0 {
		t.Fatalf("recorded %+v", e)
	}
}

func TestADeploymentIsCreated0600AndRecorded(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.target, "budget.xlsx")
	res := Execute([]api.Deployment{fileDeployment("dep7", f.target, "budget.xlsx", []byte("cells"))}, f.w)[0]
	if !res.OK || res.Note != "" || res.Error != "" {
		t.Fatalf("want a plain success, got %+v", res)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	e := f.manifest(t)
	if len(e) != 1 || e[0].Path != p || e[0].Kind != hostwrite.KindCreated || e[0].Origin != "deployment:dep7" {
		t.Fatalf("manifest = %+v; want one created entry for %s from deployment:dep7", e, p)
	}
	if !f.w.Owns(p) {
		t.Fatal("the writer does not own the file it created")
	}
}

// The console may deliver a deployment again (its result was lost): the
// file the agent wrote is found unchanged, and still recorded once.
func TestARedeliveredDeploymentIsUnchanged(t *testing.T) {
	f := setup(t)
	d := fileDeployment("dep8", f.target, "plan.pdf", []byte("%PDF-1.7"))
	for i := 0; i < 2; i++ {
		if res := Execute([]api.Deployment{d}, f.w)[0]; !res.OK || res.Note != "" {
			t.Fatalf("delivery %d: %+v", i+1, res)
		}
	}
	if e := f.manifest(t); len(e) != 1 {
		t.Fatalf("manifest has %d entries; want 1: %+v", len(e), e)
	}
}

// A file that already holds exactly the payload is used as it is: the
// deployment succeeds, says so in its note, and writes nothing.
func TestADeploymentOverAnIdenticalFileSucceedsWithoutWriting(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.target, "same.txt")
	was := existing(t, p, []byte("payload"))
	res := Execute([]api.Deployment{fileDeployment("dep9", f.target, "same.txt", []byte("payload"))}, f.w)[0]
	if !res.OK || !strings.HasPrefix(res.Note, "already_present") || res.Error != "" {
		t.Fatalf("want success with an already_present note, got %+v", res)
	}
	if len(res.Note) > maxResultNote {
		t.Fatalf("note of %d bytes, over %d", len(res.Note), maxResultNote)
	}
	untouched(t, p, []byte("payload"), was)
	e := f.manifest(t)
	if len(e) != 1 || e[0].Kind != hostwrite.KindPresent || e[0].Path != p {
		t.Fatalf("manifest = %+v; want one present entry", e)
	}
	if f.w.Owns(p) {
		t.Fatal("a present file is owned")
	}
}

func TestADeploymentUnderADeniedDirectoryIsRefused(t *testing.T) {
	f := setup(t)
	denied := "/etc"
	if runtime.GOOS == "windows" {
		denied = `C:\Windows`
	}
	name := "f0-deploy-test-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".txt"
	res := Execute([]api.Deployment{fileDeployment("dep10", denied, name, []byte("x"))}, f.w)[0]
	if res.OK || !strings.Contains(res.Error, "denied") {
		t.Fatalf("want a denied refusal, got %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(denied, name)); !os.IsNotExist(err) {
		t.Fatalf("something is at %s: %v", filepath.Join(denied, name), err)
	}
	if e := f.manifest(t); len(e) != 0 {
		t.Fatalf("recorded %+v", e)
	}
}

// A missing target directory is made only inside a home; this one is not
// in a home, so the deployment is refused and nothing is made.
func TestADeploymentToAMissingDirectoryOutsideAHomeMakesNothing(t *testing.T) {
	f := setup(t)
	dir := filepath.Join(f.target, "new", "deeper")
	res := Execute([]api.Deployment{fileDeployment("dep11", dir, "x.txt", []byte("x"))}, f.w)[0]
	if res.OK || !strings.Contains(res.Error, "parent_outside_home") {
		t.Fatalf("want parent_outside_home, got %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(f.target, "new")); !os.IsNotExist(err) {
		t.Fatalf("a directory was made: %v", err)
	}
}

// Without a usable state directory there is no manifest: every deployment
// is refused, and a nil writer is that writer, not a crash.
func TestADeploymentWithoutAWriterIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, w := range []*hostwrite.Writer{nil, hostwrite.Unavailable("no state directory")} {
		res := Execute([]api.Deployment{fileDeployment("dep12", dir, "x.txt", []byte("x"))}, w)[0]
		if res.OK || !strings.Contains(res.Error, "unavailable") {
			t.Fatalf("want unavailable, got %+v", res)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "x.txt")); !os.IsNotExist(err) {
		t.Fatal("a file was written without a manifest")
	}
}

// writeCalls are the functions that write, make, move or remove on the
// host. The package's code may call none of them: every file a deployment
// makes goes through the host writer, which creates only where nothing is.
var writeCalls = map[string]bool{
	"os.WriteFile": true, "os.Create": true, "os.CreateTemp": true, "os.OpenFile": true, "os.NewFile": true,
	"os.Mkdir": true, "os.MkdirAll": true, "os.MkdirTemp": true, "os.Rename": true, "os.Remove": true,
	"os.RemoveAll": true, "os.Chown": true, "os.Lchown": true, "os.Chmod": true, "os.Chtimes": true,
	"os.Truncate": true, "os.Symlink": true, "os.Link": true, "os.OpenRoot": true, "os.OpenInRoot": true,
	"os.CopyFS": true,
}

// writeImports may not be imported by the package's code: each reaches the
// file system other than through package os.
var writeImports = []string{"io/ioutil", "syscall", "golang.org/x/sys"}

// The guard reads the package's own code on every test run, so a direct
// write added to it fails here.
func TestDeploymentsWriteOnlyThroughTheHostWriter(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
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
			for _, bad := range writeImports {
				if path == bad || strings.HasPrefix(path, bad+"/") {
					t.Errorf("%s imports %s", fset.Position(imp.Pos()), path)
				}
			}
			if imp.Name != nil && imp.Name.Name == "." {
				t.Errorf("%s dot-imports %s", fset.Position(imp.Pos()), path)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && writeCalls[local[x.Name]+"."+sel.Sel.Name] {
				t.Errorf("%s uses %s.%s: deployments write only through the host writer", fset.Position(sel.Pos()), local[x.Name], sel.Sel.Name)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no source file was checked")
	}
}
