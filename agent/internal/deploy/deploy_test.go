package deploy

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
)

func strptr(s string) *string { return &s }

func TestExecuteFileDeployment(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "plant")
	content := []byte("PK\x03\x04 docx bytes")
	d := api.Deployment{
		ID:        "dep1",
		Kind:      "file",
		TargetDir: target,
		Filename:  "quarterly_report.docx",
		Payload:   strptr(base64.StdEncoding.EncodeToString(content)),
	}
	results := Execute([]api.Deployment{d})
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("expected success, got %+v", results)
	}
	got, err := os.ReadFile(filepath.Join(target, "quarterly_report.docx"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("content mismatch: %q", got)
	}
}

func TestExecuteShortcutDeployment(t *testing.T) {
	dir := t.TempDir()
	d := api.Deployment{
		ID:        "dep2",
		Kind:      "shortcut",
		TargetDir: dir,
		Filename:  "abc123.url",
		URL:       strptr("http://gw.example.com/abc123/pixel.gif"),
	}
	results := Execute([]api.Deployment{d})
	if !results[0].OK {
		t.Fatalf("expected success, got %+v", results)
	}
	got, err := os.ReadFile(filepath.Join(dir, "abc123.url"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "URL=http://gw.example.com/abc123/pixel.gif") {
		t.Fatalf("shortcut content wrong: %q", got)
	}
}

func TestExecuteRejectsTraversalAndUnknownKind(t *testing.T) {
	dir := t.TempDir()
	results := Execute([]api.Deployment{
		{ID: "dep3", Kind: "file", TargetDir: dir, Filename: "../evil.txt", Payload: strptr("eA==")},
		{ID: "dep4", Kind: "teleport", TargetDir: dir, Filename: "x"},
	})
	if results[0].OK || !strings.Contains(results[0].Error, "unsafe filename") {
		t.Fatalf("traversal should fail: %+v", results[0])
	}
	if results[1].OK || !strings.Contains(results[1].Error, "unknown deployment kind") {
		t.Fatalf("unknown kind should fail: %+v", results[1])
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "evil.txt")); err == nil {
		t.Fatal("traversal file was written")
	}
}

// The console takes a result error of at most 500 characters and refuses
// the whole heartbeat over that, so the agent would resend it for ever.
func TestExecuteBoundsTheReportedError(t *testing.T) {
	dir := t.TempDir()
	long := "../" + strings.Repeat("\u00e9\u6f22", 300) // 2- and 3-byte runes
	res := Execute([]api.Deployment{{ID: "dep5", Kind: "file", TargetDir: dir, Filename: long, Payload: strptr("eA==")}})[0]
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
