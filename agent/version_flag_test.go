// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const updatePkg = "github.com/f0rt1ka/f0-deception-agent/internal/update"

func buildAgent(t *testing.T, ldflags string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "agent")
	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", out, ".")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return out
}

func TestVersionFlagReportsTheEmbeddedUpdateKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	want := "version 1.2.3\nupdate-key " + hex.EncodeToString(sum[:])[:16] + "\n"

	bin := buildAgent(t, "-X "+updatePkg+".UpdatePublicKey="+base64.StdEncoding.EncodeToString(pub)+" -X main.version=1.2.3")
	got, err := exec.Command(bin, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestVersionFlagWithoutAnEmbeddedKeySaysNone(t *testing.T) {
	bin := buildAgent(t, "-X main.version=1.2.3")
	got, err := exec.Command(bin, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "version 1.2.3\nupdate-key none\n" {
		t.Fatalf("got %q", got)
	}
}

func TestUpdateKeyFingerprintRejectsUndecodableKeys(t *testing.T) {
	if got := updateKeyFingerprint("not base64!"); got != "invalid" {
		t.Fatalf("got %q", got)
	}
}

// The tag rule lives in check_release_tag.sh, which release.yml runs; this
// runs that same script, so the workflow and the test cannot drift.
func TestReleaseTagCheck(t *testing.T) {
	cases := map[string]bool{
		"v1.2.3":        true,
		"v1":            true,
		"v1.2.3.4":      true,
		"1.2.3":         false,
		"v1.2.3-rc1":    false,
		"v1.2.3.4.5":    false,
		"vx":            false,
		"":              false,
		"v1.2.3\nfoo":   false,
		"v1234567890":   false,
		"v1.1234567890": false,
		"v123456789":    true,
		"v01.002":       true,
	}
	for tag, ok := range cases {
		err := exec.Command("bash", "./check_release_tag.sh", tag).Run()
		if ok && err != nil {
			t.Errorf("%q should pass: %v", tag, err)
		}
		if !ok && err == nil {
			t.Errorf("%q should fail", tag)
		}
	}
}

// sign_release.sh stamps the manifest with the version it is given.
func TestSignReleaseUsesTheGivenVersion(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	if b, err := exec.Command("openssl", "genpkey", "-algorithm", "ed25519", "-out", key).CombinedOutput(); err != nil {
		t.Skipf("openssl cannot make ed25519 keys: %v %s", err, b)
	}
	bin := filepath.Join(dir, "f0-deception-agent-linux-amd64")
	if err := os.WriteFile(bin, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("bin", 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join("bin", "release-manifest.json")
	if _, err := os.Stat(manifest); err == nil {
		t.Skip("bin/release-manifest.json exists; not overwriting a real build")
	}
	t.Cleanup(func() { os.Remove(manifest) })
	cmd := exec.Command("bash", "./sign_release.sh", key, bin)
	cmd.Env = append(os.Environ(), "RELEASE_VERSION=v9.8.7")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sign_release.sh: %v\n%s", err, b)
	}
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"version": "v9.8.7"`) {
		t.Fatalf("manifest: %s", data)
	}
}
