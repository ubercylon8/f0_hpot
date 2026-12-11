package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func sign(t *testing.T, priv ed25519.PrivateKey, m Manifest) []byte {
	t.Helper()
	m.Signature = ""
	canonical, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, canonical)
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyManifest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	UpdatePublicKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { UpdatePublicKey = "" }()

	good := Manifest{
		Version: "1.2.3",
		Files: map[string]struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		}{
			"f0-deception-agent-linux-amd64": {SHA256: "abc", Size: 5},
		},
	}
	signed := sign(t, priv, good)

	if _, err := VerifyManifest(signed); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	// Tamper with version -> signature must fail.
	var tampered map[string]interface{}
	_ = json.Unmarshal(signed, &tampered)
	tampered["version"] = "9.9.9"
	bad, _ := json.Marshal(tampered)
	if _, err := VerifyManifest(bad); err == nil {
		t.Fatal("tampered manifest accepted")
	}
}

// TestCanonicalManifestGolden locks the exact bytes the verifier signs/
// verifies. The TypeScript signer (apps/api/src/release-signing.ts) and
// agent/sign_release.sh MUST produce this identical string — the TS test
// uses the same golden. If this breaks, all three sides changed together.
func TestCanonicalManifestGolden(t *testing.T) {
	m := Manifest{Version: "v1.2.3"}
	m.Files = map[string]struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}{
		"f0-deception-agent-linux-amd64":       {SHA256: "aaaa", Size: 123},
		"f0-deception-agent-windows-amd64.exe": {SHA256: "bbbb", Size: 456},
	}
	m.Signature = ""
	canonical, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"version":"v1.2.3","files":{` +
		`"f0-deception-agent-linux-amd64":{"sha256":"aaaa","size":123},` +
		`"f0-deception-agent-windows-amd64.exe":{"sha256":"bbbb","size":456}` +
		`},"signature":""}`
	if string(canonical) != want {
		t.Fatalf("canonical form drifted:\n got: %s\nwant: %s", canonical, want)
	}
}

func TestVerifyManifestWithoutEmbeddedKey(t *testing.T) {
	UpdatePublicKey = ""
	err := error(nil)
	_, err = VerifyManifest([]byte(`{}`))
	if err == nil || err.Error() != "update: no public key embedded in this build" {
		t.Fatalf("expected no-key error, got %v", err)
	}
}

func TestVerifyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.bin")
	payload := []byte("new-binary-bytes")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256Hex(payload)
	m := &Manifest{
		Version: "1.0.0",
		Files: map[string]struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		}{
			"agent.bin": {SHA256: sum, Size: int64(len(payload))},
		},
	}
	if err := VerifyFile(m, "agent.bin", path); err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(m, "agent.bin", path); err == nil {
		t.Fatal("tampered file accepted")
	}
}

// releaseServer serves a manifest signed with a fresh key for version, and
// the artifact it names. It counts artifact requests and installs the
// public key for the test.
type releaseServer struct {
	url           string
	artifactHits  atomic.Int32
	artifactBytes []byte
}

const testArtifact = "f0-deception-agent-test"

func newReleaseServer(t *testing.T, version string) *releaseServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orig := UpdatePublicKey
	UpdatePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { UpdatePublicKey = orig })

	rs := &releaseServer{artifactBytes: []byte("binary of " + version)}
	m := Manifest{Version: version, Files: map[string]struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}{testArtifact: {SHA256: sha256Hex(rs.artifactBytes), Size: int64(len(rs.artifactBytes))}}}
	signed := sign(t, priv, m)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release-manifest.json":
			_, _ = w.Write(signed)
		case "/" + testArtifact:
			rs.artifactHits.Add(1)
			_, _ = w.Write(rs.artifactBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	rs.url = srv.URL + "/release-manifest.json"
	return rs
}

// runningAs sets the agent's version for the test and puts a stand-in
// binary on disk, returning its path.
func runningAs(t *testing.T, v string) string {
	t.Helper()
	orig := agentVersion
	SetVersion(v)
	t.Cleanup(func() { SetVersion(orig) })
	bin := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(bin, []byte("running binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func assertUnchanged(t *testing.T, bin string, rs *releaseServer) {
	t.Helper()
	if n := rs.artifactHits.Load(); n != 0 {
		t.Errorf("the artifact was requested %d time(s); want none", n)
	}
	got, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "running binary" {
		t.Errorf("the binary on disk changed to %q", got)
	}
}

// A correctly signed but older release must not be installed: that would
// let anyone holding an old signed manifest roll the fleet back to a
// release with known flaws.
func TestAnOlderSignedManifestIsNotApplied(t *testing.T) {
	bin := runningAs(t, "1.10.0")
	rs := newReleaseServer(t, "1.2.0")
	m, err := FetchAndApply(rs.url, testArtifact, bin)
	if m != nil || err != nil {
		t.Fatalf("FetchAndApply = %v, %v; want nil, nil", m, err)
	}
	assertUnchanged(t, bin, rs)
}

func TestTheSameVersionIsNotApplied(t *testing.T) {
	bin := runningAs(t, "v1.2.0")
	rs := newReleaseServer(t, "1.2")
	m, err := FetchAndApply(rs.url, testArtifact, bin)
	if m != nil || err != nil {
		t.Fatalf("FetchAndApply = %v, %v; want nil, nil", m, err)
	}
	assertUnchanged(t, bin, rs)
}

func TestANewerSignedManifestIsApplied(t *testing.T) {
	bin := runningAs(t, "1.10.0")
	rs := newReleaseServer(t, "1.11.0")
	m, err := FetchAndApply(rs.url, testArtifact, bin)
	if err != nil {
		t.Fatalf("FetchAndApply: %v", err)
	}
	if m == nil || m.Version != "1.11.0" {
		t.Fatalf("FetchAndApply returned %+v; want the 1.11.0 manifest", m)
	}
	got, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, rs.artifactBytes) {
		t.Fatalf("the binary holds %q, want %q", got, rs.artifactBytes)
	}
}

// A build whose own version cannot be compared (a development build, or a
// git-describe string) cannot tell forward from back, so it refuses all.
func TestAnUnparseableRunningVersionRefusesEveryManifest(t *testing.T) {
	bin := runningAs(t, "dev")
	rs := newReleaseServer(t, "1.2.0")
	m, err := FetchAndApply(rs.url, testArtifact, bin)
	if m != nil || err == nil {
		t.Fatalf("FetchAndApply = %v, %v; want nil and an error", m, err)
	}
	for _, want := range []string{`"1.2.0"`, `"dev"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
	assertUnchanged(t, bin, rs)
}

func TestAnUnparseableManifestVersionIsRefused(t *testing.T) {
	bin := runningAs(t, "1.0.0")
	rs := newReleaseServer(t, "9.9.9-rc1")
	m, err := FetchAndApply(rs.url, testArtifact, bin)
	if m != nil || err == nil || !strings.Contains(err.Error(), `"9.9.9-rc1"`) {
		t.Fatalf("FetchAndApply = %v, %v; want nil and an error naming the version", m, err)
	}
	assertUnchanged(t, bin, rs)
}
