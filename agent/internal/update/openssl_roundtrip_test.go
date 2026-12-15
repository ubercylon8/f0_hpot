package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"testing"
)

// releaseCheckInputs decides what to do when the inputs of the release
// self-check are missing: skip on a developer machine, but fail when the
// release workflow sets F0_REQUIRE_RELEASE_CHECK=1, since a skipped go test
// exits 0 and would let a broken hand-off through.
func releaseCheckInputs(required, haveManifest bool, pubB64 string) (skip, fail string) {
	var missing string
	switch {
	case !haveManifest:
		missing = "no signed manifest present"
	case pubB64 == "":
		missing = "F0_RELEASE_PUB_B64 not set"
	default:
		return "", ""
	}
	if required {
		return "", missing + " (F0_REQUIRE_RELEASE_CHECK=1)"
	}
	return missing, ""
}

func TestReleaseCheckInputs(t *testing.T) {
	cases := []struct {
		required, manifest bool
		pub                string
		skip, fail         bool
	}{
		{false, false, "", true, false},
		{false, true, "", true, false},
		{true, false, "k", false, true},
		{true, true, "", false, true},
		{true, true, "k", false, false},
		{false, true, "k", false, false},
	}
	for _, c := range cases {
		skip, fail := releaseCheckInputs(c.required, c.manifest, c.pub)
		if (skip != "") != c.skip || (fail != "") != c.fail {
			t.Errorf("%+v: skip=%q fail=%q", c, skip, fail)
		}
	}
}

// TestOpensslSignedManifest verifies a manifest signed by sign_release.sh
// (openssl ed25519) passes the agent's verifier. Requires the keypair used
// by sign_release.sh; skipped in CI (covered by TestVerifyManifest).
func TestOpensslSignedManifest(t *testing.T) {
	_, statErr := os.Stat("../../bin/release-manifest.json")
	pubB64 := os.Getenv("F0_RELEASE_PUB_B64")
	switch skip, fail := releaseCheckInputs(os.Getenv("F0_REQUIRE_RELEASE_CHECK") == "1", statErr == nil, pubB64); {
	case fail != "":
		t.Fatal(fail)
	case skip != "":
		t.Skip(skip)
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("bad pub key: %v", err)
	}
	UpdatePublicKey = pubB64
	defer func() { UpdatePublicKey = "" }()

	raw, err := os.ReadFile("../../bin/release-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := VerifyManifest(raw)
	if err != nil {
		t.Fatalf("openssl-signed manifest rejected: %v", err)
	}
	if m.Version == "" || len(m.Files) == 0 {
		t.Fatal("manifest empty")
	}
	_ = exec.Command
}
