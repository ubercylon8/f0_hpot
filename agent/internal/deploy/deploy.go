// Package deploy executes one-shot token deployments delivered via
// heartbeat: plant artifact files or URL shortcuts on this host. Every file
// goes through the host writer (hostwrite.Writer.Create): it is created
// 0600 only where nothing is, or over the agent's own unchanged file, and
// recorded in the manifest.
package deploy

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
)

// Execute plants every deployment through w and collects per-item results
// (reported to the console on a later heartbeat). A nil w refuses them all,
// as a writer without a state directory does.
func Execute(deployments []api.Deployment, w *hostwrite.Writer) []api.DeploymentResult {
	if w == nil {
		w = hostwrite.Unavailable("no state directory")
	}
	results := make([]api.DeploymentResult, 0, len(deployments))
	for _, d := range deployments {
		results = append(results, executeOne(d, w))
	}
	return results
}

// maxResultError is the longest error the console takes in a result. It
// refuses the whole heartbeat over that, and the agent sends a result
// again until it is taken, so a longer one would never be delivered.
const maxResultError = 500

// maxResultNote is the longest note the console takes in a result.
const maxResultNote = 200

// alreadyPresentNote is the note of a deployment whose file was found
// holding exactly its bytes (hostwrite.AlreadyPresent).
const alreadyPresentNote = "already_present: the file was there with these bytes; it was not written"

// boundError cuts msg to at most maxResultError bytes, between two runes.
func boundError(msg string) string {
	if len(msg) <= maxResultError {
		return msg
	}
	cut := maxResultError
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}

func executeOne(d api.Deployment, w *hostwrite.Writer) api.DeploymentResult {
	fail := func(err error) api.DeploymentResult {
		return api.DeploymentResult{ID: d.ID, OK: false, Error: boundError(err.Error())}
	}
	if d.ID == "" || d.Filename == "" || d.TargetDir == "" {
		return fail(fmt.Errorf("incomplete deployment descriptor"))
	}
	// Defense in depth: a filename must never escape the target dir, even
	// though the API sanitizes it too.
	if filepath.Base(d.Filename) != d.Filename {
		return fail(fmt.Errorf("unsafe filename %q", d.Filename))
	}
	dest := filepath.Join(d.TargetDir, d.Filename)

	var data []byte
	switch d.Kind {
	case "file":
		if d.Payload == nil {
			return fail(fmt.Errorf("file deployment without payload"))
		}
		var err error
		data, err = base64.StdEncoding.DecodeString(*d.Payload)
		if err != nil {
			return fail(fmt.Errorf("decode payload: %w", err))
		}
	case "shortcut":
		if d.URL == nil {
			return fail(fmt.Errorf("shortcut deployment without url"))
		}
		data = []byte("[InternetShortcut]\nURL=" + *d.URL + "\n")
	default:
		return fail(fmt.Errorf("unknown deployment kind %q", d.Kind))
	}
	outcome, err := w.Create(dest, data, "deployment:"+d.ID)
	if err != nil {
		var r *hostwrite.Refusal
		if errors.As(err, &r) {
			return fail(r)
		}
		return fail(fmt.Errorf("write %s: %w", dest, err))
	}
	res := api.DeploymentResult{ID: d.ID, OK: true}
	if outcome == hostwrite.AlreadyPresent {
		res.Note = alreadyPresentNote
	}
	return res
}
