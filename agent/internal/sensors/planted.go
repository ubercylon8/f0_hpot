package sensors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
)

// PlantedCredentialSensor drops a bait credentials file (e.g. a fake
// "passwords.txt" or .env) on disk and polls its atime/mtime. Any access
// is reported as a high-severity hit.
//
// The file is planted through the host writer (hostwrite.Writer.Create):
// created 0600 only where nothing is, or over the sensor's own unchanged
// file, and recorded in the manifest. A file the agent did not create is
// watched only when it holds exactly the content (already_present, as an
// earlier release left it); any other is refused, and the refusal is the
// sensor's error: nothing is armed or watched.
//
// v1 uses polling (portable, no syscalls/ETW); atime depends on the
// filesystem being mounted with relatime/strictatime — mtime catches
// modification, ctime catches a change of the metadata (reported at
// medium, as bait_file_metadata_changed, when the bytes are as planted and
// neither mtime nor size moved; at high, as a modification, otherwise).
type PlantedCredentialSensor struct{}

func (PlantedCredentialSensor) Name() string { return "planted_credential" }

func (PlantedCredentialSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	path := str(cfg, "path", "")
	if path == "" {
		return logAndErr("planted_credential requires 'path'")
	}
	tokenID := str(cfg, "token_id", "")
	label := str(cfg, "label", path)
	interval := time.Duration(intVal(cfg, "interval_seconds", 5)) * time.Second

	content := str(cfg, "content", defaultBaitContent(label))
	origin := "sensor:planted_credential"
	if id, ok := cfg["breadcrumb_id"].(string); ok && id != "" {
		origin = "breadcrumb:" + id
	}
	w := hostWriter()
	rec := recordFrom(ctx)
	// A file the agent planted and that is gone now was deleted (reported
	// then, and the sensor stopped): starting again (its configuration
	// changed, or it is started again after that failure) plants it again.
	// That is said in the log, and the sensor shows failed until it is
	// planted.
	replant := false
	if w.Owns(path) {
		if g, err := w.Gone(path); err == nil && g {
			replant = true
			if rec != nil {
				rec.fail(path + " was deleted; planting it again")
			}
		}
	}
	outcome, err := plant(ctx, w, path, []byte(content), origin, interval)
	if err != nil {
		return err // the sensor fails with it (logged by its runner), and the heartbeat says so
	}
	if outcome == "" {
		return nil // stopped while waiting for the file to be free
	}
	if replant && outcome == hostwrite.Created {
		log.Printf("[planted_credential] %s had been deleted; planted again (the sensors were started again)", path)
		if rec != nil {
			rec.resume()
		}
	}

	triggerAt := func(severity string, detail map[string]interface{}) {
		report(Trigger{Sensor: "planted_credential", TokenID: tokenID, Severity: severity, Detail: detail, SeenAt: time.Now().UTC()})
	}
	trigger := func(detail map[string]interface{}) { triggerAt("high", detail) }

	// The watch has two states. Armed: the file is the one planted, and
	// its signature is compared at every interval. Not armed: the file
	// answered a refusal, or could not be armed; each interval the sensor
	// tries to arm it again (one look, never a new plant: whatever is at
	// the path now is not the agent's to write over).
	//
	// A refusal that says the file is not what was planted (a second link,
	// or a link or a FIFO in its place: not_regular; other bytes:
	// changed_since_written; no longer recorded: exists_not_ours) is
	// tampering: reported once as bait_file_touched, modified, with the
	// refusal named, and the sensor shows failed with it. The same refusal
	// again is not reported again; another reason is, at most once a look,
	// since there is one look an interval. When the file is as planted
	// again, the sensor shows running and watches again (one log line). A
	// file that is gone is bait_file_deleted, once, and the sensor ends: a
	// deleted bait is evidence, and it is not planted again by the sensor
	// (changing the sensor in the console, or disabling and enabling it,
	// plants it again; saving it unchanged does not restart it).
	tampered, failedWith := "", ""
	fail := func(msg string) {
		if msg != failedWith {
			failedWith = msg
			if rec != nil {
				rec.fail(msg)
			}
		}
	}
	// tamper notes the refusal err (its reason, reason): on a change from
	// intact, or to another reason, it is reported once, as detail with the
	// refusal named; the sensor shows failed with it.
	tamper := func(reason string, err error, detail map[string]interface{}) {
		if reason != tampered {
			tampered = reason
			log.Printf("[planted_credential] %s is no longer the file planted (%s); the sensor looks again every %s", path, reason, interval)
			detail["refusal"] = reason
			trigger(detail)
		}
		fail(err.Error())
	}
	// gone reports err when it says the file is gone (the sensor then
	// ends), and notes a tampering refusal; it says whether to end.
	gone := func(err error) bool {
		if errors.Is(err, fs.ErrNotExist) {
			// Bait gone: reported once, and the sensor stops. A deleted bait
			// is evidence and is not planted again by the sensor; nothing
			// watches the path now, and the state says so (the console
			// shows the breadcrumb refused) until the sensor is changed, or
			// disabled and enabled.
			trigger(map[string]interface{}{"event": "bait_file_deleted", "label": label, "path": path})
			msg := path + " was deleted; the sensor stopped: change the sensor, or disable and enable it, to plant it again"
			log.Printf("[planted_credential] %s", msg)
			failedWith = ""
			fail(msg)
			return true
		}
		if reason := tamperReason(err); reason != "" {
			tamper(reason, err, map[string]interface{}{"event": "bait_file_touched", "access": "bait_file_modified", "label": label, "path": path})
			return false
		}
		fail(fmt.Sprintf("cannot watch %s: %v", path, err))
		return false
	}
	// arm arms the file and takes its signature, probing first (at the
	// start) whether reads move its access time.
	arm := func(probe bool) (string, error) {
		// Arm the trap even when the file already existed (unchanged since
		// a previous run, or present with exactly these bytes): it has
		// whatever atime it happens to have, and relatime only refreshes
		// atime when it is older than mtime. Without this the sensor
		// silently never fires. Arming moves the access time only; no byte
		// is written.
		if err := armAtime(w, path); err != nil {
			return "", err
		}
		if probe {
			// Ask the filesystem whether it will actually report reads,
			// rather than assuming. This catches noatime mounts on Linux and
			// the NTFS last-access updates that Windows disables by default
			// — cases where the sensor still detects writes and deletions
			// but is blind to the read it exists to catch. Probing beats
			// guessing from GOOS.
			if !readsAreDetectable(w, path) {
				log.Printf("[planted_credential] WARNING: reads of %s cannot be detected on this "+
					"filesystem (atime is not updated on read) — writes and deletion still alert. "+
					"On Windows: fsutil behavior set disablelastaccess 0. On Linux: check for a "+
					"noatime mount.", path)
			}
			// The probe read the file itself, so re-arm before taking the
			// baseline.
			if err := armAtime(w, path); err != nil {
				return "", err
			}
		}
		return statSignature(w, path)
	}

	if outcome == hostwrite.Created {
		// Backdate mtime so relatime mounts (the Linux default) will
		// update atime on the very next read: relatime refreshes atime
		// only when it is older than mtime.
		old := time.Now().Add(-48 * time.Hour)
		if err := w.SetTimes(path, old, old); err != nil {
			log.Printf("[planted_credential] WARNING: cannot backdate %s (%v)", path, err)
		}
		log.Printf("[planted_credential] planted bait at %s", path)
	}
	baseline, err := arm(true)
	armed := err == nil
	if !armed && gone(err) {
		return nil
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if !armed {
			b, err := arm(false)
			if err != nil {
				if gone(err) {
					return nil
				}
				continue
			}
			baseline, armed = b, true
			if failedWith != "" {
				log.Printf("[planted_credential] %s is as planted again; the sensor watches it", path)
			}
			tampered, failedWith = "", ""
			if rec != nil {
				rec.resume()
			}
			continue
		}
		cur, err := statSignature(w, path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || tamperReason(err) != "" {
				if gone(err) {
					return nil
				}
				armed = false
			}
			continue // in use, or a transient error: the next tick looks again
		}
		if cur != baseline {
			// Only the access time moved => the file was read, not written.
			// Worth distinguishing: a read is the classic
			// credential-harvesting signal, a write is tampering. A moved
			// change time with the modification time and size as before is
			// a change of the metadata only (mode, owner, ACL, attributes:
			// management, backup and antivirus tools do this), once the
			// bytes are found to be as planted below.
			kind := changeKind(baseline, cur)
			access := "bait_file_read"
			if kind != "read" {
				access = "bait_file_modified"
			}
			detail := map[string]interface{}{
				"event":  "bait_file_touched",
				"access": access,
				"label":  label,
				"path":   path,
				"before": baseline,
				"after":  cur,
			}
			// Every change is checked through the writer at once: re-arming
			// hashes the bytes on a handle checked to be the recorded file,
			// and is needed anyway after a read (under relatime the kernel
			// will not refresh atime again until it is older than mtime, so
			// without it the sensor detects the first read and then goes
			// blind for up to 24 hours). A file whose bytes or identity are
			// no longer what was planted is one incident: this one, as
			// modified, with the refusal named; the sensor then shows failed
			// and looks again every interval.
			armErr := armAtime(w, path)
			if reason := tamperReason(armErr); reason != "" {
				detail["access"] = "bait_file_modified"
				log.Printf("[planted_credential] %s bait_file_modified (%s -> %s)", label, baseline, cur)
				tamper(reason, armErr, detail)
				armed = false
				continue
			}
			severity := "high"
			if kind == "metadata" && armErr == nil {
				// The bytes were hashed as planted (re-arming checks them),
				// and neither the modification time nor the size moved: not
				// a modification. Reported once, below a read or a write.
				access, severity = "bait_file_metadata_changed", "medium"
				detail = map[string]interface{}{
					"event":  "bait_file_metadata_changed",
					"label":  label,
					"path":   path,
					"before": baseline,
					"after":  cur,
				}
			}
			log.Printf("[planted_credential] %s %s (%s -> %s)", label, access, baseline, cur)
			if s, err := statSignature(w, path); err == nil {
				cur = s
			}
			baseline = cur
			triggerAt(severity, detail)
			if errors.Is(armErr, fs.ErrNotExist) {
				gone(armErr)
				return nil
			}
		}
	}
}

// tamperReason is the reason of a refusal that says the planted file is
// not what was planted: a second link, or a link or a FIFO in its place
// (not_regular), other bytes (changed_since_written), no longer recorded
// (exists_not_ours); "" for any other error.
func tamperReason(err error) string {
	var r *hostwrite.Refusal
	if errors.As(err, &r) && (r.Reason == "not_regular" || r.Reason == "changed_since_written" || r.Reason == "exists_not_ours") {
		return r.Reason
	}
	return ""
}

// plant creates the bait file through w. A file the agent planted that
// cannot be read or replaced now (in_use: another program holds it, or its
// access is denied) is tried again every interval (at least a second)
// until it can be, or the sensor is stopped (then the outcome is ""):
// meanwhile the sensor's state is failed with the writer's text, set and
// logged when the text changes, not on every try; once planted it is
// running again. Any other refusal is returned.
func plant(ctx context.Context, w *hostwrite.Writer, path string, data []byte, origin string, every time.Duration) (hostwrite.Outcome, error) {
	every = max(every, time.Second)
	rec := recordFrom(ctx)
	waiting := ""
	for {
		outcome, err := w.Create(path, data, origin)
		var r *hostwrite.Refusal
		if err == nil || !errors.As(err, &r) || r.Reason != "in_use" {
			if err == nil && waiting != "" {
				log.Printf("[planted_credential] %s can be used again; the sensor runs", path)
				if rec != nil {
					rec.resume()
				}
			}
			return outcome, err
		}
		if msg := fmt.Sprintf("%v (the sensor tries again every %s)", err, every); msg != waiting {
			waiting = msg
			log.Printf("[planted_credential] %s", msg)
			if rec != nil {
				rec.fail(msg)
			}
		}
		select {
		case <-ctx.Done():
			return "", nil
		case <-time.After(every):
		}
	}
}

// statSignature covers access time as well as modification time: the point
// of a planted credential is to catch someone *reading* it, and a read moves
// only atime. (The sensor backdates atime when planting so the first read
// registers even under relatime.) Where atime is unavailable — Windows, or a
// noatime mount — atimeOf returns "" and this degrades to mtime-only. The
// size and the change time are in it too (st_ctime on unix, ChangeTime of
// FILE_BASIC_INFO on Windows: set by the system only), so a rewrite whose
// times were put back still shows, whatever its size. The sensor's own
// SetTimes moves the change time too: it takes a new baseline after. The
// file is described through the writer, which reads none of its bytes and
// follows no link.
func statSignature(w *hostwrite.Writer, path string) (string, error) {
	st, err := w.Stat(path)
	if err != nil {
		return "", err
	}
	ctime := ""
	if c, ok := hostwrite.ChangeTime(st); ok {
		ctime = c.UTC().Format(time.RFC3339Nano)
	}
	return st.ModTime().UTC().Format(time.RFC3339Nano) + "|" + atimeOf(st) + "|" + strconv.FormatInt(st.Size(), 10) + "|" + ctime, nil
}

func defaultBaitContent(label string) string {
	return "# " + label + "\n" +
		"# DO NOT SHARE\n" +
		"vpn.corp.example.com: admin / Summer2026!\n" +
		"jira.corp.example.com: svc-backup / Xk9#mP2$vL8q\n" +
		"db-primary: postgres / Zr4!nW7@bF1d\n"
}

func logAndErr(msg string) error {
	log.Printf("config error: %s", msg)
	return errConfig(msg)
}

type configError string

func (e configError) Error() string { return string(e) }

func errConfig(msg string) error { return configError(msg) }

// mtimePart returns the modification-time half of a statSignature.
func mtimePart(sig string) string {
	if i := strings.IndexByte(sig, '|'); i >= 0 {
		return sig[:i]
	}
	return sig
}

// changeKind says how two differing signatures (mtime|atime|size|ctime)
// differ: "read" when the access time alone moved, "metadata" when the
// change time moved and neither the modification time nor the size did
// (the access time may have moved too), "modified" otherwise. Whether the
// bytes are still as planted is for the caller to check.
func changeKind(a, b string) string {
	x, y := strings.Split(a, "|"), strings.Split(b, "|")
	if len(x) != 4 || len(y) != 4 || x[0] != y[0] || x[2] != y[2] {
		return "modified"
	}
	if x[3] == y[3] {
		if x[1] != y[1] {
			return "read"
		}
		return "modified"
	}
	return "metadata"
}

// armAtime pushes atime behind mtime so the next read is guaranteed to
// move it, which is what relatime keys off. mtime is preserved exactly:
// changing it would look like tampering and would flip the sensor's
// read-vs-modified classification. The times are set through the writer,
// on a handle checked to be the recorded file with its recorded bytes.
func armAtime(w *hostwrite.Writer, path string) error {
	st, err := w.Stat(path)
	if err != nil {
		return err
	}
	mtime := st.ModTime()
	if err := w.SetTimes(path, mtime.Add(-1*time.Hour), mtime); err != nil {
		// Worth shouting about: an unarmed trap looks identical to a quiet
		// one. A read-only mount (or over-tight service hardening) silently
		// turns this sensor into decoration. A refusal (the file is not
		// what was planted) is the watch's to report, not logged here.
		var r *hostwrite.Refusal
		if !errors.As(err, &r) {
			log.Printf("[planted_credential] WARNING: cannot arm %s (%v) — reads of this bait will NOT be detected", path, err)
		}
		return err
	}
	return nil
}

// readsAreDetectable reports whether reading the file moves its access
// time on this filesystem. It arms the file, reads one byte of it through
// the writer, and looks: an empirical answer, valid on any platform and any
// mount option.
func readsAreDetectable(w *hostwrite.Writer, path string) bool {
	if armAtime(w, path) != nil {
		return false
	}
	before, err := statSignature(w, path)
	if err != nil {
		return false
	}
	if w.ReadProbe(path) != nil {
		return false
	}
	after, err := statSignature(w, path)
	if err != nil {
		return false
	}
	return after != before
}
