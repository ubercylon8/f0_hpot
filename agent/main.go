// f0-deception-agent: endpoint agent running honeypot sensors and local
// canary detectors, managed by the f0_deception console.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/config"
	"github.com/f0rt1ka/f0-deception-agent/internal/deploy"
	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	"github.com/f0rt1ka/f0-deception-agent/internal/sensors"
	"github.com/f0rt1ka/f0-deception-agent/internal/spool"
	"github.com/f0rt1ka/f0-deception-agent/internal/update"
)

var version = "0.1.0-dev"

// processStart is when this process started: the decoy epoch when none is
// stored (openKeys).
var processStart = time.Now()

// updateKeyLine is the --version fingerprint: "none" when no key is embedded,
// "invalid" when the updater would refuse the embedded key.
func updateKeyLine() string {
	if !update.HasKey() {
		return "none"
	}
	fp, err := update.KeyFingerprint()
	if err != nil {
		return "invalid"
	}
	return fp
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	serverURL := flag.String("server", "", "console API base URL (enrollment)")
	enrollToken := flag.String("enroll", "", "one-time enrollment token (enrollment)")
	install := flag.Bool("install", false, "install as a system service")
	uninstall := flag.Bool("uninstall", false, "remove the system service")
	showVersion := flag.Bool("version", false, "print the version and the embedded update key fingerprint, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("version %s\nupdate-key %s\n", version, updateKeyLine())
		return
	}

	if *uninstall {
		if err := uninstallService(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		log.Println("service removed")
		return
	}

	if procs, why := agentProcs(runtime.NumCPU(), runtime.GOMAXPROCS(0), os.Getenv("GOMAXPROCS")); procs > 0 {
		runtime.GOMAXPROCS(procs)
		log.Printf("using %d of %d processors (%s)", procs, runtime.NumCPU(), why)
	} else {
		log.Printf("using %d of %d processors (%s)", runtime.GOMAXPROCS(0), runtime.NumCPU(), why)
	}

	state, err := config.Load()
	if err != nil {
		log.Fatalf("load state: %v", err)
	}

	if *enrollToken != "" {
		if *serverURL == "" {
			log.Fatal("--enroll requires --server")
		}
		host, _ := os.Hostname()
		id, key, err := api.Enroll(*serverURL, *enrollToken, host, runtime.GOOS+"/"+runtime.GOARCH, version)
		var refused *api.EnrollRefusedError
		if errors.As(err, &refused) {
			log.Fatalf("Enrollment refused: %s", refused.Message)
		}
		if err != nil {
			log.Fatalf("enrollment failed: %v", err)
		}
		state.ServerURL = *serverURL
		state.AgentID = id
		state.AgentKey = key
		if err := config.Save(state); err != nil {
			log.Fatalf("persist state: %v", err)
		}
		log.Printf("enrolled as %s; state saved", id)
	}

	if *install {
		if !state.Enrolled() {
			log.Fatal("--install requires prior enrollment (--server/--enroll)")
		}
		if err := installService(); err != nil {
			log.Fatalf("install: %v", err)
		}
		log.Println("service installed and started")
		return
	}

	if !state.Enrolled() {
		log.Fatal("not enrolled; run with --server <url> --enroll <token>")
	}

	// Launched by the Windows SCM: run under the service control dispatcher
	// so stop and shutdown requests are answered. Always false elsewhere.
	if isWindowsService() {
		if err := runAsService(state); err != nil {
			log.Fatalf("service: %v", err)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runAgent(ctx, state)
}

// runAgent is the heartbeat/sensor loop. It returns when ctx is cancelled, so
// the foreground process and the Windows service share one code path.
func runAgent(ctx context.Context, state config.State) {
	client := api.New(state.ServerURL, state.AgentID, state.AgentKey)
	client.Version = version

	// Every trigger goes to the on-disk spool first and is sent from there,
	// so a host cut off from the console keeps its evidence. The sender is
	// a child of ctx so retirement can stop it without stopping the agent.
	sp := openSpool()
	sendCtx, stopSending := context.WithCancel(ctx)
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		sp.Run(sendCtx, client.ReportIncident)
	}()
	// On the way out (after the sensors stop: defers run last-first) give
	// the sender a moment to save the overflow counts. Triggers themselves
	// are already on disk; a send in flight is simply retried next start.
	defer func() {
		stopSending()
		select {
		case <-sendDone:
		case <-time.After(2 * time.Second):
		}
	}()

	report := func(t sensors.Trigger) { sp.Put(incidentFor(t)) }

	sensors.Register(sensors.HTTPLoginSensor{})
	sensors.Register(sensors.SSHSensor{})
	sensors.Register(sensors.SMBSensor{})
	sensors.Register(sensors.RDPSensor{})
	sensors.Register(sensors.PlantedCredentialSensor{})
	sensors.Register(sensors.FileWatchSensor{})
	sensors.Register(sensors.WinlogSensor{})
	// Every file the console can make this agent write (a deployment, a
	// planted file) goes through one writer, its manifest kept with the
	// keys; removals too.
	work := &hostWork{hw: openHostWriter(openKeys())}
	sensors.SetHostWriter(work.hw)
	defer sensors.StopAll()
	update.SetVersion(version)

	// os.Args[0] is whatever the caller typed; resolve the real path so the
	// updater stages next to (and replaces) the actual binary.
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	update.CleanupOld(self)

	poll := 60 * time.Second
	var currentSpecs []api.SensorSpec
	var hold decoyHold
	for {
		if ctx.Err() != nil {
			log.Println("shutting down")
			return
		}
		_, err := work.beat(client, toAPIStates(sensors.States()), func(ans api.HeartbeatAnswer) []api.SensorSpec {
			if ans.Interval > 0 {
				poll = time.Duration(ans.Interval) * time.Second
			}
			currentSpecs = syncSensors(currentSpecs, hold.set(currentSpecs, ans.Sensors, client.DecoysAwaited(), failedSensors(sensors.States())), state.AgentID, report)
			return currentSpecs
		})
		switch {
		case err == nil:
			// Done in beat: the results sent are cleared, the sensors
			// synced, then the answer's deployments made and removals done.
		case errors.Is(err, api.ErrRevoked):
			// Retired from the console. Shut the honeypots down: leaving
			// them listening would mean a host that looks defended while
			// every detection is silently rejected.
			//
			// Deliberately not self-uninstalling. A console compromise
			// would otherwise be able to wipe the fleet and destroy
			// evidence, and an API restored from an older backup would
			// tell healthy agents they are unknown. Going dormant is
			// recoverable; deleting yourself is not.
			//
			// The sender stops with the sensors. Spooled triggers stay on
			// disk: a re-enrolled agent sends them, a retired one prunes
			// them hourly below as they pass MaxAge.
			sensors.StopAll()
			stopSending()
			log.Printf("this agent was retired from the console: %v", err)
			log.Printf("sensors stopped. To remove the service from this host, run: %s --uninstall", self)
			log.Printf("to put it back to work, re-enroll: %s --server <url> --enroll <token>", self)
			// Stay alive and idle rather than exiting: the service manager
			// would only restart us into the same state, and a crash loop
			// buries the message above. While idle, keep ageing the spool
			// out hourly: it holds captured credentials in clear, and they
			// must not outlive MaxAge just because the sender stopped.
			prune := time.NewTicker(time.Hour)
			defer prune.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-prune.C:
					sp.Prune()
				}
			}
		case errors.Is(err, api.ErrHeartbeatTooLarge):
			// The client said so when it started; said on every beat it
			// would bury the rest of the log.
		default:
			log.Printf("heartbeat failed, retrying in %s: %v", poll, err)
		}
		// Signed self-update check (no-op without embedded public key).
		if updateURL := os.Getenv("F0_UPDATE_MANIFEST_URL"); updateURL != "" {
			if m, err := update.FetchAndApply(updateURL, releaseArtifactName(), self); err != nil {
				log.Printf("self-update: %v", err)
			} else if m != nil {
				log.Printf("updated to %s; restarting", m.Version)
				execSelf()
			}
		}
		select {
		case <-ctx.Done():
			log.Println("shutting down")
			return
		case <-time.After(poll):
		}
	}
}

// openSpool opens the trigger spool under the state directory. If that
// fails the agent still runs, spooling to a fresh private directory under
// the system temp dir instead (not resumed after a restart), and failing
// that, or if access to that directory cannot be restricted, to memory.
// incidentFor is the incident a sensor's trigger is spooled as. Its
// eventId is the trigger's own when the sensor set one (the same event
// reported again is then a duplicate at the API), else the spool draws one.
func incidentFor(t sensors.Trigger) api.Incident {
	detail := t.Detail
	if detail == nil {
		detail = map[string]interface{}{}
	}
	detail["sensor"] = t.Sensor
	sourceIP, _ := detail["source_ip"].(string)
	return api.Incident{
		TokenID:  t.TokenID,
		Severity: t.Severity,
		EventID:  t.EventID,
		Event: map[string]interface{}{
			"kind":      "agent",
			"tokenHint": t.TokenID,
			"timestamp": t.SeenAt.Format(time.RFC3339),
			"sourceIp":  sourceIP,
			"detail":    detail,
		},
	}
}

func openSpool() *spool.Spool {
	dir, err := config.SpoolDir()
	if err == nil {
		var sp *spool.Spool
		if sp, err = spool.Open(dir); err == nil {
			if n := sp.Len(); n > 0 {
				log.Printf("spool: %d trigger(s) waiting from a previous run", n)
			}
			return sp
		}
	}
	log.Printf("spool: cannot use the state directory (%v); spooling to the temp dir instead", err)
	tmp, terr := os.MkdirTemp("", "f0-deception-spool-")
	if terr == nil {
		// Captured credentials go only where access could be restricted.
		if terr = config.RestrictDir(tmp); terr != nil {
			_ = os.Remove(tmp)
			terr = fmt.Errorf("cannot restrict access to %s: %w", tmp, terr)
		}
	}
	if terr == nil {
		var sp *spool.Spool
		if sp, terr = spool.Open(tmp); terr == nil {
			return sp
		}
	}
	// Nothing on disk is usable (a full disk at first start, say). Keep the
	// sensors running and report from memory rather than exit into a
	// restart loop with every honeypot down.
	log.Printf("spool: no usable directory (%v); triggers are held in memory only and lost on exit", terr)
	return spool.Memory()
}

// openKeys points the sensors at the key directory under the state
// directory, so a honeypot presents the same host key and certificate after
// a restart. If that fails they keep the in-memory default: the sensors
// still run, with keys that change when the process does. It also sets the
// decoy epoch, stored in the same directory: the time this agent was first
// set up, or this process's start when there is no directory; and the decoy
// seed, from which the files' default times are derived. It returns the key
// directory, or why there is none.
func openKeys() (string, error) {
	dir, err := config.KeysDir()
	if err != nil {
		log.Printf("keys: cannot use the state directory (%v); host keys and certificates last until this process exits", err)
		sensors.SetDecoyEpoch(sensors.LoadDecoyEpoch(nil, processStart))
		sensors.SetDecoySeed(sensors.LoadDecoySeed(nil))
		return "", err
	}
	ks := keystore.Open(dir)
	sensors.SetKeyStore(ks)
	sensors.SetDecoyEpoch(sensors.LoadDecoyEpoch(ks, processStart))
	sensors.SetDecoySeed(sensors.LoadDecoySeed(ks))
	return dir, nil
}

// openHostWriter opens the writer every file the console asks for goes
// through, its manifest in the key directory dir. Without a key directory
// (err) it refuses every write and removal, and each heartbeat says why. A
// manifest that cannot be read is logged once by hostwrite.Open itself.
func openHostWriter(dir string, err error) *hostwrite.Writer {
	if err != nil {
		w := hostwrite.Unavailable("the state directory is unusable: " + err.Error())
		log.Printf("host writes: %s; every deployment, planted file and removal is refused", w.Status().Error)
		return w
	}
	return hostwrite.Open(keystore.OpenSized(dir, hostwrite.MaxManifestBytes))
}

// heartbeater is the console as the loop talks to it: *api.Client.
type heartbeater interface {
	Heartbeat(api.HeartbeatReport) (api.HeartbeatAnswer, error)
}

// hostWork is what the agent owes the console for the host writes it asked
// for: the results of the deployments and removals of the answers accepted
// so far, sent with the next heartbeats until each is accepted, and the
// writer's state, sent with every heartbeat. A heartbeat carries at most
// api.MaxDeploymentResults deployment results and api.MaxRemovals removal
// results (the console refuses a heartbeat with more); the rest wait for
// the next.
type hostWork struct {
	hw       *hostwrite.Writer
	results  []api.DeploymentResult
	removals []api.RemovalResult
}

// beat sends one heartbeat. When the console accepts it, the results it
// carried are dropped; apply then brings the sensors in line with the
// answer (so a sensor watching a file about to be removed has stopped and
// does not report its deletion) and returns the sensors now running. Then
// the answer's deployments are made and its removals done, their results
// kept for the next heartbeat. A removal of a file a sensor of the answer,
// or one running, plants or watches is refused.
func (h *hostWork) beat(c heartbeater, states []api.SensorState, apply func(api.HeartbeatAnswer) []api.SensorSpec) (api.HeartbeatAnswer, error) {
	st := h.hw.Status()
	results, restResults := split(h.results, api.MaxDeploymentResults)
	removals, restRemovals := split(h.removals, api.MaxRemovals)
	ans, err := c.Heartbeat(api.HeartbeatReport{Results: results, States: states, Removals: removals, HostWrites: &st})
	if err != nil {
		return ans, err
	}
	h.results, h.removals = restResults, restRemovals
	inUse := ans.Sensors
	if apply != nil {
		inUse = append(slices.Clone(ans.Sensors), apply(ans)...)
	}
	// One-shot token deployments from the console: plant now, report
	// outcomes on a later heartbeat.
	if len(ans.Deployments) > 0 {
		done := deploy.Execute(ans.Deployments, h.hw)
		ok := 0
		for _, r := range done {
			if r.OK {
				ok++
			}
		}
		h.results = append(h.results, done...)
		log.Printf("executed %d deployment(s): %d ok, %d failed", len(ans.Deployments), ok, len(ans.Deployments)-ok)
	}
	if len(ans.Removals) > 0 {
		done := removeFiles(ans.Removals, inUse, h.hw)
		counts := map[string]int{}
		for _, r := range done {
			counts[r.Outcome]++
		}
		h.removals = append(h.removals, done...)
		log.Printf("removals: %d asked; removed %d, missing %d, changed %d, not ours %d, refused %d",
			len(ans.Removals), counts["removed"], counts["missing"], counts["changed"], counts["not_ours"], counts["refused"])
	}
	return ans, nil
}

// split is the first n of s and a copy of the rest, each nil when empty.
func split[T any](s []T, n int) (first, rest []T) {
	if len(s) > n {
		return s[:n], slices.Clone(s[n:])
	}
	if len(s) == 0 {
		return nil, nil
	}
	return s, nil
}

// removeFiles asks w to remove each file. A file goes only when the agent
// created it and it is unchanged, and no enabled sensor of inUse plants or
// watches it; anything else is left as it is and the result says why.
// Outcomes: removed; missing (the agent's file is gone, or nothing at all
// is at a path it does not record: a removal done already whose result was
// lost, in a crash or the restart after a self-update); changed; not_ours
// (a file the agent did not create is there; a file found present answers
// so too, with the writer's refusal saying it was left in place); refused
// (a sensor still uses the file, or the writer could not decide: its text).
func removeFiles(removals []api.Removal, inUse []api.SensorSpec, w *hostwrite.Writer) []api.RemovalResult {
	platform := hostwrite.PlatformOf(runtime.GOOS)
	out := make([]api.RemovalResult, 0, len(removals))
	for _, r := range removals {
		res := api.RemovalResult{ID: r.ID}
		// The rule first: a path it refuses for its form (relative, . or
		// .., a bad character, on Windows a network share or a device
		// path) is answered with that refusal and never looked up (a
		// lookup of \\host\share\x is a connection to the host). A path
		// it denies is compared with the sensors' paths as written only;
		// the writer refuses it (denied) before looking at it.
		_, ruleErr := hostwrite.CheckPath(platform, r.Path)
		var refusal *hostwrite.Refusal
		if ruleErr != nil && (!errors.As(ruleErr, &refusal) || refusal.Reason != "denied") {
			res.Outcome, res.Error = "refused", ruleErr.Error()
			out = append(out, res)
			continue
		}
		if sensorUses(platform, inUse, r.Path, ruleErr == nil) {
			res.Outcome, res.Error = "refused", r.Path+": a configured sensor still plants or watches it; nothing was removed"
			out = append(out, res)
			continue
		}
		outcome, err := w.Remove(r.Path)
		res.Outcome = string(outcome)
		switch {
		case err != nil && outcome == hostwrite.NotOurs:
			res.Error = err.Error()
		case err != nil:
			res.Outcome, res.Error = "refused", err.Error()
		case outcome == hostwrite.Changed:
			res.Error = r.Path + " has changed since this agent wrote it; it is left as it is"
		case outcome == hostwrite.NotOurs:
			if gone, gerr := w.Gone(r.Path); gerr == nil && gone {
				res.Outcome, res.Error = string(hostwrite.Missing), "nothing is at "+r.Path+" (removed already, or never there)"
			} else {
				res.Error = "this agent did not create a file at " + r.Path + "; nothing was removed"
			}
		}
		out = append(out, res)
	}
	return out
}

// sensorUses says whether an enabled sensor of specs plants
// (planted_credential) or watches (file_watch) the file at path, or watches
// its directory (file_watch: removing a file changes its directory's
// modification time, which that sensor would report as an access). Two
// paths name one file when a form of each is the same (as written, or with
// the parent's links resolved, in the path rule's normal form, and
// case-folded where the file system ignores case), or when both exist and
// are the same file. Taking two paths for one file when they are not only
// refuses a removal. path is looked up on the host (its parent's links,
// the same-file test) only when lookUp is set: the caller sets it for a
// path the rule accepts.
func sensorUses(platform string, specs []api.SensorSpec, path string, lookUp bool) bool {
	same := func(a, b string) bool {
		forms := pathForms(platform, a, lookUp)
		for _, f := range pathForms(platform, b, true) {
			if slices.Contains(forms, f) {
				return true
			}
		}
		if !lookUp {
			return false
		}
		x, errA := hostStat(a)
		y, errB := hostStat(b)
		return errA == nil && errB == nil && os.SameFile(x, y)
	}
	for _, s := range specs {
		if !s.Enabled || (s.Kind != "planted_credential" && s.Kind != "file_watch") {
			continue
		}
		p, _ := s.Config["path"].(string)
		if p == "" {
			continue
		}
		if same(path, p) || (s.Kind == "file_watch" && same(filepath.Dir(path), p)) {
			return true
		}
	}
	return false
}

// pathForms is p in the path rule's normal form as written and with its
// parent directory's links resolved, folded on the platforms whose file
// systems ignore case. A path the rule refuses (a file_watch path under
// /etc, say) is compared cleaned instead. Without lookUp the host is not
// asked: the form as written only.
func pathForms(platform, p string, lookUp bool) []string {
	var out []string
	add := func(q string) {
		n, err := hostwrite.CheckPath(platform, q)
		if err != nil {
			if !filepath.IsAbs(q) {
				return
			}
			n = filepath.Clean(q)
		}
		if platform != "unix" {
			n = strings.ToLower(n)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	add(p)
	if !lookUp {
		return out
	}
	if dir, err := hostEvalSymlinks(filepath.Dir(p)); err == nil {
		add(filepath.Join(dir, filepath.Base(p)))
	}
	return out
}

// The lookups sensorUses makes on the host, which tests watch.
var (
	hostEvalSymlinks = filepath.EvalSymlinks
	hostStat         = os.Stat
)

// releaseArtifactName is the manifest key for this platform's binary. It
// must match what the release build produces — including the .exe suffix on
// Windows, whose absence meant the Windows manifest entry was never
// requested and self-update silently did nothing.
func releaseArtifactName() string {
	name := "f0-deception-agent-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// syncSensors brings the running sensors in line with the delivered specs
// and returns them as the new current set. A change of kind, enabled flag
// or config restarts the sensors; a change of the console's ids alone only
// renames the running records, because a restart would drop every open
// honeypot session for nothing.
func syncSensors(current, delivered []api.SensorSpec, agentID string, report sensors.Reporter) []api.SensorSpec {
	hostname, _ := os.Hostname()
	if specsEqual(current, delivered) {
		sensors.UpdateIDs(toSensors(delivered, agentID, hostname))
	} else {
		sensors.StartAll(toSensors(delivered, agentID, hostname), report)
	}
	return delivered
}

// comparableConfig is cfg as specsEqual compares it: a token file that
// carries its sha256 without its data. The hash names the bytes, and the
// bytes may or may not have come with the heartbeat, so they are not
// compared (nor encoded on every beat). cfg is not changed.
func comparableConfig(cfg map[string]interface{}) map[string]interface{} {
	entries, ok := cfg["files"].([]interface{})
	if !ok {
		return cfg
	}
	files := make([]interface{}, len(entries))
	for i, e := range entries {
		files[i] = e
		m, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		if _, hashed := m["sha256"]; !hashed {
			continue
		}
		f := make(map[string]interface{}, len(m))
		for k, v := range m {
			if k != "data" {
				f[k] = v
			}
		}
		files[i] = f
	}
	out := make(map[string]interface{}, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	out["files"] = files
	return out
}

// maxDecoyHold is how many heartbeats a running sensor is kept while its
// new configuration's decoy files are still arriving.
const maxDecoyHold = 5

// decoyHold keeps a running sensor's configuration while the delivered one
// waits for decoy file bytes, which the console sends over several
// heartbeats when they do not fit in one answer. Restarting as each file
// arrives would drop every open session once per file; instead a sensor
// takes its new configuration when its files are complete, or after
// maxDecoyHold heartbeats with what has arrived. Only a sensor whose files
// are awaited is held: any other change (another sensor added, removed,
// disabled or reconfigured) applies at once, and so does disabling or
// removing the held sensor itself: a hold never delays a stop. A delivered
// sensor is matched with the running one by kind and port, as its key
// files are named: a save in the console stores every sensor again under
// new ids. A sensor not running, failed, or on another port applies at
// once.
type decoyHold struct{ beats map[string]int }

// holdKey is what the hold matches a sensor by: its kind and port.
func holdKey(s api.SensorSpec) string {
	return fmt.Sprintf("%s:%v", s.Kind, s.Config["port"])
}

// set returns the sensor set to run: delivered, with each held sensor's
// running configuration (under its delivered id) in place of its delivered
// one. awaited is, by delivered sensor id, how many of its files are still
// arriving; failed holds the ids of running sensors that failed.
func (h *decoyHold) set(current, delivered []api.SensorSpec, awaited map[string]int, failed map[string]bool) []api.SensorSpec {
	running := make(map[string]api.SensorSpec, len(current))
	for _, s := range current {
		if s.Enabled && !failed[s.ID] {
			running[holdKey(s)] = s
		}
	}
	next := map[string]int{}
	out := make([]api.SensorSpec, len(delivered))
	for i, d := range delivered {
		out[i] = d
		key := holdKey(d)
		cur, isRunning := running[key]
		n := awaited[d.ID]
		if d.ID == "" || !d.Enabled || n == 0 || !isRunning || h.beats[key] >= maxDecoyHold ||
			specsEqual([]api.SensorSpec{cur}, []api.SensorSpec{d}) {
			continue
		}
		if h.beats[key] == 0 {
			log.Printf("[decoys] sensor %s: %d file(s) still arriving; it keeps running as it is for up to %d heartbeats", d.ID, n, maxDecoyHold)
		}
		next[key] = h.beats[key] + 1
		out[i] = cur
		out[i].ID = d.ID
	}
	h.beats = next
	return out
}

// failedSensors is the ids of the sensors that failed, from their states.
func failedSensors(states []sensors.SensorState) map[string]bool {
	out := map[string]bool{}
	for _, s := range states {
		if s.State == "failed" {
			out[s.ID] = true
		}
	}
	return out
}

// toAPIStates converts the sensors' states into their wire form.
func toAPIStates(in []sensors.SensorState) []api.SensorState {
	out := make([]api.SensorState, 0, len(in))
	for _, s := range in {
		out = append(out, api.SensorState{ID: s.ID, Kind: s.Kind, State: s.State, Error: s.Error, Panics: s.Panics})
	}
	return out
}

// toSensors converts server-delivered specs into runnable ones, injecting
// the agent's own identity. These two keys are agent-supplied: they
// overwrite any operator value of the same name, because a sensor must not
// be able to claim another agent's id.
func toSensors(in []api.SensorSpec, agentID, hostname string) []sensors.SensorSpec {
	out := make([]sensors.SensorSpec, 0, len(in))
	for _, s := range in {
		cfg := make(map[string]interface{}, len(s.Config)+2)
		for k, v := range s.Config {
			cfg[k] = v
		}
		cfg["agent_id"] = agentID
		cfg["agent_hostname"] = hostname
		out = append(out, sensors.SensorSpec{ID: s.ID, Kind: s.Kind, Enabled: s.Enabled, Config: cfg})
	}
	return out
}

// specsEqual decides whether the delivered sensor set differs from what is
// running. Config must be part of the comparison: a port/path/token_id edit
// in the console changes neither kind nor enabled, and comparing only those
// left the agent running the old config indefinitely while the console
// showed the new one as deployed. Ids are not compared: see syncSensors.
func specsEqual(a, b []api.SensorSpec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Enabled != b[i].Enabled {
			return false
		}
		// JSON-encode for a stable deep compare: config comes off the wire as
		// map[string]interface{}, and Go's map iteration order is randomised,
		// so encoding/json's sorted keys give a canonical form.
		ja, errA := json.Marshal(comparableConfig(a[i].Config))
		jb, errB := json.Marshal(comparableConfig(b[i].Config))
		if errA != nil || errB != nil || !bytes.Equal(ja, jb) {
			return false
		}
	}
	return true
}

// agentProcs is how many processors the agent runs on: half the host's,
// at least two, so the sensors' sessions and the garbage collector that
// follows them leave the rest of the host free; never more than current,
// the runtime's own choice (one on a one-processor host, a container's
// CPU limit). 0 when GOMAXPROCS is set in the environment: the runtime has
// taken it, and it is left as it is. why says which.
func agentProcs(cpus, current int, env string) (int, string) {
	if env != "" {
		return 0, "GOMAXPROCS is set"
	}
	if half := max(2, cpus/2); half < current {
		return half, "half the host's, at least two"
	}
	return current, "the runtime's own, at most half the host's"
}
