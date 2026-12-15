// Package api implements the agent-side client for the f0_deception API:
// enrollment, heartbeats, and incident reporting over HTTPS/JSON.
package api

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
)

const httpTimeout = 15 * time.Second

type Client struct {
	ServerURL string
	AgentID   string
	AgentKey  string
	Version   string
	http      *http.Client
	// How many sensor states the last heartbeat left out (over
	// maxHeartbeatSensors); the count is logged when it changes.
	statesLeftOut atomic.Int64

	mu sync.Mutex
	// refusedStates is the JSON of the sensor states the console last
	// answered 400 to. A heartbeat whose states encode the same goes
	// without them, so a console that cannot take the report still
	// delivers configuration; nil once a report is accepted.
	refusedStates []byte
	// lastRefusal is the message of the last 400 not attributed to the
	// states, logged when it changes; "" once a heartbeat succeeds.
	lastRefusal string

	// decoys holds the bytes of the token files the sensors serve; each
	// heartbeat lists their hashes, and the console leaves those bytes out.
	decoys decoyCache
	// tooLarge is whether the last answer was over maxHeartbeatAnswer;
	// that is logged when it starts.
	tooLarge atomic.Bool
}

func New(serverURL, agentID, agentKey string) *Client {
	return &Client{
		ServerURL: serverURL,
		AgentID:   agentID,
		AgentKey:  agentKey,
		http:      newHTTPClient(),
	}
}

// newHTTPClient never follows redirects: the agent key and the enrollment
// token must go to the configured server only, and a redirect answer is a
// failure to classify.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Enroll exchanges a one-time enrollment token for a persistent identity.
func Enroll(serverURL, enrollmentToken, hostname, platform, version string) (agentID, agentKey string, err error) {
	payload, _ := json.Marshal(map[string]string{
		"enrollment_token": enrollmentToken,
		"hostname":         hostname,
		"platform":         platform,
		"version":          version,
	})
	req, err := http.NewRequest(http.MethodPost, serverURL+"/api/v1/agent/enroll", bytes.NewReader(payload))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("content-type", "application/json")

	res, err := newHTTPClient().Do(req)
	if err != nil {
		return "", "", fmt.Errorf("enroll: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return "", "", fmt.Errorf("enroll: server answered with a redirect (%d) to %q; set the server URL to the address that answers directly", res.StatusCode, res.Header.Get("Location"))
	}

	var out struct {
		AgentID  string `json:"agent_id"`
		AgentKey string `json:"agent_key"`
		Approval string `json:"approval"`
		Error    string `json:"message"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(res.Body, maxEnrollAnswer)).Decode(&out)
	if res.StatusCode == http.StatusConflict {
		msg := out.Error
		if msg == "" {
			msg = "the console answered 409 without a message"
		}
		return "", "", &EnrollRefusedError{Message: msg}
	}
	if decodeErr != nil {
		return "", "", fmt.Errorf("enroll decode: %w", decodeErr)
	}
	if res.StatusCode != 200 && res.StatusCode != 201 {
		return "", "", fmt.Errorf("enroll failed (%d): %s", res.StatusCode, out.Error)
	}
	if out.Approval == "pending" {
		log.Print(PendingApproval)
	}
	return out.AgentID, out.AgentKey, nil
}

// PendingApproval is what the agent says while the console has it wait for
// an operator's approval (an enrolment token that requires it): the console
// delivers no sensor until then.
const PendingApproval = "this agent waits for approval in the console; it runs no sensor until then"

// maxEnrollAnswer is the most of an enrollment answer read: an id, a key
// and a message.
const maxEnrollAnswer = 1 << 20

// EnrollRefusedError is the console declining to enroll this host (409),
// typically because the hostname is already enrolled and re-enrollment has
// not been allowed. Message is the console's explanation for the operator.
type EnrollRefusedError struct{ Message string }

func (e *EnrollRefusedError) Error() string { return "enrollment refused: " + e.Message }

// SensorSpec describes one honeypot/sensor the agent should run. ID is the
// console's id for it; an older console sends none.
type SensorSpec struct {
	ID      string                 `json:"id"`
	Kind    string                 `json:"kind"`
	Enabled bool                   `json:"enabled"`
	Config  map[string]interface{} `json:"config"`
}

// Deployment is a one-shot token deployment delivered via heartbeat:
// plant an artifact file or a URL shortcut on this host.
type Deployment struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"` // file | shortcut
	TargetDir string  `json:"targetDir"`
	Filename  string  `json:"filename"`
	Payload   *string `json:"payload"` // base64 file bytes (file kind)
	URL       *string `json:"url"`     // trigger URL (shortcut kind)
}

// DeploymentResult reports the outcome of executing a Deployment; sent
// on a later heartbeat (never in the same one it was received). Note says
// how a successful one was done when that is not plain (at most 200 bytes:
// "already_present: …"); an older console drops it.
type DeploymentResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Removal is the console asking the agent to remove a file it wrote: the
// file goes only when the agent created it and it is unchanged
// (hostwrite.Writer.Remove).
type Removal struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

// RemovalResult is what became of a Removal, sent on a later heartbeat.
// Outcome is removed, missing, changed, not_ours or refused; Error is at
// most 500 bytes.
type RemovalResult struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Error   string `json:"error,omitempty"`
}

// HeartbeatReport is what a heartbeat tells the console: the results of
// the deployments and removals of an earlier answer, the sensors' states,
// and the host writer's state (HostWrites, sent whenever it is set).
type HeartbeatReport struct {
	Results    []DeploymentResult
	States     []SensorState
	Removals   []RemovalResult
	HostWrites *hostwrite.Status
}

// HeartbeatAnswer is what the console answered: the poll interval in
// seconds (0: keep the current one), the sensor configuration, the
// deployments to make and the files to remove (at most MaxRemovals; an
// older console sends none), and the agent's approval: "pending" while it
// waits for an operator's (its sets are then empty), "approved", or ""
// from an older console.
type HeartbeatAnswer struct {
	Interval    int
	Sensors     []SensorSpec
	Deployments []Deployment
	Removals    []Removal
	Approval    string
}

// SensorState is how one running sensor is doing, as the heartbeat
// carries it: field for field sensors.SensorState.
type SensorState struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Error  string `json:"error,omitempty"`
	Panics int    `json:"panics"`
}

// maxHeartbeatSensors is the most states the console takes in one
// heartbeat; it refuses the whole heartbeat over that.
const maxHeartbeatSensors = 64

// maxHeartbeatAnswer is the largest heartbeat answer read. The console
// bounds its answers at MAX_HEARTBEAT_ANSWER_BYTES (6 MiB, in
// packages/shared/src/agent.ts), going over only by one deployment that is
// alone over it (refused when queued if its payload is) or by one decoy
// file's bytes; the rest of the sensor configuration is within the 1 MiB
// the console takes for it.
const maxHeartbeatAnswer = 8 << 20

// MaxRemovals is the most removals read from one answer, and so the most
// removal results one heartbeat carries: the console takes no more
// (MAX_REMOVALS in packages/shared/src/agent.ts).
const MaxRemovals = 64

// MaxDeploymentResults is the most deployments read from one answer, and
// the most deployment results one heartbeat carries: the console refuses a
// heartbeat with more (its deployment_results schema), and the agent would
// send it again on every beat. Deployments past it stay pending on the
// console and come with a later answer.
const MaxDeploymentResults = 100

// maxRemovalID is the longest removal id the console takes back in a
// result. A removal whose id is longer (or empty) is not acted on: its
// result could not be delivered, and the console would refuse the whole
// heartbeat that carried it.
const maxRemovalID = 64

// maxRemovalError is the longest result error the console takes.
const maxRemovalError = 500

// Heartbeat reports liveness (plus any deployment and removal results from
// previous work, the state of the running sensors and the host writer's)
// and returns the current sensor configuration, pending deployments and
// removals. Every field it adds since the first release is one an older
// console drops: it reads the body with a schema that strips unknown keys.
func (c *Client) Heartbeat(r HeartbeatReport) (HeartbeatAnswer, error) {
	results, states := r.Results, r.States
	// Report the running version every beat. It used to be sent only at
	// enrollment, so the console kept showing whatever version first
	// enrolled — an upgraded fleet still looked unpatched.
	body := map[string]interface{}{"agent_id": c.AgentID, "version": c.Version, "decoy_have": c.decoys.have()}
	if len(results) > 0 {
		body["deployment_results"] = results
	}
	if removals := boundRemovalResults(r.Removals); len(removals) > 0 {
		body["removal_results"] = removals
	}
	if r.HostWrites != nil {
		body["host_writes"] = r.HostWrites
	}
	// Only states the console can attribute: one without an id came from
	// a console that assigns none. Sent to any console: an older one drops
	// fields it does not know.
	withID := make([]SensorState, 0, len(states))
	leftOut := 0
	for _, st := range states {
		if st.ID == "" {
			continue
		}
		if len(withID) < maxHeartbeatSensors {
			withID = append(withID, st)
		} else {
			leftOut++
		}
	}
	// Said once for each count, not on every heartbeat: the console shows
	// no state for those sensors, and nothing else tells the operator why.
	if prev := c.statesLeftOut.Swap(int64(leftOut)); leftOut > 0 && prev != int64(leftOut) {
		log.Printf("[heartbeat] %d sensor state(s) not reported: a heartbeat carries at most %d", leftOut, maxHeartbeatSensors)
	}
	var sentStates []byte
	if len(withID) > 0 {
		encoded, _ := json.Marshal(withID)
		c.mu.Lock()
		refused := bytes.Equal(encoded, c.refusedStates)
		c.mu.Unlock()
		if !refused {
			sentStates = encoded
			body["sensors"] = json.RawMessage(encoded)
		}
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, c.ServerURL+"/api/v1/agent/heartbeat", bytes.NewReader(payload))
	if err != nil {
		return HeartbeatAnswer{}, err
	}
	req.Header.Set("authorization", "Bearer "+c.AgentKey)
	req.Header.Set("x-agent-id", c.AgentID)
	req.Header.Set("content-type", "application/json")

	res, err := c.http.Do(req)
	if err != nil {
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat: %w", err)
	}
	defer res.Body.Close()

	var out struct {
		PollIntervalSeconds int          `json:"poll_interval_seconds"`
		Sensors             []SensorSpec `json:"sensors"`
		Deployments         []Deployment `json:"deployments"`
		Removals            []Removal    `json:"removals"`
		Approval            string       `json:"approval"`
		Message             string       `json:"message"`
	}
	raw, err := readAnswer(res.Body, res.ContentLength, maxHeartbeatAnswer)
	if err != nil {
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat: %w", err)
	}
	if len(raw) > maxHeartbeatAnswer {
		if !c.tooLarge.Swap(true) {
			// Its size is known when the console declared it; otherwise
			// only that it is over the limit, which is where reading stopped.
			size := fmt.Sprintf("more than %d bytes", maxHeartbeatAnswer)
			if res.ContentLength > maxHeartbeatAnswer {
				size = fmt.Sprintf("%d bytes", res.ContentLength)
			}
			log.Printf("[heartbeat] the console's answer (status %d, size %s) is over the %d-byte limit; refused until it is smaller", res.StatusCode, size, maxHeartbeatAnswer)
		}
		return HeartbeatAnswer{}, ErrHeartbeatTooLarge
	}
	c.tooLarge.Store(false)
	decodeErr := json.Unmarshal(raw, &out)
	if res.StatusCode == http.StatusBadRequest && (sentStates == nil || !blamesTheStates(out.Message)) {
		// Not the states' fault: sent again with the next heartbeat, and
		// the refusal said once while it lasts.
		msg := quoteMessage(out.Message)
		c.mu.Lock()
		changed := c.lastRefusal != msg
		c.lastRefusal = msg
		c.mu.Unlock()
		if changed {
			log.Printf("[heartbeat] the console refused this heartbeat (400: %s)", msg)
		}
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat failed (400): %s", msg)
	}
	if sentStates != nil {
		switch res.StatusCode {
		case http.StatusBadRequest:
			// The console refused the report, and with it the whole
			// heartbeat. Sending it again would refuse every heartbeat
			// until the states change: the agent would get no
			// configuration and look offline.
			c.mu.Lock()
			c.refusedStates = sentStates
			c.mu.Unlock()
			msg := quoteMessage(out.Message)
			log.Printf("[heartbeat] the console refused this sensor-state report (400: %s); it is not sent again until the states change", msg)
			return HeartbeatAnswer{}, fmt.Errorf("%w (400): %s", ErrHeartbeatRefused, msg)
		case http.StatusOK:
			c.mu.Lock()
			c.refusedStates = nil
			c.mu.Unlock()
		}
	}
	if decodeErr != nil {
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat decode: %w", decodeErr)
	}
	// 410 is the console saying this agent was retired — a definitive,
	// non-transient answer the caller must not retry through.
	if res.StatusCode == http.StatusGone {
		return HeartbeatAnswer{}, fmt.Errorf("%w: %s", ErrRevoked, out.Message)
	}
	if res.StatusCode == http.StatusUnauthorized {
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat rejected: %s", out.Message)
	}
	if res.StatusCode != http.StatusOK {
		return HeartbeatAnswer{}, fmt.Errorf("heartbeat failed (%d)", res.StatusCode)
	}
	c.mu.Lock()
	c.lastRefusal = ""
	c.mu.Unlock()
	return HeartbeatAnswer{
		Interval:    out.PollIntervalSeconds,
		Sensors:     c.decoys.resolve(out.Sensors),
		Deployments: out.Deployments[:min(len(out.Deployments), MaxDeploymentResults)],
		Removals:    readRemovals(out.Removals),
		Approval:    out.Approval,
	}, nil
}

// answerChunk is the size of the pieces readAnswer reads an answer of
// undeclared length into.
const answerChunk = 64 << 10

// readAnswer reads body as io.ReadAll(io.LimitReader(body, limit+1)) does
// (the same bytes, the same error) with less heap at its high-water. An
// answer that declares its length within limit is read into one buffer of
// that length and one byte more, where the end is seen; its whole length
// is then held once, beside what is decoded from it. One that declares
// none (a compressed or chunked answer) is read in pieces of answerChunk
// bytes joined once at the end, where io.ReadAll's pieces grow by half
// each time and the last may be mostly empty. A body longer than declared
// goes on in pieces; one shorter is the transport's error, as before. A
// json.Decoder would not do better: it holds the whole value in a buffer
// it grows by doubling before it decodes any of it.
func readAnswer(body io.Reader, declared, limit int64) ([]byte, error) {
	r := io.LimitReader(body, limit+1)
	size := int64(answerChunk)
	if declared >= 0 && declared <= limit {
		size = declared + 1
	}
	var pieces [][]byte
	buf := make([]byte, 0, size)
	for {
		if len(buf) == cap(buf) {
			pieces = append(pieces, buf)
			buf = make([]byte, 0, answerChunk)
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if len(pieces) == 0 {
		return buf, nil
	}
	total := len(buf)
	for _, p := range pieces {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for i, p := range pieces {
		out = append(out, p...)
		pieces[i] = nil // each piece goes as soon as it is copied
	}
	return append(out, buf...), nil
}

// readRemovals is the removals of an answer the agent acts on: the first
// MaxRemovals, less any whose id the console could not take back.
func readRemovals(in []Removal) []Removal {
	var out []Removal
	for _, r := range in {
		if len(out) == MaxRemovals {
			break
		}
		if r.ID == "" || len(r.ID) > maxRemovalID {
			continue
		}
		out = append(out, r)
	}
	return out
}

// boundRemovalResults is results as the console takes them: at most
// MaxRemovals, each error cut to maxRemovalError bytes between two runes.
func boundRemovalResults(in []RemovalResult) []RemovalResult {
	if len(in) > MaxRemovals {
		in = in[:MaxRemovals]
	}
	out := make([]RemovalResult, len(in))
	for i, r := range in {
		r.Error = cutUTF8(r.Error, maxRemovalError)
		out[i] = r
	}
	return out
}

// cutUTF8 cuts s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// DecoysAwaited is, by sensor id, how many decoy files the last
// heartbeat's configuration left out because their bytes are not held yet:
// the console sends them on a later heartbeat, as its answer's bound
// allows. Sensors with none are not listed.
func (c *Client) DecoysAwaited() map[string]int { return c.decoys.awaitedFiles() }

// blamesTheStates reports whether a 400 to a heartbeat that carried sensor
// states is taken as refusing them. The console names each issue's field
// (`sensors.0.kind: …`, issues separated by "; "): then the states are
// blamed only if a field is under sensors. A message in any other form (a
// console older than field names, no message, a malformed body) blames
// them, as before field names: the next heartbeat goes without them, so a
// report the console refuses never keeps the configuration from arriving.
func blamesTheStates(msg string) bool {
	if msg == "" {
		return true
	}
	for _, issue := range strings.Split(msg, "; ") {
		path, _, ok := strings.Cut(issue, ": ")
		if !ok || !fieldPath.MatchString(path) {
			return true
		}
		if path == "sensors" || strings.HasPrefix(path, "sensors.") {
			return true
		}
	}
	return false
}

// fieldPath is a field as the console names it: dotted names and indexes.
var fieldPath = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$`)

// ErrHeartbeatTooLarge means the console's answer was over 8 MiB and was
// not read past that. The client logs it when it starts, not on every
// heartbeat.
var ErrHeartbeatTooLarge = errors.New("heartbeat answer over 8 MiB")

// ErrHeartbeatRefused means the console answered 400 to a heartbeat that
// carried sensor states. The next heartbeat goes without those states.
var ErrHeartbeatRefused = errors.New("heartbeat refused")

// maxQuotedMessage is how much of the console's message the log quotes.
const maxQuotedMessage = 200

// quoteMessage cuts the console's message to maxQuotedMessage bytes, at a
// character boundary, on one line.
func quoteMessage(msg string) string {
	if len(msg) > maxQuotedMessage {
		cut := maxQuotedMessage
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
}

// ErrRevoked means the console no longer knows this agent: it was retired
// from the fleet. Distinct from an auth failure, which may be transient or
// an orphaned process, and which the agent keeps retrying through.
var ErrRevoked = errors.New("agent revoked")

// Incident is the reportable trigger event. It reuses the gateway's
// incident ingestion endpoint so all detections flow through one pipeline.
// EventID is a stable id for this trigger: the API dedupes on (tokenId,
// eventId), so a retried report never raises a second alert.
type Incident struct {
	TokenID  string      `json:"tokenId"`
	Severity string      `json:"severity"`
	EventID  string      `json:"eventId,omitempty"`
	Event    interface{} `json:"event"`
}

// ReportResult classifies the API's answer to a report. Done means the API
// has the event or never will (do not retry); otherwise retry later.
type ReportResult struct {
	Done       bool
	Status     int
	RetryAfter time.Duration
}

const (
	maxRetryAfter = 5 * time.Minute
	maxDrainBytes = 4 << 10
)

// ReportIncident sends one incident. The error is non-nil only when no HTTP
// response arrived. Done is true for 2xx and for 4xx other than 401, 403,
// 408 and 429 (those may clear up; the rest are definitive rejections).
// A 422 is the console refusing a report for a token that is not assigned
// to this agent: final as well, and logged so the host's operator sees it.
func (c *Client) ReportIncident(inc Incident) (ReportResult, error) {
	payload, err := json.Marshal(inc)
	if err != nil {
		return ReportResult{}, err
	}
	req, err := http.NewRequest(http.MethodPost, c.ServerURL+"/api/v1/incidents", bytes.NewReader(payload))
	if err != nil {
		return ReportResult{}, err
	}
	req.Header.Set("authorization", "Bearer "+c.AgentKey)
	req.Header.Set("x-agent-id", c.AgentID)
	req.Header.Set("content-type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return ReportResult{}, err
	}
	defer res.Body.Close()
	// Drain a bounded amount so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxDrainBytes))

	out := ReportResult{Status: res.StatusCode}
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		out.Done = true
	case res.StatusCode >= 400 && res.StatusCode < 500:
		switch res.StatusCode {
		case 401, 403, 408, 429:
		case http.StatusUnprocessableEntity:
			out.Done = true
			log.Printf("report refused by the console (token not assigned to this agent); dropped")
		default:
			out.Done = true
		}
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After"))); err == nil && secs > 0 {
		out.RetryAfter = maxRetryAfter
		if secs < int(maxRetryAfter/time.Second) {
			out.RetryAfter = time.Duration(secs) * time.Second
		}
	}
	return out, nil
}

var (
	fallbackCounter atomic.Uint64
	fallbackLogOnce sync.Once
)

// NewEventID returns 32 lowercase hex characters from crypto/rand. If the
// system RNG fails it falls back to a time-and-counter id (unique within
// this process, not unpredictable) rather than panicking or returning "".
func NewEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		fallbackLogOnce.Do(func() { log.Printf("event id: crypto/rand failed, using fallback ids: %v", err) })
		return fallbackEventID()
	}
	return hex.EncodeToString(b[:])
}

func fallbackEventID() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint64(b[8:], fallbackCounter.Add(1))
	return hex.EncodeToString(b[:])
}
