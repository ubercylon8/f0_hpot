# Coverage: Honeypots That Hold a Real Client — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A real `xfreerdp3`, `smbclient` and OpenSSH client each complete enough of their protocol against the agent's honeypots to be reported with what they sent, and an intruder who gets in finds a read-only share or an emulated shell built from configuration, never anything that runs.

**Architecture:** Bounded, hand-written protocol state machines in `agent/internal/sensors`: parse, answer from configuration, report. Two shared pieces come first: a key store in the agent's state directory (the RDP certificate and the SSH host key outlive a restart) and a decoy file model of at most 16 files that the SMB share and the SSH shell both read. The API validates that model with zod schemas from `packages/shared` and replaces token references with the token's file when it delivers sensor configuration in the heartbeat. Each protocol has a test that drives the real client (skipped when its binary is absent) and leaves a committed fixture of the client's bytes that CI replays.

**Tech Stack:** Go 1.26 (standard library, `github.com/gliderlabs/ssh` v0.3.8, `golang.org/x/crypto` v0.31; no new module), TypeScript (Fastify 5, Drizzle, zod 4, vitest 4), React 19 + Vite 8, Semgrep, GitHub Actions. Real clients on the development machine: `xfreerdp3`, `smbclient`, OpenSSH `ssh`.

**Spec:** `docs/superpowers/specs/2026-12-11-coverage-design.md` — read sections 3, 4, 6.1, 7 and 8 (items 1–3) first. This plan covers section 6.1 only. Sections 6.2–6.5 have their own plans; where this plan builds something they reuse, the task's **Produces** says so.

## Global Constraints

From the design, verbatim (sections 3, 4 and 7):

- "No high-interaction honeypot: no real shell, no real file system, no code an intruder supplies is ever run. Every answer is canned or rendered from configuration."
- "No sensor runs a child process or opens an outbound connection."
- "Every new listener path keeps the connection cap, read limits, deadlines and panic guard; every new parser gets a fuzz target that runs in CI." A task that adds a `Fuzz…` function adds its name to the loop in `.github/workflows/ci.yml` in the same commit; `TestEveryFuzzTargetRunsInCI` fails otherwise.
- "Shared shapes live in `packages/shared`; the sensor kind list is the shared one. Configuration is delivered through `agent_sensors`."
- "New secrets (… the RDP and SSH host keys on the agent) are sealed at rest in the API and written 0600 in the agent's state directory."
- "A sensor's configuration stays within the 1 MiB request limit and the 64-sensor cap; share and shell content is bounded as stated."
- "Apache-2.0 headers on new files; no real domain, host name or address in code, tests or documents."
- Anti-goals: no "decoy that can be used as a stepping stone (an SSH honeypot that forwards, an SMB share that accepts writes and serves them back …)"; no "breadcrumb or decoy that an attacker who reads it can recognise as f0_hpot (a product name, a fixed string, a default that never varies)". Nothing in a banner, prompt, certificate, share or file names the product.

The stated bounds, used verbatim: at most **16** decoy files per sensor; inline text at most **8 KiB** (8 192 bytes of UTF-8); a reported command line at most **512 bytes**; at most **64** reported commands per SSH session, then one `session_truncated`; SSH output at most **256 KiB** per session; existing caps unchanged (128 connections per TCP sensor, SSH 30 s idle and 300 s total).

Repository rules that bind every task:

- Branch `feat/coverage-honeypots`. Conventional commits (`feat(agent): …`, `fix(agent): …`, `feat(api): …`).
- No new Go module and no new npm package. The shell's line editing is written by hand; `golang.org/x/term` is not added.
- TypeScript strict with `noUncheckedIndexedAccess`. After changing `packages/shared` run `pnpm --filter @f0/deception-shared build` before testing a dependent package; `pnpm build` precedes `pnpm typecheck` and `pnpm test`.
- New source files start with `// Copyright 2026 The f0_hpot Authors` / `// SPDX-License-Identifier: Apache-2.0`.
- CI refuses public IPv4 literals and anything shaped like one: four or more dot-separated numbers. Use `127.0.0.1`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`. Cite a specification section of four or more components only in the form `(MS-SMB2 3.3.5.15.12)`, parentheses included; write object identifiers as their DER bytes, never dotted. `scripts/ci/check-identifiers.sh` is the gate; it also refuses the vendor's name anywhere under `agent/`.
- CI runs gitleaks: no realistic key, hash or token id as a literal. Test fixtures captured from real clients are binary files under `agent/internal/sensors/testdata/`, made with the user `alice` and the password `x`.
- A detail key that matches `(?i)pass|secret|hash|cred|ntlm|key|token` must be in `CapturedFields` or `notCredentials` (`captured_test.go`). This plan's new keys are named to stay clear of it (`algorithm`, `fingerprint`, `artifact_of`); the only new credential is `password` in `sudo_password`, already a captured field.
- Go commands: `cd agent && go test ./... && go vet ./... && gofmt -l .` (the last prints nothing). Fuzz one target: `cd agent && go test ./internal/sensors -run '^$' -fuzz '^<Target>$' -fuzztime 30s`. Lint: `semgrep scan --config .semgrep.yml --error` and `sh scripts/ci/semgrep-test.sh`.
- `node scripts/e2e/security.mjs` stays at 12 of 12. Its check 1 logs in with `ssh … exit` and its check 7 sends four bytes of a TPKT header; Tasks 4, 9 and 10 run it before committing.
- Where a task says **verify against a capture**, the value is the author's best reading of the open specification and the task's first step records the real client before the value is relied on. If the capture disagrees, the capture wins and the commit message says what changed.

## Review Focus

Conditions the design implies and its acceptance list does not test. Each is pinned by a test in the task named.

1. **Two or more SMB2 commands in one packet** (compounding: `CREATE` + `READ` + `CLOSE` chained by `NextCommand`, the later ones "related" and naming the file id as sixteen `0xFF` bytes). Windows does this for nearly every file operation. Each must be answered, in one packet, with the handle the first one opened. → Task 7.
2. **A second listing on the same handle, and a restart of the scan.** After the last entry the next `QUERY_DIRECTORY` must answer `STATUS_NO_MORE_FILES` (a client loops until it does), and `RESTART_SCANS` or `REOPEN` must list again from the top. → Task 8.
3. **An SSH client that sends `exec` and no PTY** (`ssh host 'whoami; ls'`), or a shell with no PTY. Every command must be answered and reported, with no prompt and no echo, and the exit status must be the last command's. → Task 10.
4. **An RDP client offering only standard RDP security** (`requestedProtocols` zero, or no `RDP_NEG_REQ` at all). It must be reported and refused cleanly, not dropped silently or taken into TLS. → Task 4.
5. **A sensor restart while a client is in a session** (an operator saves the sensor set). The open connection must end, the port must rebind, nothing may panic, and the next connection must see the same host key and certificate. → Tasks 7 and 9.

## File Map

| File | Responsibility |
|---|---|
| `agent/internal/keystore/keystore.go` (new) | Small named values kept 0600 in one directory: load, or create once |
| `agent/internal/sensors/keys.go` (new) | The sensors' view of the key store; in memory until `main` sets one |
| `agent/internal/sensors/decoyfs.go` (new) | The decoy file model: parsing `files` from sensor config, its limits, lookup |
| `agent/internal/sensors/der.go`, `spnego.go` (new) | DER element reading and writing; the three SPNEGO tokens a server sends |
| `agent/internal/sensors/rdp.go` (rewritten), `rdp_cert.go` (new), `rdp_credssp.go` | X.224 request and confirm; the persisted certificate; `TSRequest` |
| `agent/internal/sensors/smb2.go` (new) | SMB2 header, compounding, dispatch, negotiate, session setup |
| `agent/internal/sensors/smb2_tree.go` (new) | Tree connect, create, close, read; the refusals |
| `agent/internal/sensors/smb2_query.go` (new) | Query directory, query info, the validate-negotiate IOCTL |
| `agent/internal/sensors/ssh.go`, `ssh_refuse.go` (new) | Host key, public-key attempts; forwarding, agent, X11, subsystems refused |
| `agent/internal/sensors/shell.go`, `shell_line.go`, `shell_cmd.go` (new) | The emulated shell: session loop and limits; line reading; the commands |
| `packages/shared/src/agent.ts` | Decoy file, share name, banner and sensor config schemas; `mergeSensorConfig` |
| `apps/api/src/decoy-files.ts` (new) | Which file of a token is planted; checking and delivering `files` |
| `scripts/e2e/honeypots.mjs` (new) | Acceptance 1–3 with the real clients against a running stack |

Modified: `agent/main.go`, `agent/internal/config/config.go`, `agent/internal/api/client.go`, `agent/internal/sensors/{ntlm,smb,smb1,smbtransport,tcpserver}.go` and their tests, `agent/scripts/rdp_credssp_test.py`, `packages/tokens-core/src/{types,cloud-tokens}.ts`, `apps/api/src/routes/agents.ts`, `apps/web/src/pages/agents.tsx`, `apps/web/src/lib/incident.ts`, `.semgrep.yml`, `scripts/ci/semgrep-test.sh`, `scripts/ci/semgrep-fixtures/sensors.go`, `.github/workflows/ci.yml`, `scripts/e2e/agents-ui.mjs`, `package.json`, the documents.

---

## Part 1 — Shared pieces

### Task 1: Keys in the agent's state directory

**Files:**
- Create: `agent/internal/keystore/keystore.go`, `agent/internal/keystore/keystore_test.go`, `agent/internal/sensors/keys.go`, `agent/internal/sensors/keys_test.go`, `agent/internal/config/keysdir_test.go`
- Modify: `agent/internal/config/config.go`, `agent/main.go`

**Interfaces:**
- Produces in `keystore`:
  ```go
  const MaxValue = 64 << 10
  type Store struct{ /* dir, mutex; or an in-memory map */ }
  func Open(dir string) *Store   // dir exists and is private (config.KeysDir made it)
  func Memory() *Store           // keeps values in memory only
  func (s *Store) LoadOrCreate(name string, create func() ([]byte, error)) (data []byte, created bool, err error)
  func (s *Store) Replace(name string, data []byte) error
  ```
  - A name matches `^[a-z0-9][a-z0-9._-]{0,63}$`; anything else is an error and touches nothing.
  - A value is written to `<dir>/<name>.tmp` opened `O_WRONLY|O_CREATE|O_TRUNC` with mode `0o600`, then `Chmod(0o600)` (the umask must not widen it), then renamed over `<dir>/<name>`.
  - A read `Lstat`s first: anything but a regular file, or a file over `MaxValue`, is an error. On Unix a file with any group or other permission bit is set back to `0o600` before it is used, and that is logged.
  - `LoadOrCreate` holds the store's mutex across the check and the create, so two sensors starting together create once. Whether a stored value parses is the caller's business; it calls `Replace`.
- Produces in `config`: `func KeysDir() (string, error)` — `<state dir>/keys`, created `0o700` through `openStateDir` as `SpoolDir` does, then `RestrictDir(dir)`.
- Produces in `sensors/keys.go`:
  ```go
  type KeyStore interface {
      LoadOrCreate(name string, create func() ([]byte, error)) ([]byte, bool, error)
      Replace(name string, data []byte) error
  }
  func SetKeyStore(ks KeyStore)                       // before StartAll; nil restores the in-memory default
  func sensorKeys() KeyStore
  func sensorKeyName(kind string, port int, ext string) string // "rdp-3389.pem", "ssh-2222.key"
  ```
  The default is an in-memory store, so no test or fuzz target writes to disk. `*keystore.Store` satisfies `KeyStore`.
- `main.go`, before the first `StartAll`: `config.KeysDir()` then `sensors.SetKeyStore(keystore.Open(dir))`; on error log `keys: cannot use the state directory (<err>); host keys and certificates last until this process exits` and leave the default.
- **A key is named by sensor kind and port**, not by the console's sensor id: `PUT /agents/:id/sensors` deletes and re-creates every row, so an id does not survive a save.
- **For later plans:** section 6.4's manifest and section 6.5's bookmark are values in this store (`LoadOrCreate`, `Replace`); they take a `*keystore.Store` from `main` the same way.

- [ ] **Step 1: Write the failing tests**

```go
func TestLoadOrCreateCreatesOnceAndReturnsTheSameBytes(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	gen := func() ([]byte, error) { calls++; return []byte("v1"), nil }
	a, created, err := Open(dir).LoadOrCreate("ssh-2222.key", gen)
	if err != nil || !created || string(a) != "v1" { t.Fatalf("first: %q %v %v", a, created, err) }
	b, created, err := Open(dir).LoadOrCreate("ssh-2222.key", gen) // a second Store: a restart
	if err != nil || created || string(b) != "v1" || calls != 1 { t.Fatalf("second: %q %v %v calls=%d", b, created, err, calls) }
}
func TestValuesAreWritten0600(t *testing.T)                  // Unix: Mode().Perm() == 0o600 after LoadOrCreate and after Replace, with syscall.Umask(0) set; no "*.tmp" left behind
func TestAFileWidenedTo0644IsNarrowedBeforeUse(t *testing.T) // Chmod 0o644, LoadOrCreate: value returned, mode 0o600 again
func TestNamesThatLeaveTheDirectoryAreRefused(t *testing.T)  // "", "../x", "a/b", ".hidden", "UPPER", 65 characters: error; the directory stays empty
func TestASymlinkOrDirectoryAtTheNameIsRefused(t *testing.T)
func TestAValueOverMaxValueIsRefused(t *testing.T)           // MaxValue+1 bytes on disk, and a create that returns MaxValue+1: both errors
func TestConcurrentLoadOrCreateCreatesOnce(t *testing.T)     // 16 goroutines: calls == 1, all 16 values equal
func TestMemoryStoreWritesNothing(t *testing.T)
// config:  TestKeysDirIsPrivateAndUnderTheStateDir — filepath.Base == "keys", parent is the state dir, Unix mode 0o700
// sensors: TestSensorKeyName — sensorKeyName("rdp", 3389, "pem") == "rdp-3389.pem"
//          TestTheDefaultKeyStoreIsInMemory — LoadOrCreate twice returns the same bytes; SetKeyStore(nil) restores it
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/keystore ./internal/config ./internal/sensors -run 'Key|LoadOrCreate|Values|Names|Symlink|Concurrent|Memory|Widened'` — FAIL (package and functions do not exist).
- [ ] **Step 3: Implement** the three pieces and the `main.go` wiring.
- [ ] **Step 4: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .` — PASS, `gofmt` prints nothing. `GOOS=windows go build ./...` compiles.
- [ ] **Step 5: Commit** `feat(agent): a key store in the state directory, 0600, for sensor keys`

### Task 2: The decoy file model

**Files:**
- Modify: `packages/shared/src/agent.ts`; Test: `packages/shared/src/agent.test.ts` (create if absent)
- Create: `agent/internal/sensors/decoyfs.go`, `agent/internal/sensors/decoyfs_test.go`
- Modify: `agent/internal/sensors/fuzz_test.go`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces in `packages/shared/src/agent.ts` (each schema's inferred type exported under the same name without `Schema`, capitalised):
  - `DECOY_FILE_LIMITS = { maxFiles: 16, maxInlineBytes: 8192, maxNameLength: 64, maxArtifactBytes: 262144 } as const`.
  - `decoyFileNameSchema` — 1 to 64 characters of printable ASCII (`0x20`–`0x7e`), none of `\ / : * ? " < > |`, not `.` or `..`, no leading or trailing space, no trailing dot.
  - `decoyFileSchema` — a strict union of `{ name, text: string, modified?: datetime }` where `text` is at most 8 192 bytes of UTF-8 (`new TextEncoder().encode(text).length`), and `{ name, token_id: tokenIdSchema, modified?: datetime }`.
  - `decoyFilesSchema` — an array of at most 16 `decoyFileSchema`, names unique ignoring ASCII case.
  - `deliveredDecoyFileSchema` — what the agent receives: `{ name, modified: datetime, text?: string, data?: string (base64), artifact_of?: string }`, exactly one of `text` and `data`.
  - `smbShareNameSchema` — `/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/`.
  - `sensorBannerSchema` — `/^[\x20-\x7e]{1,200}$/`.
  - `sensorConfigSchema` — `z.object({ banner: sensorBannerSchema.optional(), share: smbShareNameSchema.optional(), files: decoyFilesSchema.optional() }).passthrough()`. Task 12 puts it in the API's `SENSOR_CONFIG_SCHEMA`.
- Produces in `decoyfs.go`:
  ```go
  const (
      maxDecoyFiles    = 16
      maxDecoyInline   = 8 << 10
      maxDecoyArtifact = 256 << 10
      maxDecoyName     = 64
  )
  type DecoyFile struct {
      Name       string
      Data       []byte
      Modified   time.Time
      ArtifactOf string // the token whose file this is, or ""
  }
  type DecoyFS struct{ /* immutable after ParseDecoyFiles; safe for concurrent readers */ }
  func ParseDecoyFiles(cfg map[string]interface{}) *DecoyFS // reads cfg["files"]; never nil, never fails
  func (f *DecoyFS) Files() []DecoyFile                     // configuration order
  func (f *DecoyFS) Lookup(name string) (DecoyFile, bool)   // ASCII case-insensitive
  func (f *DecoyFS) Len() int
  func validDecoyName(name string) bool                     // the rule of decoyFileNameSchema
  ```
  - An entry is a map with a valid `name` and exactly one of `text` (a string of at most 8 192 bytes) and `data` (standard base64, at most 262 144 bytes decoded). `artifact_of` is an optional string of at most 64 bytes. An entry that breaks a rule, repeats a name, or comes after the sixteenth is dropped and logged once (`[decoyfs] entry <n> dropped: <reason>`); the rest stand.
  - `modified` is RFC 3339. When absent or unparsable the time is `2025-06-01T00:00:00Z` minus `(binary.BigEndian.Uint32(sha256(agent_id + "\x00" + name)[:4]) % 300)` days: stable across restarts, never the current time.
- **Design reading:** the design's "each a name, a size and either inline text … or a reference" describes the file an intruder sees. The size is the content's length; an operator does not set it. A file cannot claim a size its bytes do not have.
- **The limit of 256 KiB per token file** is this plan's: the design bounds inline text and the file count and is silent on a referenced artifact. Sixteen of them are 4 MiB in the heartbeat answer, which no request limit covers.
- **For later plans:** section 6.2 puts a breadcrumb's file on a share or in a shell by rendering it as a `deliveredDecoyFileSchema` entry; nothing in the agent changes.

- [ ] **Step 1: Write the failing tests**

```ts
const ok = (v: unknown) => decoyFilesSchema.safeParse(v).success;
const file = (name: string) => ({ name, text: "x" });
it("takes 16 files and refuses 17", () => {
  expect(ok(Array.from({ length: 16 }, (_, i) => file(`f${i}.txt`)))).toBe(true);
  expect(ok(Array.from({ length: 17 }, (_, i) => file(`f${i}.txt`)))).toBe(false);
});
it("counts inline text in UTF-8 bytes: 8192 pass, 8193 do not", () => {
  expect(ok([{ name: "a.txt", text: "é".repeat(4096) }])).toBe(true);
  expect(ok([{ name: "a.txt", text: "é".repeat(4096) + "a" }])).toBe(false);
});
it("wants exactly one of text and token_id, and no other key", …); // both, neither, { name, text, size: 5 } all fail
it("refuses names an SMB client or a shell could not show", () => {
  for (const name of ["", ".", "..", "a/b", "a\\b", "c:x", "a*", "a?", ' a', "a ", "a.", "é.txt", "a\u0000b", "n".repeat(65)])
    expect(ok([file(name)]), JSON.stringify(name)).toBe(false);
  expect(ok([file("Q3 forecast (final).docx")])).toBe(true);
});
it("refuses two names that differ only in case", () => expect(ok([file("Notes.txt"), file("notes.TXT")])).toBe(false));
it("share names", …);  // "Finance", "IT_Backup-2" pass; "", "IPC$", "a b", "-x", 33 characters fail
it("banner: 1 to 200 printable ASCII", …); // "SSH-2.0-OpenSSH_9.6" and 200 × "a" pass; "", 201 × "a", "a\r\nb", "é" fail
it("sensorConfigSchema keeps keys it does not know", () =>
  expect(sensorConfigSchema.parse({ port: 445, alert_on_get: true })).toEqual({ port: 445, alert_on_get: true }));
```

```go
func TestParseDecoyFilesKeepsTheGoodAndDropsTheRest(t *testing.T) {
	// files: {name:"notes.txt",text:"hello"}, {name:"a/b",text:"x"}, {name:"NOTES.TXT",text:"dup"},
	//        {name:"big.txt",text: 8193 bytes}, {name:"doc.docx",data: base64 of 3 bytes, artifact_of:"tok"}, {name:"both",text:"x",data:"eA=="}
	// Len() == 2; Files()[0].Name == "notes.txt" with Data "hello"; Files()[1].ArtifactOf == "tok" with 3 bytes
	// Lookup("Notes.TXT") finds notes.txt; Lookup("missing") does not
}
func TestParseDecoyFilesStopsAtSixteen(t *testing.T)          // 20 valid entries: Len() == 16, the first sixteen
func TestParseDecoyFilesRefusesAnArtifactOver256KiB(t *testing.T) // 262144 bytes kept, 262145 dropped
func TestParseDecoyFilesTakesAnythingForFiles(t *testing.T)   // nil config, files a string, a number, a list of numbers: Len() == 0, no panic
func TestAMissingModifiedTimeIsStableAndNotNow(t *testing.T)  // same agent_id and name twice: equal; before 2025-06-01; differs between two names
func FuzzDecoyFiles(f *testing.F) {
	// input → json.Unmarshal into map[string]interface{} (skip on error) → ParseDecoyFiles
	// invariants: Len() <= 16; every name validDecoyName; every len(Data) <= maxDecoyArtifact
}
```

- [ ] **Step 2: Run** `pnpm --filter @f0/deception-shared test` and `cd agent && go test ./internal/sensors -run 'Decoy|Modified|EveryFuzz'` — FAIL.
- [ ] **Step 3: Implement** the schemas and `decoyfs.go`; add `FuzzDecoyFiles` to the `for target in …` line of the fuzz step in `.github/workflows/ci.yml`.
- [ ] **Step 4: Run** `pnpm --filter @f0/deception-shared build && pnpm --filter @f0/deception-shared test`; `cd agent && go test ./internal/sensors && go test ./internal/sensors -run '^$' -fuzz '^FuzzDecoyFiles$' -fuzztime 30s` — PASS, the fuzz run clean.
- [ ] **Step 5: Commit** `feat(shared,agent): the decoy file model, at most 16 files and 8 KiB of inline text`

### Task 3: NTLM and SPNEGO that a real client completes

Every capture in this pull request ends in an NTLM exchange, and today's would stop a current client before it sends its response: the SPNEGO tokens are not valid DER once a challenge passes 127 bytes, and the challenge leaves out flags that `smbclient` and Windows insist on.

**Files:**
- Create: `agent/internal/sensors/der.go`, `agent/internal/sensors/spnego.go`, `agent/internal/sensors/spnego_test.go`
- Modify: `agent/internal/sensors/ntlm.go`, `ntlm_challenge_test.go`, `smb1.go`, `fuzz_test.go`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces in `der.go`:
  ```go
  func derTLV(tag byte, content []byte) []byte                    // moved from fuzz_test.go: length < 0x80 short form, <= 0xff as 0x81 nn, else 0x82 hi lo
  func derRead(b []byte) (tag byte, content, rest []byte, ok bool) // one element; lengths in short form, 0x81 or 0x82 only; ok false when the length runs past b
  ```
- Produces in `spnego.go`:
  ```go
  var ntlmOID   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
  var spnegoOID = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
  func spnegoServerInit() []byte           // NegTokenInit offering NTLMSSP: exactly the 30 bytes of the test below
  func spnegoSelectNTLM() []byte           // NegTokenResp: a1 15 30 13 | a0 03 0a 01 01 | a1 0c <ntlmOID>   (accept-incomplete, supportedMech)
  func spnegoChallenge(ntlm []byte) []byte // the same with a2 { 04 { ntlm } } appended inside the sequence, lengths recomputed with derTLV
  func spnegoAccept() []byte               // a1 07 30 05 a0 03 0a 01 00   (accept-completed)
  func spnegoWrapped(blob []byte) bool     // len > 0 and blob[0] is 0x60 or 0xa1
  ```
- `ntlm.go`:
  - `indexOf` becomes `bytes.Index(haystack, needle)`. It compared eight bytes whatever the needle's length, so the six-byte `mstsha` never matched.
  - New flag constants: `ntlmTargetTypeDomain = 0x00010000`, `ntlmTargetTypeServer = 0x00020000`, `ntlmNegotiateExtendedSecurity = 0x00080000`, `ntlmNegotiateTargetInfo = 0x00800000`, `ntlmNegotiate128 = 0x20000000`, `ntlmNegotiate56 = 0x80000000`.
  - `BuildChallenge` sends `UNICODE | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | TARGET_INFO | 128 | 56`, plus `VERSION` when the persona has one, plus one target type: when `id.NBDomain == "WORKGROUP"`, `TARGET_TYPE_SERVER` with `TargetName = id.NBComputer`; otherwise `TARGET_TYPE_DOMAIN` with `TargetName = id.NBDomain`. The values are in the test. `SIGN`, `SEAL` and `KEY_EXCH` stay off, as before, and so does everything `HashcatLine` reads.
  - Why: a client ignores `TargetInfo` unless `TARGET_INFO` is set, and Samba then refuses to compute NTLMv2; Samba requires `EXTENDED_SESSIONSECURITY` when it uses NTLMv2; Windows clients require 128-bit by default. This is the set capture servers of the Responder kind send.
- `smb1.go`: `spnegoInitNTLM()` is deleted in favour of `spnegoServerInit()`; the hand-built challenge wrapper in `handleSMB1` becomes `spnegoChallenge(chalMsg)`; `buildSMB1SessionSetupReply` writes the security blob length as a 16-bit value.
- `fuzz_test.go`: its own `derTLV` is deleted (the production one serves); `spnegoNegTokenInit` and `spnegoNegTokenResp` stay as the client-side builders.

- [ ] **Step 1: Write the failing tests**

```go
func TestIndexOfFindsANeedleShorterThanEightBytes(t *testing.T) {
	if got := indexOf([]byte("Cookie: mstshash=alice"), []byte("mstsha")); got != 8 { t.Fatalf("got %d, want 8", got) }
	if got := indexOf([]byte("abc"), []byte("abcd")); got != -1 { t.Fatalf("got %d, want -1", got) }
	if got := indexOf(nil, ntlmMagic); got != -1 { t.Fatalf("got %d, want -1", got) }
}
func TestChallengeFlagsAreTheOnesClientsRequire(t *testing.T) {
	// flags are the little-endian uint32 at msg[20:24]; TargetName is read through its length and offset fields at 12 and 16
	// agent_hostname "h", default persona, no domain: flags == 0xA28A8205, TargetName == utf16("H")
	// the same with domain "CONTOSO":                flags == 0xA2898205, TargetName == utf16("CONTOSO")
	// persona "samba-ubuntu-2204", no domain:        flags == 0xA08A8205 (no VERSION)
	// in all three: flags & (0x10 | 0x20 | 0x40000000) == 0
}
func TestSPNEGOServerInitIsThirtyBytes(t *testing.T) {
	want := []byte{0x60, 0x1c, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x12, 0x30, 0x10, 0xa0, 0x0e, 0x30, 0x0c,
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	if got := spnegoServerInit(); !bytes.Equal(got, want) { t.Fatalf("% x", got) }
}
func TestSPNEGOSelectAndAcceptBytes(t *testing.T) {
	// spnegoSelectNTLM() == a1 15 30 13 a0 03 0a 01 01 a1 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a
	// spnegoAccept()     == a1 07 30 05 a0 03 0a 01 00
}
func TestSPNEGOChallengeUsesLongFormLengths(t *testing.T) {
	// a real BuildChallenge message (over 127 bytes): out[0] == 0xa1 and out[1] is 0x81 or 0x82
	// derRead walks a1 → 30 → [a0: 0a 01 01] [a1: ntlmOID] [a2: 04 <the message>], rest empty at every level
	// findNTLMBlob(out) returns the message
}
func TestDERReadRefusesLengthsPastTheInput(t *testing.T) // {0x30}, {0x30,0x05,0x00}, {0x30,0x82,0xff,0xff}, {0x30,0x84,0,0,0,1,0}, {0x30,0x80}, nil: ok == false
func FuzzDER(f *testing.F)                                // derRead over rest until !ok or empty; fails if it runs more than len(input)+1 times
```

Update `TestChallengePayloadOffsetsFollowTheVersionBlock` if it assumes `TargetName` is the domain; `TestChallengePreservesTheDeliberatelyWeakFlags` passes unchanged and must.

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors -run 'IndexOf|Challenge|SPNEGO|DER|EveryFuzz'` — FAIL.
- [ ] **Step 3: Implement**; add `FuzzDER` to the CI loop.
- [ ] **Step 4: Run** `cd agent && go test ./... && go vet ./... && gofmt -l .` and 30 seconds each of `FuzzDER`, `FuzzNTLMParse`, `FuzzSMB1Conn` — PASS and clean.
- [ ] **Step 5: Commit** `fix(agent): SPNEGO tokens in valid DER, NTLM challenge flags a current client accepts, indexOf compares the needle`

---

## Part 2 — RDP

### Task 4: The X.224 Connection Request as the standard gives it

**Files:**
- Modify: `agent/internal/sensors/rdp.go` (rewritten), `rdp_test.go`, `fuzz_test.go`, `agent/scripts/rdp_credssp_test.py`, `.github/workflows/ci.yml`

**Interfaces:**
- The request on the wire (MS-RDPBCGR 2.2.1.1), offsets from the first byte of the TPKT header:

  | Offset | Size | Field |
  |---|---|---|
  | 0 | 4 | TPKT: `03 00`, then the whole PDU's length, big-endian |
  | 4 | 1 | LI: the length of the X.224 part after this byte (PDU length − 5) |
  | 5 | 1 | code: Connection Request is `0xE0` in the high nibble (`b & 0xF0 == 0xE0`) |
  | 6 | 2 | DST-REF (zero) |
  | 8 | 2 | SRC-REF |
  | 10 | 1 | class (zero) |
  | 11 | … | variable part: an optional line `Cookie: mstshash=<name>\r\n` or `Cookie: msts=<routing token>\r\n`, then an optional `RDP_NEG_REQ`, then an optional 36-byte correlation structure (type `0x06`) |

  `RDP_NEG_REQ` is 8 bytes: type `0x01`, flags (1), length `08 00` (little-endian 8), `requestedProtocols` (4, little-endian). Protocol bits: `0x1` TLS (`PROTOCOL_SSL`), `0x2` CredSSP (`PROTOCOL_HYBRID`), `0x4` RDSTLS, `0x8` `PROTOCOL_HYBRID_EX`, `0x10` RDSAAD; zero is standard RDP security.
- Produces in `rdp.go`:
  ```go
  const (
      rdpProtocolSSL = 0x1; rdpProtocolHybrid = 0x2; rdpProtocolRDSTLS = 0x4; rdpProtocolHybridEx = 0x8; rdpProtocolRDSAAD = 0x10
      rdpFailSSLRequiredByServer = 0x00000001
      rdpFailSSLCertNotOnServer  = 0x00000003
      rdpMaxCookieUser           = 64
  )
  type rdpCR struct {
      CookieUser   string // from mstshash; at most 64 bytes, bytes outside 0x20–0x7e shown as '?'; "" when absent
      RoutingToken bool   // a "Cookie: msts=" line was present; its value is not kept
      SrcRef       [2]byte
      HasNegReq    bool
      Protocols    uint32
  }
  func parseRDPConnectionRequest(pdu []byte) (rdpCR, bool)          // pdu is the whole TPKT
  func rdpSelect(req rdpCR, haveCert bool) (selected uint32, failure uint32)
  func rdpConnectionConfirm(req rdpCR, selected, failure uint32) []byte
  ```
  - `parseRDPConnectionRequest` is false unless: `pdu[0] == 3`; the TPKT length equals `len(pdu)` and is 11 to `rdpMaxPDU`; `6 <= LI` and `int(LI)+5 <= len(pdu)`; `pdu[5]&0xF0 == 0xE0`. The variable part is `pdu[11 : 5+LI]`. If it begins `Cookie: ` the line runs to the first `\r\n` (no `\r\n`: false). If what follows is at least 8 bytes, begins `0x01` and its bytes 2–3 are `08 00`, it is the negotiation request. Anything after it is ignored.
  - `rdpSelect`: no certificate and TLS or CredSSP asked → failure `rdpFailSSLCertNotOnServer`; `Protocols & 0x2` → selected `0x2`; else `Protocols & 0x1` → selected `0x1`; else failure `rdpFailSSLRequiredByServer`. `PROTOCOL_HYBRID_EX` is never selected.
  - `rdpConnectionConfirm` (MS-RDPBCGR 2.2.1.2): with a selection, 19 bytes `03 00 00 13 | 0e d0 | <client SrcRef> | 12 34 | 00 | 02 1f 08 00 | <selected, 4 bytes LE>`; with a failure, `… | 03 00 08 00 | <failure, 4 bytes LE>`; for a request that had no `RDP_NEG_REQ`, 11 bytes `03 00 00 0b 06 d0 <SrcRef> 12 34 00`. The response flags `0x1f` are what Windows Server 2016 and later send; a client ignores bits it does not know.
- `handleRDPConn(conn, tokenID, id, cert, report)` keeps its signature and reads the TPKT as today. Then, in this order: parse (false → close, nothing reported, nothing written); report one `connection_request`; write the confirm; then by selection: CredSSP → `rdpTLSPause`, TLS, `handleRDPCredSSP`; TLS → `rdpTLSPause`, TLS, read and discard at most one TPKT of at most `rdpMaxPDU` bytes with a 5-second deadline, close; failure or no `RDP_NEG_REQ` → close.
- The `connection_request` detail: `event`, `source_ip`, `cookie_user` (only when non-empty), `routing_cookie` (only when true), `requested_protocols` (the set bits as a list of `"tls"`, `"credssp"`, `"rdstls"`, `"credssp_ex"`, `"rdsaad"`; empty for standard RDP security), `selected` (`"credssp"`, `"tls"` or `"none"`). Severity `medium` when a protocol is selected, `high` when none is (a client that offers no NLA is the rarer one). `cookie_hint` and `requested_security` are gone.
- `rdp_test.go`: `rdpConnectionRequest(protocol byte)` is replaced by `rdpCRBytes(cookie string, protocols uint32, withNegReq bool) []byte`, which builds the standard layout (LI computed, protocols as four little-endian bytes). `fuzz_test.go`'s `rdpConnectionRequestNoCookie` goes; seeds use `rdpCRBytes`.
- `agent/scripts/rdp_credssp_test.py`: the request becomes `var = b"Cookie: mstshash=f0test\r\n" + b"\x01\x00\x08\x00" + struct.pack("<I", 2)` and `x224 = bytes([6 + len(var), 0xe0]) + b"\x00" * 5 + var`; the confirm is read as type `cc[11]`, selected protocol `cc[15]`; the unused `time` import is moved to the top.

- [ ] **Step 1: Write the failing tests**

```go
func TestRDPParsesTheStandardLayout(t *testing.T) {
	pdu := rdpCRBytes("alice", rdpProtocolSSL|rdpProtocolHybrid, true)
	if pdu[4] != byte(len(pdu)-5) || pdu[5] != 0xe0 { t.Fatalf("the builder is not the standard layout: % x", pdu[:11]) }
	req, ok := parseRDPConnectionRequest(pdu)
	if !ok || req.CookieUser != "alice" || !req.HasNegReq || req.Protocols != 3 { t.Fatalf("%+v %v", req, ok) }
}
func TestRDPTheOldLayoutIsNoLongerAccepted(t *testing.T) {
	// 03 00 00 2b | e0 00 00 00 00 00 00 | "Cookie: mstshash=alice\r\n" | 01 00 08 02 00 00 00 00   (the type where the LI belongs)
	// parseRDPConnectionRequest → false; through runRDP: no trigger, nothing written
}
func TestRDPAnswersByWhatTheClientOffers(t *testing.T) { // Review Focus 4 is the last two rows
	// protocols 0x3, cert present → written begins 03 00 00 13 0e d0 00 00 12 34 00 02 1f 08 00 02 00 00 00; trigger selected "credssp", severity "medium"
	// protocols 0xb (TLS, CredSSP, CredSSP-EX) → the same selection, 02
	// protocols 0x1 → … 02 1f 08 00 01 00 00 00; selected "tls"
	// protocols 0x3, cert nil → … 03 00 08 00 03 00 00 00; selected "none"
	// protocols 0x0 with RDP_NEG_REQ → written is exactly 03 00 00 13 0e d0 00 00 12 34 00 03 00 08 00 01 00 00 00; one trigger, severity "high", selected "none", requested_protocols empty
	// no RDP_NEG_REQ → written is exactly 03 00 00 0b 06 d0 00 00 12 34 00; one trigger, severity "high"
}
func TestRDPTheConfirmEchoesTheClientsSourceReference(t *testing.T) // SRC-REF ab cd in the request → bytes 6–7 of the confirm
func TestRDPCookieUserIsCappedAndPrintable(t *testing.T) {
	// a 200-byte name → 64 bytes; "al\x01ice" → "al?ice"
	// "Cookie: msts=3640205228.15629.0000\r\n" → CookieUser "", RoutingToken true, and the NEG_REQ after it is still read
	// "Cookie: mstshash=alice" with no CRLF → not parsed, not reported
}
func TestRDPLengthIndicatorMustFitTheTPKT(t *testing.T) // LI 5 → false; LI = len-4 → false; LI = len-9 (bytes after its range) → true, those bytes ignored
func TestRDPCorrelationInfoAfterTheRequestIsIgnored(t *testing.T) // NEG_REQ flags 0x08 followed by 36 bytes of type 0x06: Protocols still read
func FuzzRDPConnectionRequest(f *testing.F)              // parseRDPConnectionRequest; a parsed CookieUser is at most 64 bytes of 0x20–0x7e
```

The three existing refusal tests (`…NothingAfterIt…`, `…ShortAndOversized…`, `…Truncated…`) stay and pass; `TestRDPConnectionRequestIsReported` is rewritten on `rdpCRBytes("alice", 0, true)` and asserts `cookie_user == "alice"`.

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors -run 'RDP|EveryFuzz'` — FAIL.
- [ ] **Step 3: Implement**; update `FuzzRDPConn`'s seeds; add `FuzzRDPConnectionRequest` to the CI loop.
- [ ] **Step 4: Run** `cd agent && go test ./... && go vet ./... && gofmt -l .`; 30 seconds each of `FuzzRDPConn` and `FuzzRDPConnectionRequest`; `make -C agent build && node scripts/e2e/security.mjs 6 7` — all pass.
- [ ] **Step 5: Commit** `fix(agent): read the X.224 connection request as the standard gives it; answer with RDP_NEG_RSP or RDP_NEG_FAILURE`

### Task 5: A certificate that survives a restart, CredSSP, and `xfreerdp3`

**Files:**
- Create: `agent/internal/sensors/rdp_cert.go`, `rdp_cert_test.go`, `rdp_credssp_test.go`, `rdp_realclient_test.go`, `agent/internal/sensors/testdata/rdp/xfreerdp3-cr.bin`, `agent/internal/sensors/testdata/rdp/xfreerdp3-credssp.bin`
- Modify: `agent/internal/sensors/rdp.go`, `rdp_credssp.go`, `persona_test.go`, `fuzz_test.go`, `testconn_test.go`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `KeyStore`, `sensorKeys`, `sensorKeyName` (Task 1); `derTLV`, `derRead`, `spnegoChallenge`, `spnegoSelectNTLM`, `spnegoWrapped` (Task 3); `handleRDPConn` (Task 4).
- Produces in `rdp_cert.go`: `func rdpCertificate(ks KeyStore, name string, id Identity, now time.Time) (*tls.Certificate, error)`.
  - The stored value is PEM: one `PRIVATE KEY` block (PKCS#8, RSA 2048) followed by one `CERTIFICATE` block.
  - A new certificate: a random 16-byte positive serial; subject common name `id.DNSHostname` and nothing else; `DNSNames` the same; valid from `now − 24 h` to `now + 180 days`; key usage key encipherment and data encipherment; extended key usage server authentication; SHA-256 with RSA.
  - On load: a value that does not parse is logged and replaced by a new key and certificate. A certificate whose common name is not `id.DNSHostname`, or with fewer than 7 days left, is reissued **for the same key** and stored with `Replace`.
  - `RDPSensor.Start` calls `rdpCertificate(sensorKeys(), sensorKeyName("rdp", port, "pem"), id, time.Now())`. `selfSignedCert` is deleted.
- `TSRequest` (MS-CSSP 2.2.1) is a DER `SEQUENCE` of context-tagged fields: `a0` version (INTEGER), `a1` negoTokens (`SEQUENCE OF SEQUENCE { a0 OCTET STRING }`), `a2` authInfo, `a3` pubKeyAuth, `a4` errorCode (INTEGER), `a5` clientNonce. Produces in `rdp_credssp.go`:
  ```go
  const tsRequestMax = 16 << 10
  type tsRequest struct {
      Version       int
      NegoToken     []byte // the first token, or nil
      HasPubKeyAuth bool
  }
  func readTSRequest(r io.Reader) ([]byte, error)             // one element: tag 0x30, a short, 0x81 or 0x82 length of at most tsRequestMax, then io.ReadFull
  func parseTSRequest(b []byte) (tsRequest, bool)             // at most 8 fields; unknown tags skipped
  func buildTSRequestToken(version int, token []byte) []byte  // 30 { a0 { 02 01 v }  a1 { 30 { 30 { a0 { 04 token } } } } }
  func buildTSRequestError(version int, status uint32) []byte // 30 { a0 { 02 01 v }  a4 { 02 04 <status, big-endian> } }
  var rdpAfterTLS = func(c net.Conn) net.Conn { return c }    // tests record through it
  ```
- `handleRDPCredSSP` keeps its signature, its 15-second deadline and its bound of 3 rounds. Each round reads one `TSRequest` with `readTSRequest` (the single `Read` of up to 8 KiB goes), and answers with version `min(max(client version, 2), 6)`:
  1. No `NegoToken` → return.
  2. `findNTLMBlob(NegoToken)` is nil and the token is SPNEGO-wrapped (a client that led with another mechanism) → `buildTSRequestToken(v, spnegoSelectNTLM())`.
  3. An NTLM NEGOTIATE → `BuildChallenge`; the reply's token is `spnegoChallenge(challenge)` when the client's token was SPNEGO-wrapped, the bare challenge when it was not. The answer mirrors the client's wrapping.
  4. An NTLM AUTHENTICATE → the `credssp_credentials` trigger exactly as today; then, when the client's version is 3 or more, `buildTSRequestError(v, 0xC000006D)` (`STATUS_LOGON_FAILURE`); return.
- **Verify against a capture** (Step 1 settles all three): whether `xfreerdp3` wraps its NTLM in SPNEGO or sends it bare; whether its first token carries NTLM at all (rule 2); and that it accepts `accept-incomplete` in rule 2 without asking for a `mechListMIC`.
- Produces in `testconn_test.go`: `var updateFixtures = flag.Bool("update-fixtures", false, "rewrite testdata from the real clients")`; `newTeeConn(c net.Conn) *teeConn` with `Recorded() []byte` (what `Read` returned, at most 1 MiB). Tasks 8 and 11 use both.

- [ ] **Step 1: Capture the real client first.** Write `TestRDPRealClientXfreerdp` (below) and the `rdpAfterTLS` seam only, then run `cd agent && go test ./internal/sensors -run TestRDPRealClientXfreerdp -v -update-fixtures`. It fails (the handler still reads with one `Read` and answers in the old wrapping) but writes both fixture files. Read them: `xxd internal/sensors/testdata/rdp/xfreerdp3-cr.bin` must show `03 00 … e0` with `Cookie: mstshash=alice`; in `xfreerdp3-credssp.bin` find the first `04 <len>` under `a0`: the byte after it is `0x60` (SPNEGO), or `N` of `NTLMSSP` (bare). Note in the commit message which it is and whether an NTLM token is present. Check the client's options with `xfreerdp3 /help | grep -E 'auth-only|cert'` and use the spelling it prints.

```go
func TestRDPRealClientXfreerdp(t *testing.T) {
	bin, err := exec.LookPath("xfreerdp3")
	if err != nil { t.Skip("xfreerdp3 is not installed") }
	// serveListener on 127.0.0.1:0; the handler wraps the connection in a teeConn and calls handleRDPConn with a
	// certificate from rdpCertificate(sensorKeys(), "rdp-test.pem", id, time.Now()); rdpAfterTLS wraps the TLS connection in a second teeConn
	// exec.CommandContext(30 s, bin, "/v:127.0.0.1:<port>", "/u:alice", "/p:x", "/cert:ignore", "+auth-only"); its exit status is not asserted: the logon is refused
	// if no connection reached the listener, t.Skipf with the client's stderr (no display); once one has, every assertion applies:
	//   one connection_request with cookie_user "alice" and selected "credssp"
	//   one credssp_credentials with username "alice" and a hashcat value containing "alice::"
	// with -update-fixtures: xfreerdp3-cr.bin = the first TPKT of the outer tee; xfreerdp3-credssp.bin = the inner tee's bytes
}
```

- [ ] **Step 2: Write the failing tests**

```go
func TestRDPCertificateSurvivesARestart(t *testing.T) {
	// one KeyStore, rdpCertificate twice an hour apart: Certificate[0] byte-equal
}
func TestRDPCertificateIsReissuedForANewHostNameWithTheSameKey(t *testing.T) // CN == the new id.DNSHostname; public keys equal; certificate bytes differ; the store holds the new one
func TestRDPCertificateIsReissuedInItsLastWeek(t *testing.T)                // now + 174 days: NotAfter later than before, key equal; now + 172 days: unchanged
func TestRDPCertificateRecoversFromAValueThatDoesNotParse(t *testing.T)     // the store holds "garbage": a usable pair comes back and is stored
func TestRDPCertificateLooksLikeTheHostsOwn(t *testing.T) {
	// serial != 1; two stores give different serials; Subject.String() == "CN=" + id.DNSHostname; NotAfter − NotBefore == 181 days
	// Subject, Issuer and DNSNames contain none of "hpot", "deception", "honey", "canary", "decoy" in any case
}
func TestTSRequestRoundTrip(t *testing.T) // parseTSRequest(buildTSRequestToken(6, tok)) == {6, tok, false}; a 300-byte token is framed with 0x82 lengths
func TestTSRequestWithABareNTLMToken(t *testing.T) {
	// 30 37 a0 03 02 01 06 a1 30 30 2e 30 2c a0 2a 04 28 <a 40-byte NTLM NEGOTIATE>: Version 6, NegoToken those 40 bytes
}
func TestCredSSPAnswersInTheClientsWrapping(t *testing.T) {
	// a bare NEGOTIATE in → the reply's NegoToken begins "NTLMSSP\x00" 02 00 00 00
	// spnegoNegTokenInit(NEGOTIATE) in → the reply's NegoToken[0] == 0xa1, contains ntlmOID and a CHALLENGE
	// an SPNEGO init whose only token is not NTLM → the reply's NegoToken == spnegoSelectNTLM()
	// client version 2 → reply version 2; client version 9 → reply version 6
}
func TestCredSSPCapturesAndAnswersLogonFailure(t *testing.T) {
	// TSRequest(6, spnegoNegTokenInit(NEGOTIATE)), then TSRequest(6, spnegoNegTokenResp(ntlmv2Authenticate())) with a pubKeyAuth field
	// one trigger: event "credssp_credentials", username "alice", domain "CORP"; hashcat begins `CORP\alice::CORP:` followed by the hex of the challenge the first reply carried
	// the last bytes written are exactly 30 0d a0 03 02 01 06 a4 06 02 04 c0 00 00 6d
	// the same with client version 2: nothing written after the capture
}
func TestCredSSPReadsATSRequestSplitAcrossReads(t *testing.T) // a connection that returns one byte per Read: the same capture
func TestCredSSPRefusesAnOversizedTSRequest(t *testing.T)     // 30 82 ff ff then 100 bytes: no trigger, nothing written, returns before reading the body
func TestRDPFixtureFromXfreerdp(t *testing.T) {
	// parseRDPConnectionRequest(xfreerdp3-cr.bin): true, CookieUser "alice", Protocols & rdpProtocolHybrid != 0
	// handleRDPCredSSP(newScriptConn(xfreerdp3-credssp.bin), …): one credssp_credentials with username "alice"
}
func FuzzTSRequest(f *testing.F)  // parseTSRequest
func FuzzRDPCredSSP(f *testing.F) // handleRDPCredSSP(newScriptConn(data), "tok", id, discardTriggers): the handler past the TLS layer, over the package's in-memory connection; seeds: the two-request conversation, bare and SPNEGO-wrapped, and the fixture
```

`TestRDPCertificateCommonNameMatchesTheIdentity` (`persona_test.go`) and `FuzzRDPConn` take their certificate from `rdpCertificate` with a fresh in-memory store.

- [ ] **Step 3: Run** `cd agent && go test ./internal/sensors -run 'RDP|CredSSP|TSRequest|EveryFuzz'` — FAIL.
- [ ] **Step 4: Implement**; add `FuzzTSRequest` and `FuzzRDPCredSSP` to the CI loop.
- [ ] **Step 5: Run** `cd agent && go test ./internal/sensors -run TestRDPRealClientXfreerdp -v -update-fixtures` — PASS with the client present; then `go test ./... && go vet ./... && gofmt -l .` and 30 seconds each of the two new targets and `FuzzRDPConn`. Run `python3 agent/scripts/rdp_credssp_test.py 127.0.0.1 <port> alice x CORP` against a running sensor: step 3 prints a type-2 challenge.
- [ ] **Step 6: Commit** the code and both fixtures: `feat(agent): the RDP certificate lives in the state directory; CredSSP reads whole TSRequests and answers in the client's wrapping`

---

## Part 3 — SMB

SMB2 message layouts below are from MS-SMB2 section 2.2. Offsets are from the first byte of the command's own 64-byte header (in a compound, of that command's header), integers are little-endian. The header:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `fe 'S' 'M' 'B'` |
| 4 | 2 | StructureSize, 64 |
| 6 | 2 | CreditCharge |
| 8 | 4 | Status (in a response) |
| 12 | 2 | Command |
| 14 | 2 | CreditRequest / CreditResponse |
| 16 | 4 | Flags: `0x1` response, `0x4` related operation, `0x8` signed |
| 20 | 4 | NextCommand: offset to the next command's header, zero for the last |
| 24 | 8 | MessageId |
| 32 | 4 | Reserved (a process id in practice) |
| 36 | 4 | TreeId |
| 40 | 8 | SessionId |
| 48 | 16 | Signature |

Commands: `0x00` NEGOTIATE, `0x01` SESSION_SETUP, `0x02` LOGOFF, `0x03` TREE_CONNECT, `0x04` TREE_DISCONNECT, `0x05` CREATE, `0x06` CLOSE, `0x07` FLUSH, `0x08` READ, `0x09` WRITE, `0x0a` LOCK, `0x0b` IOCTL, `0x0c` CANCEL, `0x0d` ECHO, `0x0e` QUERY_DIRECTORY, `0x0f` CHANGE_NOTIFY, `0x10` QUERY_INFO, `0x11` SET_INFO, `0x12` OPLOCK_BREAK.

Status codes used: `0xC0000016` MORE_PROCESSING_REQUIRED, `0xC000006D` LOGON_FAILURE, `0xC0000022` ACCESS_DENIED, `0xC00000BB` NOT_SUPPORTED, `0xC000000D` INVALID_PARAMETER, `0xC0000203` USER_SESSION_DELETED, `0xC00000CC` BAD_NETWORK_NAME, `0xC00000C9` NETWORK_NAME_DELETED, `0xC0000034` OBJECT_NAME_NOT_FOUND, `0xC0000128` FILE_CLOSED, `0xC00000BA` FILE_IS_A_DIRECTORY, `0xC0000103` NOT_A_DIRECTORY, `0xC0000010` INVALID_DEVICE_REQUEST, `0xC0000011` END_OF_FILE, `0xC000011F` TOO_MANY_OPENED_FILES, `0xC000009A` INSUFFICIENT_RESOURCES, `0x80000006` NO_MORE_FILES, `0xC000000F` NO_SUCH_FILE, `0xC0000003` INVALID_INFO_CLASS, `0xC0000004` INFO_LENGTH_MISMATCH.

Every response with a status other than success or MORE_PROCESSING_REQUIRED carries the 9-byte error body `09 00 00 00 00 00 00 00 00`.

### Task 6: SMB1 legacy offsets; SMB2 negotiates 2.1 and admits a guest session

**Files:**
- Create: `agent/internal/sensors/smb2.go`, `smb2_session_test.go`
- Modify: `agent/internal/sensors/smb.go`, `smb1.go`, `smb1_test.go`, `smb2_test.go`, `smbtransport.go`, `tcpserver.go`, `fuzz_test.go`, `persona_test.go`

**Interfaces:**
- Consumes: `ParseDecoyFiles` (Task 2); `spnegoServerInit`, `spnegoChallenge`, `spnegoSelectNTLM`, `spnegoAccept`, `spnegoWrapped` (Task 3).
- **SMB1 legacy session setup** (MS-CIFS 2.2.4.53.1). After the 32-byte header: WordCount at 32 (13), AndX at 33–36, MaxBufferSize 37, MaxMpxCount 39, VcNumber 41, SessionKey 43, OEMPasswordLen 47, UnicodePasswordLen 49, **Reserved 51–54**, Capabilities 55, ByteCount 59, data from 61: OEMPassword, UnicodePassword, one pad byte when strings are Unicode (flags2 `0x8000`) and the next offset from the start of the SMB header is odd, then AccountName, PrimaryDomain, NativeOS, NativeLanMan, each null-terminated (two zero bytes in Unicode). There is no account length field: `handleSMB1LegacySetup` read one from 51, which is Reserved.
  - Produces: `func smb1LegacyNames(buf []byte) (account, domain string, ok bool)` — false unless WordCount is 13 and both password ranges lie inside the message; each name at most 256 characters. `handleSMB1LegacySetup` uses it; `account` of the form `DOMAIN\user` is split only when PrimaryDomain is empty.
- Produces in `smb.go`:
  ```go
  type smbConfig struct {
      Share string   // "" when none is configured: no session is admitted
      FS    *DecoyFS
  }
  func parseSMBConfig(cfg map[string]interface{}) smbConfig // "share" must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$, else it is logged and ignored
  func handleSMBConn(conn net.Conn, tokenID string, id Identity, cfg smbConfig, report Reporter) // one more parameter; tests and fuzz targets pass smbConfig{} where they passed nothing
  var smbShareConnTotal = 300 * time.Second // a connection's total when a share is configured; 60 s (connTotal) without
  var smbIdle = 60 * time.Second            // the read deadline for each message after the first
  var smbNewID = func() uint64 { … }        // 8 random non-zero bytes; tests make it a counter
  const smbMaxFrame = 128 << 10             // replaces the three 64 KiB (and one 16 KiB) frame limits in smb.go and smbtransport.go
  ```
  `tcpserver.go` gains `serveListenerFor(ctx, name, ln, tokenID, total, handle, report)`; `serveListener` calls it with `connTotal`. `SMBSensor.Start` listens itself and uses `smbShareConnTotal` when `Share != ""`. The longer total is this plan's call: a browse that is cut after 60 seconds tells the intruder more than it protects.
- Produces in `smb2.go`:
  ```go
  const smb2MaxCompound = 16
  const smb2MaxRequests = 4096 // commands served on one connection
  type smb2Request struct {
      Command       uint16
      CreditRequest uint16
      Flags         uint32
      MessageID     uint64
      TreeID        uint32
      SessionID     uint64
      Msg           []byte // this command from its header to the next command or the end of the frame
  }
  type smb2Result struct {
      Status    uint32
      Body      []byte   // nil: the 9-byte error body
      TreeID    uint32
      FileID    [16]byte // set by a successful CREATE; a related command reads it (Task 7)
      HasFile   bool
      Close     bool     // close the connection after writing
      NoReply   bool     // CANCEL
  }
  func parseSMB2Frame(frame []byte) ([]smb2Request, bool) // false: a command shorter than 64 bytes, a NextCommand below 64, not a multiple of 8 or past the frame, more than smb2MaxCompound
  func smb2Response(req smb2Request, res smb2Result, sessionID uint64) []byte
  func joinSMB2Responses(rs [][]byte) []byte              // pads every response but the last to 8 bytes and sets its NextCommand
  func smb2PickDialect(dialects []uint16) (uint16, bool)  // 0x0210 if offered, else 0x0202, else false
  type smb2Conn struct { /* transport, identity, token, reporter, smbConfig, dialect, sessionID, authed, user, domain, challenge; Task 7 adds trees and opens */ }
  func serveSMB2(c *smb2Conn, first []byte)               // replaces smbSessionLoop; first is the NEGOTIATE frame, or nil after a multi-protocol answer
  func (c *smb2Conn) handle(req smb2Request, prev *smb2Result) smb2Result
  ```
  - A response header: StructureSize 64; CreditCharge, MessageId and bytes 32–35 copied from the request; Status; Command; CreditResponse `min(max(CreditRequest, 1), 32)`; Flags `0x1 | (request Flags & 0x4)`; TreeId from the result; SessionId; Signature zero. Message ids are echoed and not checked against a credit window.
  - `serveSMB2` reads a frame with the transport (`smbIdle` deadline), splits it, calls `handle` for each command in order passing the previous result, writes all responses as one frame, and stops on a transport error, a `false` from `parseSMB2Frame`, a result with `Close`, or `smb2MaxRequests`. When the connection ends it logs one line: `[smb] <ip> commands: <names in first-seen order>; not served: <codes and info classes>`. That line is what Tasks 7 and 8 capture from the real client.
- **NEGOTIATE.** Request: DialectCount at 66, Dialects from 100 (2 bytes each, at most 64). No dialect at or below 2.1 → `0xC00000BB` and `Close`. Response body, 65 fixed bytes then the token:

  | Offset | Size | Value |
  |---|---|---|
  | 64 | 2 | StructureSize 65 |
  | 66 | 2 | SecurityMode `0x0001` (signing enabled, not required; today's `0x0002` demands it) |
  | 68 | 2 | DialectRevision: `0x0210` or `0x0202` |
  | 70 | 2 | 0 |
  | 72 | 16 | ServerGuid: `id.GUID` |
  | 88 | 4 | Capabilities 0 (no DFS, leasing, large MTU or encryption) |
  | 92 / 96 / 100 | 4 each | MaxTransactSize, MaxReadSize, MaxWriteSize: 65 536 |
  | 104 | 8 | SystemTime: `filetimeNow()` |
  | 112 | 8 | ServerStartTime 0 |
  | 120 | 2 | SecurityBufferOffset 128 |
  | 122 | 2 | SecurityBufferLength 30 |
  | 124 | 4 | 0 |
  | 128 | 30 | `spnegoServerInit()` |

  Today's response writes the buffer's offset and length at 112 and 114, over ServerStartTime; this closes the first "known protocol gap" of `docs/AGENT-GUIDE.md`.
- **An SMB1 negotiate that offers SMB2** (dialect strings `SMB 2.???` or `SMB 2.002`, as Windows with SMB1 enabled and older Samba send), when a share is configured: answer with the SMB2 NEGOTIATE response above, MessageId 0, DialectRevision `0x02FF` when `SMB 2.???` was offered and `0x0202` otherwise, then `serveSMB2(c, nil)` (after `0x02FF` the client sends an SMB2 NEGOTIATE of its own, handled as above). Without a share, and for a client that offers no SMB2 dialect, the SMB1 path is unchanged: it captures and refuses. Produces `func smb1OffersSMB2(req []byte) (wildcard, v202 bool)`.
- **SESSION_SETUP.** Request: the security buffer through `smb2SecurityBuffer(req.Msg)`. Response body: StructureSize 9 at 64, SessionFlags at 66 (2), SecurityBufferOffset 72 at 68 (2), SecurityBufferLength at 70 (2), buffer at 72.
  1. The buffer holds an NTLM NEGOTIATE → status `0xC0000016`, SessionId `smbNewID()` (kept for the connection), SessionFlags 0, buffer `spnegoChallenge(challenge)`, or the bare challenge when the client's buffer was not SPNEGO-wrapped.
  2. SPNEGO-wrapped with no NTLM message inside → `0xC0000016` with `spnegoSelectNTLM()`.
  3. An NTLM AUTHENTICATE → the `ntlm_credentials` trigger exactly as today. Then, **without a share**: `0xC000006D`, `Close` (today's behaviour). **With a share**: status 0; SessionFlags `0x0001` (`SMB2_SESSION_FLAG_IS_GUEST`), or `0x0002` (null session) when the user name and the NT response are both empty; buffer `spnegoAccept()`, or empty for a bare client; the connection is authenticated and its user and domain are kept for later reports.
  4. Anything else → `0xC000000D`, `Close`.
  - Any other command before the session is authenticated → `0xC0000203`. Commands other than NEGOTIATE and SESSION_SETUP on an authenticated session answer `0xC00000BB` until Tasks 7 and 8.
- **Verify against a capture** (Step 1): that `smbclient` sends its AUTHENTICATE to this challenge; that it accepts the guest answer without a `mechListMIC` (expected, as `SIGN` is not negotiated); and that it goes on to TREE_CONNECT.

- [ ] **Step 1: Capture the real client first.** Write `TestSMBRealClientAuthenticates` and run it with `-v` before implementing. It fails at the first `smbclient` step the sensor does not serve; the client's `-d 5` output in the test log names the step. Keep that output in the commit message.

```go
func TestSMBRealClientAuthenticates(t *testing.T) {
	bin, err := exec.LookPath("smbclient")
	if err != nil { t.Skip("smbclient is not installed") }
	// serveListenerFor on 127.0.0.1:0, share "Finance", one inline file
	// exec.CommandContext(30 s, bin, "//127.0.0.1/Finance", "-p", port, "-U", "alice%x", "-s", "/dev/null", "-d", "5", "-c", "ls")
	// triggers hold an ntlm_credentials with username "alice"; the connection's summary line lists TREE_CONNECT: the session was admitted
	// the client's exit status and its listing are Task 8's business
}
```

- [ ] **Step 2: Write the failing tests** (`fixSMBIDs(t)` makes `smbNewID` count from `0x0000100000000001`; `smb2Req(command uint16, messageID, sessionID uint64, treeID uint32, body []byte) []byte` builds a request; both go in `smb2_test.go`)

```go
func TestSMB1LegacySetupReadsAccountAndDomainFromTheData(t *testing.T) {
	// legacy negotiate, then smb1SessionSetupLegacy(): legacy_credentials has username "alice" and domain "WORKGROUP" (today: both empty)
	// the same request with flags2 0x8000 and UTF-16 names after one pad byte: the same
	// WordCount 12, or a password length past the end: no trigger
}
func TestSMB2NegotiateSelects21AndPutsTheSecurityBufferAt128(t *testing.T) {
	// request: dialects 0x0202 0x0210 0x0300 0x0302 0x0311, MessageId 0, CreditRequest 31. r is the reply.
	// LE16(r[4:]) == 64; LE32(r[8:]) == 0; LE16(r[12:]) == 0; LE16(r[14:]) == 31; LE32(r[16:]) == 1; LE64(r[24:]) == 0
	// LE16(r[64:]) == 65; LE16(r[66:]) == 1; LE16(r[68:]) == 0x0210; r[72:88] == id.GUID; LE32(r[88:]) == 0
	// LE32 at 92, 96 and 100 == 65536; LE64(r[112:]) == 0; LE16(r[120:]) == 128; LE16(r[122:]) == 30; r[128:158] == spnegoServerInit(); len(r) == 158
}
func TestSMB2NegotiateDialectChoice(t *testing.T)        // {0x0202} → 0x0202; {0x0300, 0x0311} → status 0xC00000BB then the connection ends; DialectCount 65 → ends without a reply; CreditRequest 0 → CreditResponse 1; 500 → 32
func TestSMB1NegotiateOfferingSMB2IsAnsweredInSMB2(t *testing.T) // dialects "NT LM 0.12", "SMB 2.002", "SMB 2.???" with a share: the reply begins fe 'S' 'M' 'B', dialect 0x02FF, MessageId 0; only "SMB 2.002": 0x0202; without a share: an ff 'S' 'M' 'B' reply as today
func TestSMB2SessionIsAdmittedAsGuestWhenAShareIsConfigured(t *testing.T) {
	// NEGOTIATE; SESSION_SETUP(spnegoNegTokenInit(ntlmNegotiateMessage())) MessageId 1; SESSION_SETUP(spnegoNegTokenResp(ntlmv2Authenticate())) MessageId 2 with the SessionId of reply 1
	// reply 1: status 0xC0000016; SessionId 0x0000100000000001; MessageId 1; LE16(r[66:]) == 0; LE16(r[68:]) == 72; r[72] == 0xa1; the buffer holds a CHALLENGE
	// reply 2: status 0; LE16(r[66:]) == 0x0001; the same SessionId; MessageId 2; buffer == a1 07 30 05 a0 03 0a 01 00
	// triggers: negotiate, then ntlm_credentials with username "alice" and a hashcat value holding the hex of reply 1's challenge
}
func TestSMB2SessionIsRefusedWithoutAShare(t *testing.T) // reply 2: status 0xC000006D, body 09 00 00 00 00 00 00 00 00; the connection is then closed; the same ntlm_credentials trigger
func TestSMB2ABareNTLMClientGetsABareChallenge(t *testing.T)    // reply 1's buffer begins "NTLMSSP\x00" 02; reply 2's buffer is empty
func TestSMB2ANullSessionIsFlaggedNull(t *testing.T)            // an AUTHENTICATE with empty user and responses: SessionFlags 0x0002
func TestSMB2ACommandBeforeTheSessionIsRefused(t *testing.T)    // TREE_CONNECT right after NEGOTIATE: 0xC0000203
func TestSMB2SessionIDsDiffer(t *testing.T)                     // without fixSMBIDs, two connections: two different non-zero ids
func TestSMB2FrameSplitting(t *testing.T)                       // one command; three chained; NextCommand 60, 65, past the end; 17 chained: the last four false
```

`TestSMB2SessionSetupFromAConformantClientGetsAChallenge` and the persona tests that read the negotiate response follow the new layout.

- [ ] **Step 3: Run** `cd agent && go test ./internal/sensors -run 'SMB'` — FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .`; 30 seconds each of `FuzzSMB1Conn`, `FuzzSMB2Conn`, `FuzzSMBFraming`; `go test ./internal/sensors -run TestSMBRealClientAuthenticates -v` — PASS with the client present. If the client stops before its AUTHENTICATE, the challenge is at fault: fix it in `BuildChallenge` and its test, not here.
- [ ] **Step 6: Commit** `feat(agent): SMB2 negotiates 2.1 with a conformant response and admits a guest session when a share is configured; SMB1 legacy names from their real offsets`

### Task 7: The share: tree connect, create, close, read; every write refused

**Files:**
- Create: `agent/internal/sensors/smb2_tree.go`, `smb2_tree_test.go`
- Modify: `agent/internal/sensors/smb2.go`, `tcpserver.go`, `fuzz_test.go`, `guard_test.go` or `lifecycle_test.go`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `smb2Conn`, `smb2Request`, `smb2Result`, `handle`, `fixSMBIDs`, `smb2Req` (Task 6); `DecoyFS` (Task 2).
- Produces:
  ```go
  const (
      smb2MaxTrees          = 8
      smb2MaxOpens          = 16
      smb2MaxRefusalReports = 16
      smbWriteAccess        = 0x500D0156 // write data, append, write EA, delete child, write attributes, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
      smbReadOnlyAccess     = 0x001200A9 // what a tree grants
  )
  type smb2Tree struct { id uint32; ipc bool }
  type smb2Open struct {
      id           [16]byte // persistent: a counter from 1; volatile: smbNewID()
      tree         uint32
      dir          bool
      file         DecoyFile
      readReported bool
      next         int      // Task 8: the next directory entry
  }
  func (c *smb2Conn) open(req smb2Request, at int, prev *smb2Result) (*smb2Open, uint32) // the 16-byte file id at offset `at`; sixteen 0xFF bytes in a related command mean prev's; a status when it names nothing
  func (c *smb2Conn) refuse(operation, file string, extra map[string]interface{}) smb2Result // 0xC0000022, and a write_refused trigger for the first 16 on the connection
  func decoyIndex(id Identity, name string) uint64 // first 8 bytes of sha256(id.GUID + name), little-endian: a file's stable 64-bit id
  func smbFileTime(t time.Time) uint64             // FILETIME
  ```
- **TREE_CONNECT.** Request: PathOffset at 68 (2), PathLength at 70 (2), a UTF-16 path `\\server\share`, at most 520 bytes. The share is what follows the last backslash, compared ignoring ASCII case with the configured share and with `IPC$`. Response body (16 bytes): StructureSize 16 at 64; ShareType at 66 (`0x01` disk, `0x02` pipe); 0 at 67; ShareFlags at 68 (4): 0 for the share, `0x30` for `IPC$`; Capabilities 0 at 72; MaximalAccess `0x001200A9` at 76. The header's TreeId is a counter from 1. Unknown share → `0xC00000CC`; a ninth tree → `0xC000009A`. Each attempt reports `tree_connect` (`medium`): `share` (at most 80 characters), `granted`, `username`, `domain`, `source_ip`.
- **CREATE.** Request: DesiredAccess 88, CreateDisposition 100, CreateOptions 104, NameOffset 108 (2), NameLength 110 (2); the name is UTF-16 with no leading backslash, empty for the share's root; create contexts are ignored. Decided in this order:
  1. On the `IPC$` tree → `refuse("pipe", name)`: a named pipe open.
  2. `CreateDisposition != 1` (anything but FILE_OPEN), or `DesiredAccess & smbWriteAccess != 0`, or `CreateOptions & 0x1000` (delete on close) → `refuse("create", name)`.
  3. Name empty → the root directory, unless `CreateOptions & 0x40` (non-directory) → `0xC00000BA`.
  4. `c.cfg.FS.Lookup(name)` finds it → that file, unless `CreateOptions & 0x01` (directory) → `0xC0000103`.
  5. Otherwise (a name with a backslash included) → `0xC0000034`.
  6. Seventeenth open handle → `0xC000011F`.

  Response body (88 bytes): StructureSize 89 at 64; OplockLevel 0; Flags 0; CreateAction 1 at 68; CreationTime 72, LastAccessTime 80, LastWriteTime 88, ChangeTime 96 (all the file's `Modified`; for the root, the latest `Modified` of its files); AllocationSize 104 (the size rounded up to 4 096); EndOfFile 112; FileAttributes 120 (`0x20` file, `0x10` directory); 0 at 124; FileId 128 (16); create contexts offset and length 0 at 144 and 148.
- **CLOSE.** Request: Flags at 66 (2), FileId at 72. Response body (60 bytes): StructureSize 60 at 64, Flags at 66, then at 72–124 the same six times and sizes and the attributes as CREATE when request Flags has `0x1`, zeros otherwise. Unknown handle → `0xC0000128`.
- **READ.** Request: Length 68 (4), Offset 72 (8), FileId 80. Response body: StructureSize 17 at 64; DataOffset `0x50` at 66; DataLength at 68 (4); DataRemaining 0 at 72; 0 at 76; data at 80. Serves `min(Length, 65536, size − Offset)` bytes; `Offset >= size` → `0xC0000011`; a directory handle → `0xC0000010`. The first READ on a handle reports `file_read` (`high`): `share`, `file`, `size`, `artifact_of` (when set), `username`, `domain`, `source_ip`.
- **Refused and reported**, each through `refuse`: WRITE (`"write"`, FileId at 80), SET_INFO (`"set_info"`, FileId at 80: renames and deletes come this way), LOCK (`"lock"`, FileId at 72), FLUSH (`"flush"`, FileId at 72), and every IOCTL but Task 8's one (`"ioctl"`, with `code` as `0x%08x` of the CtlCode at 68). The trigger `write_refused` (`high`) carries `operation`, `share`, `file` (the open's name, when the handle is known), `username`, `domain`, `source_ip`.
- **The rest:** TREE_DISCONNECT and LOGOFF answer the 4-byte body `04 00 00 00`; the first drops the tree and its handles, the second ends the session (later commands get `0xC0000203`). ECHO answers the same body. CANCEL gets no reply. CHANGE_NOTIFY and OPLOCK_BREAK answer `0xC00000BB`, unreported. A TreeId the connection does not hold → `0xC00000C9`.
- **Compounding** (MS-SMB2 3.3.5.2.7). A command with Flags `0x4` takes its SessionId and TreeId from the previous command in the frame, and a FileId of sixteen `0xFF` bytes from the previous result; if the previous command failed, it fails with the same status. All responses go back in one frame.
- **Restart:** `serveListenerFor` keeps the connections it has accepted and closes them all when its context is cancelled. A saved sensor set no longer leaves an intruder in a session with the previous configuration for up to five minutes.

- [ ] **Step 1: Capture the real client first.** Run `cd agent && go test ./internal/sensors -run TestSMBRealClientAuthenticates -v` and copy the summary line `[smb] 127.0.0.1 commands: …; not served: …` into the commit message. Then the same with `-c 'ls; get notes.txt /dev/null; put /etc/hostname up.txt'` passed by hand (`smbclient //127.0.0.1/Finance -p <port> -U alice%x -s /dev/null -c '…'` against `go run`'s sensor, or a temporary edit of the test's `-c`). The commands and info classes listed under "not served" are this task's and Task 8's work list; any that neither task names is added to the task that owns its command, with a test.

- [ ] **Step 2: Write the failing tests** (`smbSession(t, cfg)` in `smb2_test.go` plays NEGOTIATE and both SESSION_SETUPs over `net.Pipe` with `fixSMBIDs` and returns a helper whose `do(frames …[]byte) [][]byte` sends one frame and returns the responses in the reply frame)

```go
func TestSMB2TreeConnect(t *testing.T) {
	// `\\127.0.0.1\Finance` → status 0, TreeId 1, body 10 00 | 01 | 00 | 00 00 00 00 | 00 00 00 00 | a9 00 12 00
	// `\\h\finance` → granted, TreeId 2;  `\\h\IPC$` → ShareType 0x02, ShareFlags 0x30
	// `\\h\C$` → 0xC00000CC and a tree_connect trigger {share: "C$", granted: false, username: "alice"}
	// a ninth granted tree → 0xC000009A; a path of 600 bytes → 0xC000000D
}
func TestSMB2CreateOpensTheRootAndConfiguredFilesForRead(t *testing.T) {
	// FS: "Passwords.txt" (11 bytes, modified 2025-03-04T10:00:00Z). r is each reply.
	// name "" → status 0; LE16(r[64:]) == 89; LE32(r[68:]) == 1; LE32(r[120:]) == 0x10; r[128:144] not all zero
	// name "passwords.txt" → LE64(r[112:]) == 11; LE64(r[104:]) == 4096; LE32(r[120:]) == 0x20; LE64(r[88:]) == smbFileTime(2025-03-04T10:00:00Z)
	// "missing.txt" → 0xC0000034, no trigger;  `sub\x.txt` → 0xC0000034
	// "" with CreateOptions 0x40 → 0xC00000BA;  "passwords.txt" with CreateOptions 0x01 → 0xC0000103
	// a seventeenth open → 0xC000011F
}
func TestSMB2EveryWriteIsRefusedAndReported(t *testing.T) {
	// each row → status 0xC0000022 and one write_refused with the operation (and file) shown:
	//   CREATE "new.txt" disposition 5 (OVERWRITE_IF)        → "create", "new.txt"
	//   CREATE "passwords.txt" DesiredAccess 0x00010000      → "create"
	//   CREATE "passwords.txt" DesiredAccess 0x40000000      → "create"
	//   CREATE "passwords.txt" CreateOptions 0x1000          → "create"
	//   CREATE "srvsvc" on the IPC$ tree                     → "pipe", "srvsvc"
	//   WRITE / SET_INFO class 13 / LOCK / FLUSH on an open  → "write" / "set_info" / "lock" / "flush", "Passwords.txt"
	//   IOCTL CtlCode 0x00060194 (DFS referrals)             → "ioctl", code "0x00060194"
	// afterwards READ returns the file's original 11 bytes
	// the seventeenth refusal on the connection is answered 0xC0000022 and not reported
}
func TestSMB2ReadReturnsTheFileAndReportsOnce(t *testing.T) {
	// a 100 000-byte artifact. READ(0, 65536) → r[66] == 0x50, DataLength 65536, bytes equal; READ(65536, 65536) → 34464; READ(100000, 1) → 0xC0000011
	// Length 0xFFFFFFFF → 65536 bytes; Offset 1<<63 → 0xC0000011; Length 0 → status 0, DataLength 0
	// one file_read trigger {file, size: 100000, share: "Finance", username: "alice", severity "high"} for all of these; a second open of the file reports once more
	// READ on the root's handle → 0xC0000010
}
func TestSMB2CloseAndUnknownHandles(t *testing.T) // CLOSE Flags 1 → a 60-byte body with EndOfFile 11 at 112; Flags 0 → zeros there; CLOSE again → 0xC0000128; READ after CLOSE → 0xC0000128
func TestSMB2CompoundRelatedCommandsShareTheCreatedHandle(t *testing.T) { // Review Focus 1
	// one frame: CREATE("passwords.txt") MessageId 10 → READ(FileId ff…ff, Flags 0x4) 11 → CLOSE(FileId ff…ff, Flags 0x4) 12
	// one reply frame of three: statuses 0, 0, 0; MessageIds 10, 11, 12; the first two NextCommand non-zero multiples of 8, the last 0; Flags 0x1, 0x5, 0x5; the READ's data is the file
	// CREATE("missing") + related READ + related CLOSE → 0xC0000034 three times
	// an unrelated second command (Flags 0, its own FileId) in a compound is served on its own
	// a frame with NextCommand 60, 65, or past the frame, and one of 17 commands: the connection is closed without a reply
}
func TestSMB2TreeDisconnectAndLogoff(t *testing.T) // TREE_DISCONNECT → 04 00 00 00, then READ on its handle → 0xC0000128 and its TreeId → 0xC00000C9; LOGOFF → 04 00 00 00, then anything → 0xC0000203
func TestASensorRestartEndsOpenSessions(t *testing.T) { // Review Focus 5
	// StartAll with an smb sensor (share set) on a free port; a client completes NEGOTIATE over a real socket; StartAll again with another file list
	// the first connection's next Read returns io.EOF or an error within 2 s; a new connection to the same port gets a NEGOTIATE reply; States()[0].Panics == 0
}
func FuzzSMB2Session(f *testing.F) // a fixed prelude (NEGOTIATE, both SESSION_SETUPs with fixSMBIDs, TREE_CONNECT, CREATE of the root and of a file) then the input as further frames, through handleSMBConn with a share and three files; seeds: one request of every command above, and the compound
```

- [ ] **Step 3: Run** `cd agent && go test ./internal/sensors -run 'SMB2|Restart|EveryFuzz'` — FAIL.
- [ ] **Step 4: Implement**; add `FuzzSMB2Session` to the CI loop.
- [ ] **Step 5: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .` and 60 seconds of `FuzzSMB2Session` — PASS, clean; a crash is fixed in the parser with a bounds check and its input committed under `testdata/fuzz/FuzzSMB2Session/`.
- [ ] **Step 6: Commit** `feat(agent): a read-only SMB share: tree connect, create, read and close, compounding; every write, pipe open, lock and IOCTL refused and reported`

### Task 8: Listing, query info, the validation IOCTL, and `smbclient`

**Files:**
- Create: `agent/internal/sensors/smb2_query.go`, `smb2_query_test.go`, `smb_realclient_test.go`, `agent/internal/sensors/testdata/smb/smbclient-ls-get-put.bin`
- Modify: `agent/internal/sensors/smb2.go`, `smb2_tree.go`, `fuzz_test.go`

**Interfaces:**
- Consumes: everything Task 7 produces; `newTeeConn`, `updateFixtures` (Task 5).
- **QUERY_DIRECTORY.** Request: FileInformationClass at 66 (1), Flags at 67 (`0x01` RESTART_SCANS, `0x02` RETURN_SINGLE_ENTRY, `0x10` REOPEN), FileId 72, FileNameOffset 88 (2), FileNameLength 90 (2, at most 510), OutputBufferLength 92 (4); the pattern is UTF-16. Response body: StructureSize 9 at 64, OutputBufferOffset 72 at 66 (2), OutputBufferLength at 68 (4), entries at 72.
  - The entries are `.`, `..`, then the files in configuration order; `.` and `..` are directories with the root's times. A pattern of `*` or nothing matches all; otherwise `*` and `?` (and the DOS forms `<`, `>`, `"`) match ignoring ASCII case, by a loop with no recursion.
  - Entry layouts, all 8-byte aligned, `NextEntryOffset` the aligned size and 0 in the last. Common head: NextEntryOffset 0 (4), FileIndex 4 (4, zero), CreationTime 8, LastAccessTime 16, LastWriteTime 24, ChangeTime 32, EndOfFile 40, AllocationSize 48, FileAttributes 56 (4), FileNameLength 60 (4, in bytes). Then by class:

    | Class | Name | After the head | FileName at |
    |---|---|---|---|
    | `0x01` | FileDirectoryInformation | nothing | 64 |
    | `0x02` | FileFullDirectoryInformation | EaSize 64 (4) | 68 |
    | `0x03` | FileBothDirectoryInformation | EaSize 64, ShortNameLength 68 (1), 0 at 69, ShortName 70 (24, zeros) | 94 |
    | `0x26` | FileIdFullDirectoryInformation | EaSize 64, 0 at 68 (4), FileId 72 (8) | 80 |
    | `0x25` | FileIdBothDirectoryInformation | EaSize 64, ShortNameLength 68, 0 at 69, ShortName 70 (24), 0 at 94 (2), FileId 96 (8) | 104 |
    | `0x0c` | FileNamesInformation | head is only NextEntryOffset, FileIndex, FileNameLength at 8 | 12 |

    `0x25` is what `smbclient` and Windows Explorer ask for (**verify against a capture**: Step 1's summary line names the class); `0x03` is the older Explorer's. FileId is `decoyIndex`. Any other class → `0xC0000003`.
  - A handle keeps its position (`smb2Open.next`). `RESTART_SCANS` or `REOPEN` sets it to 0. Entries are added while they fit `OutputBufferLength` (`RETURN_SINGLE_ENTRY`: one). Position at the end → `0x80000006`. Nothing matches the pattern, on a scan from the top → `0xC000000F`. The first entry does not fit → `0xC0000004`. A file handle → `0xC000000D`.
  - The first successful listing on a connection reports `share_listed` (`medium`): `share`, `files` (the names), `username`, `domain`, `source_ip`. Later listings on that connection are not reported.
- **QUERY_INFO.** Request: InfoType at 66 (1: file, 2: filesystem, 3: security, 4: quota), FileInfoClass at 67, OutputBufferLength 68 (4), FileId 88. Response body as QUERY_DIRECTORY's. Served, each refused with `0xC0000004` when it does not fit `OutputBufferLength`:

  | Type / class | Name | Content |
  |---|---|---|
  | 1 / 4 | FileBasicInformation | four times (8 each), FileAttributes (4), 0 (4): 40 bytes |
  | 1 / 5 | FileStandardInformation | AllocationSize (8), EndOfFile (8), NumberOfLinks 1 (4), DeletePending 0, Directory 0 or 1, 0 (2): 24 bytes |
  | 1 / 6 | FileInternalInformation | `decoyIndex` (8) |
  | 1 / 7 | FileEaInformation | 0 (4) |
  | 1 / 18 | FileAllInformation | basic (40), standard (24), internal (8), EA (4), access `0x001200A9` (4), position 0 (8), mode 0 (4), alignment 0 (4), FileNameLength (4), name (`\` for the root, `\<name>` for a file) |
  | 1 / 34 | FileNetworkOpenInformation | four times, AllocationSize, EndOfFile, FileAttributes (4), 0 (4): 56 bytes |
  | 1 / 35 | FileAttributeTagInformation | FileAttributes (4), 0 (4) |
  | 2 / 1 | FileFsVolumeInformation | creation time (8), serial `LE32(id.GUID[4:8])` (4), label length 0 (4), 0, 0: 18 bytes |
  | 2 / 3 | FileFsSizeInformation | total units (8), available units (8), sectors per unit 8 (4), bytes per sector 512 (4) |
  | 2 / 4 | FileFsDeviceInformation | device type 7 (4), characteristics `0x20` (4) |
  | 2 / 5 | FileFsAttributeInformation | attributes `0x00000007` (4), maximum name length 255 (4), name length 8 (4), `NTFS` in UTF-16 |
  | 2 / 7 | FileFsFullSizeInformation | total (8), caller available (8), actual available (8), 8 (4), 512 (4) |

  The volume's size is derived from the identity so that no two honeypots report the same disk: total units `26214400 + LE32(id.GUID[8:12]) % 26214400` (100 to 200 GiB in 4 KiB units), available `total * (20 + int(id.GUID[12])%50) / 100`. Any other file or filesystem class → `0xC0000003`; security and quota → `0xC00000BB`. None of these is reported.
  - **Verify against a capture:** which classes `smbclient` needs for `ls` (expected: 2 / 7 or 2 / 3 for the free-space line) and `get` (expected: 1 / 18). Step 1's summary line lists every class asked for; one it asks for that is not in the table is added, with a test, before the commit. The Windows classes in the table are from the specification and are not exercised by a Windows client in this pull request; the documents say so (Task 16).
- **IOCTL `FSCTL_VALIDATE_NEGOTIATE_INFO`** (CtlCode `0x00140204`) (MS-SMB2 3.3.5.15.12). Request: CtlCode at 68, FileId 72 (sixteen `0xFF`). Response body: StructureSize 49 at 64; 0 at 66; CtlCode at 68; FileId at 72; InputOffset 112 at 88, InputCount 0 at 92; OutputOffset 112 at 96; OutputCount 24 at 100; Flags 0 at 104; 0 at 108; then 24 bytes at 112: Capabilities 0 (4), `id.GUID` (16), SecurityMode `0x0001` (2), the negotiated dialect (2): exactly what the NEGOTIATE response said. It is unsigned, as nothing can be signed in a guest session. Not reported. Every other IOCTL stays refused and reported (Task 7).
  - **Verify against a capture:** whether `smbclient` sends it at all on a guest session (expected: it does not, having no signing key).
- The 16-byte frame of a real client names the session and file ids the sensor chose, so both the real-client test and the fixture test run under `fixSMBIDs`: the ids are the same in the recording and in the replay.

- [ ] **Step 1: Capture the real client first.** Write `TestSMBRealClientSmbclient` and run it with `-v` on Task 7's code. Record its summary line in the commit message; reconcile the "not served" list with the tables above as each paragraph marked **verify against a capture** says.

```go
func TestSMBRealClientSmbclient(t *testing.T) {
	bin, err := exec.LookPath("smbclient")
	if err != nil { t.Skip("smbclient is not installed") }
	// fixSMBIDs; share "Finance"; files notes.txt (inline "hello from notes\n") and Q3-forecast.docx (20 000 bytes, artifact_of "tok")
	// dir := t.TempDir(); a local file up.txt
	// exec.CommandContext(60 s, bin, "//127.0.0.1/Finance", "-p", port, "-U", "alice%x", "-s", "/dev/null",
	//     "-c", "ls; get notes.txt "+dir+"/notes.txt; put "+dir+"/up.txt up.txt")
	// stdout names notes.txt and Q3-forecast.docx with sizes 17 and 20000; dir/notes.txt holds "hello from notes\n"; stdout contains NT_STATUS_ACCESS_DENIED
	// triggers, in order of first appearance: ntlm_credentials (alice), tree_connect (Finance, granted), share_listed (both names), file_read (notes.txt), write_refused (operation "create", file "up.txt")
	// the summary line has an empty "not served" list
	// with -update-fixtures: testdata/smb/smbclient-ls-get-put.bin = the tee's bytes (the client's frames with their 4-byte length prefixes)
}
```

- [ ] **Step 2: Write the failing tests**

```go
func TestSMB2ListingThenNoMoreFilesThenRestart(t *testing.T) { // Review Focus 2
	// FS: notes.txt (11 bytes), Q3-forecast.docx (20 000 bytes). Open the root; QUERY_DIRECTORY class 0x25, pattern "*", OutputBufferLength 65536.
	// call 1: status 0; walking NextEntryOffset (each a multiple of 8, the last 0) gives ".", "..", "notes.txt", "Q3-forecast.docx"
	//   notes.txt's entry e: LE64(e[40:]) == 11; LE64(e[48:]) == 4096; LE32(e[56:]) == 0x20; LE32(e[60:]) == 18; e[104:122] == utf16("notes.txt"); LE64(e[96:]) == decoyIndex(id, "notes.txt"); its NextEntryOffset == 128
	//   "." and "..": LE32(e[56:]) == 0x10
	// call 2, same handle, Flags 0: 0x80000006
	// call 3, Flags 0x01: the four entries again;  call 4, Flags 0x10: again;  call 5, Flags 0: 0x80000006
	// one share_listed trigger in all: {share: "Finance", files: ["notes.txt", "Q3-forecast.docx"], username: "alice"}, severity "medium"
}
func TestSMB2ListingPatternsClassesAndBuffers(t *testing.T) {
	// "notes.txt" → one entry; "NOTES.TXT" → the same; "*.docx" → one; "n?tes.txt" → one; "zzz*" → 0xC000000F
	// the name of the first file entry starts at 94 for class 0x03, 68 for 0x02, 80 for 0x26, 64 for 0x01, 12 for 0x0c; class 0x99 → 0xC0000003
	// Flags 0x02: one entry a call, four calls, then 0x80000006
	// OutputBufferLength 150 with class 0x25: one entry a call (".": 112 bytes), the scan continues where it stopped; OutputBufferLength 50 → 0xC0000004
	// on a file handle → 0xC000000D; FileNameLength 512 → 0xC000000D; a pattern of 255 "*" returns within 100 ms
}
func TestSMB2QueryInfo(t *testing.T) {
	// on notes.txt's handle: 1/5 → 24 bytes, EndOfFile 11, Directory 0; 1/18 → FileNameLength 20 and name utf16(`\notes.txt`) at 100 of the output; 1/34 → 56 bytes; 1/6 → decoyIndex
	// on the root: 1/5 Directory 1; 1/18 name `\`
	// 2/5 → attributes 7, maximum 255, "NTFS"; 2/3 and 2/7 → total between 26214400 and 52428799, available below total, 8 and 512; two identities give different totals
	// 2/1 → 18 bytes with the serial of the identity; 2/4 → 07 00 00 00 20 00 00 00
	// 1/99 → 0xC0000003; type 3 → 0xC00000BB; OutputBufferLength 4 for 1/5 → 0xC0000004; an unknown handle → 0xC0000128; none of these reports anything
}
func TestSMB2ValidateNegotiateEchoesTheNegotiation(t *testing.T) {
	// IOCTL CtlCode 0x00140204, FileId ff…ff. r: status 0; LE16(r[64:]) == 49; LE32(r[68:]) == 0x00140204; LE32(r[96:]) == 112; LE32(r[100:]) == 24
	// r[112:116] == 00 00 00 00; r[116:132] == id.GUID; LE16(r[132:]) == 1; LE16(r[134:]) == 0x0210; no trigger
}
func TestSMBFixtureFromSmbclient(t *testing.T) {
	// fixSMBIDs; handleSMBConn(newScriptConn(smbclient-ls-get-put.bin), …) with the same share and files as the real-client test
	// every reply's status is 0, 0xC0000016, 0x80000006 or (for the put) 0xC0000022
	// triggers hold ntlm_credentials (alice), share_listed (both names), file_read (notes.txt) and write_refused (up.txt)
}
```

Add QUERY_DIRECTORY, QUERY_INFO and the IOCTL to `FuzzSMB2Session`'s seeds, and the fixture as a seed of `FuzzSMB2Conn`.

- [ ] **Step 3: Run** `cd agent && go test ./internal/sensors -run 'SMB'` — FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** `cd agent && go test ./internal/sensors -run TestSMBRealClientSmbclient -v -update-fixtures` — PASS with the client present; `go test -race ./... && go vet ./... && gofmt -l .`; 60 seconds of `FuzzSMB2Session`.
- [ ] **Step 6: Commit** the code and the fixture: `feat(agent): the SMB share lists and describes its files; smbclient lists, fetches and is refused a put`

---

## Part 4 — SSH

### Task 9: A host key that stays, public keys reported, forwarding refused

**Files:**
- Create: `agent/internal/sensors/ssh_refuse.go`, `ssh_keys_test.go`, `ssh_refuse_test.go`
- Modify: `agent/internal/sensors/ssh.go`, `ssh_banner_test.go`, `limits_test.go`, `captured_test.go`

**Interfaces:**
- Consumes: `KeyStore`, `sensorKeys`, `sensorKeyName` (Task 1). `gossh` is `golang.org/x/crypto/ssh`, `glssh` is `github.com/gliderlabs/ssh`.
- Produces in `ssh.go`:
  ```go
  func sshHostSigner(ks KeyStore, name string) (gossh.Signer, error) // an Ed25519 key, stored as one PKCS#8 "PRIVATE KEY" PEM block and read with gossh.ParsePrivateKey; a value that does not parse is logged and replaced
  type sshConfig struct {
      TokenID string
      Banner  string
      Signer  gossh.Signer
      Host    string   // Task 10: the shell's host name
      FS      *DecoyFS // Task 10
  }
  func serveSSH(ctx context.Context, ln net.Listener, cfg sshConfig, report Reporter) error // was (ctx, ln, tokenID, banner, report)
  ```
  `SSHSensor.Start` builds the signer with `sshHostSigner(sensorKeys(), sensorKeyName("ssh", port, "key"))`; a failure is returned (the sensor shows `failed`) instead of letting the library make a key that would change at every start.
- The `glssh.Server` gains:
  - `HostSigners: []glssh.Signer{cfg.Signer}`.
  - `PublicKeyHandler: func(ctx glssh.Context, key glssh.PublicKey) bool` — reports and returns `false`, always, under `guardSSH`. Trigger `publickey_attempt` (`medium`): `user`, `algorithm` (`key.Type()`), `fingerprint` (`gossh.FingerprintSHA256(key)`), `client_version`, `source_ip`. The key itself is not reported. The library asks once per offered key and stops a connection at six failed attempts.
  - `SessionRequestCallback: func(s glssh.Session, requestType string) bool` — for `"subsystem"`, reports the refusal with `s.Subsystem()` and returns `false`; `true` for `shell` and `exec`.
  - `SubsystemHandlers: map[string]glssh.SubsystemHandler{}` (empty: no `sftp`).
  - `ChannelHandlers`: `"session"` → `sshSessionChannel`; `"direct-tcpip"` and `"default"` → `sshRefuseChannel`.
  - `RequestHandlers`: `"tcpip-forward"`, `"cancel-tcpip-forward"` and `"streamlocal-forward@openssh.com"` → `sshRefuseGlobal`; `"default"` → a handler that returns `(false, nil)` and reports nothing (a client's `keepalive@openssh.com` wants any reply).
- Produces in `ssh_refuse.go`:
  ```go
  const sshMaxRefusalReports = 16 // per connection
  const sshMaxEnvRequests    = 16 // per session; the library keeps every one it accepts
  func sshRefuseChannel(srv *glssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx glssh.Context)
  func sshRefuseGlobal(ctx glssh.Context, srv *glssh.Server, req *gossh.Request) (bool, []byte)
  func sshSessionChannel(srv *glssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx glssh.Context)
  ```
  - `sshRefuseChannel` reports and calls `newChan.Reject(gossh.Prohibited, "open failed")`. For `direct-tcpip` the target comes from the channel's extra data (RFC 4254 section 7.2: string host, uint32 port, string originator, uint32 originator port, read with `gossh.Unmarshal`) as `host:port`; for any other type the kind is the channel type and there is no target. **Nothing is dialled.**
  - `sshRefuseGlobal` reports and returns `(false, nil)`. For `tcpip-forward` the target is the bind address and port of its payload (RFC 4254 section 7.1: string, uint32).
  - `sshSessionChannel` calls `glssh.DefaultSessionHandler` with a `gossh.NewChannel` whose `Accept` returns the real channel and a **filtered** request channel. A goroutine (under `guardConn`, ending and closing its output when its input closes) forwards every request except: `auth-agent-req@openssh.com` → reported as kind `agent`, `req.Reply(false, nil)`; `x11-req` → kind `x11`, `req.Reply(false, nil)`; an `env` after the sixteenth of the session → `req.Reply(false, nil)`, unreported. The library answers `true` to an agent-forwarding request and has no hook for X11; the filter is the only place to refuse and see them.
  - One trigger for all of these: `forward_refused` (`high`): `kind` (`direct-tcpip`, `tcpip-forward`, `streamlocal-forward@openssh.com`, `agent`, `x11`, `subsystem`, or another channel type), `target` (at most 300 bytes; the subsystem's name for `subsystem`), `user`, `source_ip`. The first 16 on a connection are reported; all are refused.
- `captured_test.go`: no new entry is needed; `algorithm` and `fingerprint` do not match the credential pattern. If the test disagrees, the key name is wrong, not the list.

- [ ] **Step 1: Write the failing tests** (`sshTestServer(t, cfg) (addr string, triggers *triggerLog)` starts `serveSSH` on `127.0.0.1:0`; clients are `gossh.Dial` with `HostKeyCallback` recording the key)

```go
func TestSSHHostKeyIsTheSameAfterARestart(t *testing.T) { // Review Focus 5
	// one KeyStore: sshHostSigner, serveSSH, a client records the host key; cancel; sshHostSigner and serveSSH again on a new listener
	// both keys are of type "ssh-ed25519" and bytes.Equal(a.Marshal(), b.Marshal())
	// a second KeyStore gives a different key
}
func TestSSHAStoredHostKeyThatDoesNotParseIsReplaced(t *testing.T) // the store holds "garbage": a signer comes back; the store now holds a PEM that parses
func TestSSHAPublicKeyIsReportedAndNeverAccepted(t *testing.T) {
	// a client with Auth: PublicKeys(signer) only → Dial fails with "unable to authenticate"
	// one trigger: event "publickey_attempt", user "alice", algorithm "ssh-ed25519", fingerprint == gossh.FingerprintSHA256(signer.PublicKey()), severity "medium"
	// no detail value contains base64 of the public key
	// a client with PublicKeys then Password("x") connects: publickey_attempt, then credential_attempt
}
func TestSSHForwardingIsRefusedAndReported(t *testing.T) {
	// a test listener L on 127.0.0.1:0 stands for "somewhere the intruder wants to reach"
	// client.Dial("tcp", L's address) → an error containing "prohibited"; L accepts nothing within 300 ms; trigger {kind: "direct-tcpip", target: L's address}
	// client.Listen("tcp", "127.0.0.1:0") → an error; trigger {kind: "tcpip-forward"}
	// session.SendRequest("auth-agent-req@openssh.com", true, nil) → false; {kind: "agent"}
	// session.SendRequest("x11-req", true, <an RFC 4254 6.3.1 payload>) → false; {kind: "x11"}
	// session.RequestSubsystem("sftp") → an error; {kind: "subsystem", target: "sftp"}
	// client.OpenChannel("tun@openssh.com", nil) → rejected; {kind: "tun@openssh.com"}
	// 20 refused direct-tcpip opens on one connection: all rejected, 16 reported
}
func TestSSHAKeepaliveGetsAReplyAndNoReport(t *testing.T) // client.SendRequest("keepalive@openssh.com", true, nil) returns ok == false, err == nil; no trigger
func TestSSHEnvRequestsAreCapped(t *testing.T)            // 20 session.Setenv before Shell: the first 16 succeed, the rest fail; the session still opens
```

`TestSSHDropsASilentConnection`, the banner tests and `TestSSHPasswordIsNotLogged` follow the new `serveSSH` signature and pass.

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors -run 'SSH'` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .`; `make -C agent build && node scripts/e2e/security.mjs 1` — PASS.
- [ ] **Step 5: Commit** `feat(agent): the SSH host key lives in the state directory; public-key attempts are reported; forwarding, agent, X11 and subsystems are refused and reported`

### Task 10: The emulated shell

**Files:**
- Create: `agent/internal/sensors/shell.go`, `shell_line.go`, `shell_cmd.go`, `shell_test.go`, `shell_line_test.go`, `shell_cmd_test.go`, `noexec_test.go`
- Modify: `agent/internal/sensors/ssh.go`, `fuzz_test.go`, `.github/workflows/ci.yml`, `.semgrep.yml`, `scripts/ci/semgrep-fixtures/sensors.go`, `scripts/ci/semgrep-test.sh`

**Interfaces:**
- Consumes: `sshConfig`, `serveSSH`, `sshTestServer` (Task 9); `DecoyFS` (Task 2).
- Produces in `shell.go`:
  ```go
  const (
      shellMaxLine      = 512        // bytes of one line, and of a reported command
      shellMaxCommands  = 64         // reports per session (command and sudo_password together)
      shellMaxOutput    = 256 << 10  // bytes written to the client per session
      shellMaxPerLine   = 16         // commands split from one line
      shellMaxSudoTries = 3
  )
  type shellEnv struct {
      User, Host, Home, Cwd, Term, RemoteIP string
      UID     int       // 0 for root, 1000 otherwise
      PTY     bool
      Exec    bool      // an exec request, not a shell
      FS      *DecoyFS
      Seed    [32]byte  // sha256(agent_id + "ssh"): what varies between honeypots
      Now     func() time.Time
      History []string
  }
  type shellEvent struct { Event string; Detail map[string]interface{} } // "command", "sudo_password", "session_truncated"
  func runShellIO(env *shellEnv, script string, in io.Reader, out io.Writer, emit func(shellEvent)) (status int)
  func runShell(s glssh.Session, cfg sshConfig, report Reporter) // builds shellEnv from the session, calls runShellIO, then s.Exit(status)
  var shellInputTap = func(r io.Reader) io.Reader { return r }   // Task 11 records through it
  ```
  - `runShell` is the server's `Handler` body (under `guardSSH`, as today). `User` is the login name when it matches `^[a-z_][a-z0-9_-]{0,31}$`, otherwise `admin`. `Host` is `cfg.Host`: the first label of the sensor's `hostname` config key, or of the agent's host name, lower-cased. `Home` is `/root` or `/home/<user>`.
  - `script` is the session's `RawCommand()`. Non-empty (an `exec`): its lines are run and the function returns the last command's status; nothing is read from `in` except by `sudo`, no prompt, no banner. Empty (a shell): with a PTY it writes the login banner and then loops prompt, line, run; without a PTY it reads lines with no prompt and no echo. **This is Review Focus 3.**
  - Every line is cut to `shellMaxLine` bytes and split with `splitCommands`. For each command, in order: one `command` event (`high`) with `user`, `command` (at most 512 bytes), `seq` (from 1), `session` (8 hex characters, random per session), `pty`, `source_ip`, and `file` when `cat` read a configured file (with `artifact_of` when that file has one); then the command's answer.
  - After `shellMaxCommands` reports: one `session_truncated` (`medium`) with `reason: "commands"`, and the session goes on being answered, unreported, until its timeouts. Design reading: the 64 is a cap on reports; ending the session at the 65th command would mark the honeypot.
  - `out` is wrapped in a writer that counts. When `shellMaxOutput` is reached it writes no more, one `session_truncated` with `reason: "output"` is emitted (even past the 64), and the session ends with status 1. With a PTY the writer turns `\n` into `\r\n`.
  - The existing `command_execution` trigger is gone; `credential_attempt` is unchanged.
- Produces in `shell_line.go`:
  ```go
  type lineReader struct{ /* source, echo writer, pty flag, a 4 KiB read buffer */ }
  func newLineReader(r io.Reader, echo io.Writer, pty bool) *lineReader
  func (l *lineReader) ReadLine(prompt string, noEcho bool) (string, error) // io.EOF at end of input or Ctrl-D on an empty line; errShellInterrupt on Ctrl-C
  ```
  With a PTY the reader echoes and edits: a byte `0x20`–`0x7e` or `0x80` and above is appended and echoed (not echoed when `noEcho`); `\r` or `\n` ends the line and echoes `\r\n` (a `\n` straight after `\r` is swallowed); `0x7f` and `0x08` remove one character and echo `\b \b`; `0x15` clears the line; `0x03` echoes `^C\r\n` and returns `errShellInterrupt`; `0x04` on an empty line is `io.EOF`, elsewhere ignored; `0x1b` starts an escape sequence that is swallowed up to its final byte (`0x40`–`0x7e` after `[`, or one byte after `O`), at most 16 bytes; every other control byte is dropped. A byte that would make the line longer than `shellMaxLine` is dropped and not echoed. Without a PTY there is no echo and no editing: lines end at `\n`, a trailing `\r` is cut, and a line over `shellMaxLine` is cut there.
- Produces in `shell_cmd.go`:
  ```go
  func splitCommands(line string) []string // at ';', '&&', '||' and newlines outside quotes; trimmed; empty ones dropped; at most shellMaxPerLine
  func shellArgv(cmd string) []string      // words; '…' and "…" group; backslash escapes; stops at the first unquoted '|', '>', '<' or '&'; a leading "~" or "~/" in a word becomes Home; no other expansion ($, `, *, {} stay literal)
  func (e *shellEnv) run(argv []string, in *lineReader, out io.Writer, emit func(shellEvent)) (status int, exit bool, file DecoyFile, hasFile bool)
  ```
  A pipeline is one reported command; its first stage is answered and the rest is ignored. Output is suppressed when the command has an unquoted `>`.
- **The commands** (the design's list, exactly; anything else is "not found"). `<u>` user, `<h>` host:

  | Command | Answer |
  |---|---|
  | `whoami` | `<u>` |
  | `id` | `uid=0(root) gid=0(root) groups=0(root)`, or `uid=1000(<u>) gid=1000(<u>) groups=1000(<u>),27(sudo)` |
  | `hostname` | `<h>` |
  | `uname` | `Linux`; `-n` `<h>`; `-r` `6.8.0-45-generic`; `-m` `x86_64`; `-a` `Linux <h> 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux` |
  | `pwd` | the working directory |
  | `cd [dir]` | to `/`, `/etc`, `/home`, the home directory, `/root` (root only, else `-bash: cd: /root: Permission denied`), `/tmp`, `/var`, `/var/log`; `~`, `.`, `..` and no argument as a shell does; a configured file: `-bash: cd: <x>: Not a directory`; else `-bash: cd: <x>: No such file or directory`, status 1 |
  | `ls [-l] [-a] [path]` | the home directory holds the configured files (and with `-a`: `.`, `..`, `.bash_logout`, `.bashrc`, `.profile`); `/` holds `bin boot dev etc home lib lib64 media mnt opt proc root run sbin srv sys tmp usr var`; `/etc` holds `hostname hosts os-release passwd shadow`; `/home` holds `<u>` (nothing for root); the others are empty. Names sorted; with a PTY on one line separated by two spaces, without one a name per line. `-l` prints `total <n>` and `-rw-r--r-- 1 <u> <u> <size> <Mon _2 15:04> <name>` (`Mon _2  2006` for a time over six months old). A path that is not there: `ls: cannot access '<x>': No such file or directory`, status 2 |
  | `cat file…` | a configured file, by name in the home directory, by `~/name` or by its absolute path: its bytes. `/etc/hostname`: `<h>`. `/etc/os-release`: the six lines of Ubuntu 24.04 (`PRETTY_NAME="Ubuntu 24.04.1 LTS"`, `NAME="Ubuntu"`, `VERSION_ID="24.04"`, `VERSION="24.04.1 LTS (Noble Numbat)"`, `ID=ubuntu`, `ID_LIKE=debian`). `/etc/hosts`: `127.0.0.1 localhost` and `127.0.1.1 <h>`. `/etc/passwd`: root, daemon, bin, sys, sync, www-data, nobody, systemd-network, sshd, and `<u>` with uid 1000 when not root. `/etc/shadow`: `cat: /etc/shadow: Permission denied` unless root, for whom it prints the same accounts with `*`, except root's own field, which is `$y$j9T$` + 22 + `$` + 43 characters of the alphabet `./0-9A-Za-z` derived from `Seed` (a hash nobody can crack, different on every honeypot). A directory: `cat: <x>: Is a directory`; missing: `cat: <x>: No such file or directory`; status 1. No argument: nothing |
  | `ps` | `PID TTY TIME CMD` and two rows, `bash` and `ps`, on `pts/0`, pids derived from `Seed`; with `aux`, `-ef` or `-e`, twelve rows (systemd, kthreadd, systemd-journald, systemd-udevd, systemd-resolved, cron, rsyslogd, sshd, sshd for the session, bash, ps) |
  | `w` | ` HH:MM:SS up <d> days, H:MM,  1 user,  load average: 0.00, 0.01, 0.05`, the header row, and one row for `<u>` on `pts/0` from `RemoteIP`; `<d>` is 3 to 90, from `Seed` |
  | `env` | `SHELL=/bin/bash`, `PWD`, `LOGNAME`, `HOME`, `LANG=en_US.UTF-8`, `TERM` (with a PTY), `USER`, `SHLVL=1`, `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `_=/usr/bin/env` |
  | `history` | this session's lines, `%5d  %s` |
  | `exit`, `logout` | with a PTY prints `logout`; ends the session with status 0 |
  | `sudo …` | as root: `sudo -l` prints `User root may run the following commands on <h>:` and `    (ALL : ALL) ALL`; `sudo <cmd>` runs `<cmd>` through this table. Otherwise, without a PTY: `sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper` and `sudo: a password is required`, status 1. With a PTY: up to three times, the prompt `[sudo] password for <u>: `, a line read with `noEcho`, a `sudo_password` event (`high`: `user`, `password` (at most 128 bytes), `command`, `session`, `source_ip`), then `Sorry, try again.`; after the third, `sudo: 3 incorrect password attempts`, status 1. Ctrl-C at the prompt ends it |
  | anything else | shell: `-bash: <x>: command not found`; exec: `bash: line 1: <x>: command not found`; status 127 |

  The prompt is `<u>@<h>:<dir>$ ` (`# ` for root), `<dir>` being `~` at home, `~/…` below it, else the path. The login banner (PTY shell only) is `Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)`, an empty line, and `Last login: <a time 1 to 30 days before now, from Seed> from 10.<a>.<b>.<c>` with the three numbers from `Seed`.
- **Nothing is executed, nothing is dialled**, and two checks say so on every run:
  - `noexec_test.go`: `TestSensorsRunNoProcessAndDialNothing` parses the package's non-test files and fails on an import of `os/exec`, `syscall`, `plugin` or `net/http/httputil`, and on a selector `net.Dial`, `net.DialTimeout`, `net.DialTCP`, `net.DialUDP`, `net.DialIP`, `tls.Dial`, `tls.DialWithDialer`, `http.Get`, `http.Post`, `http.Head`, `http.DefaultClient`, `gossh.Dial`, or a composite literal `net.Dialer{…}` or `http.Client{…}`.
  - `.semgrep.yml`: `sensors-no-exec-in-handler` gains `os.StartProcess(...)`, `syscall.Exec(...)` and `syscall.ForkExec(...)`; a new rule `sensors-no-outbound-connection` (WARNING, Go, the same `paths.include`) matches `net.Dial(...)`, `net.DialTimeout(...)`, `net.DialTCP(...)`, `net.DialUDP(...)`, `tls.Dial(...)`, `$D.DialContext(...)`, `http.Get(...)`, `http.Post(...)`, `http.DefaultClient.$M(...)`. Both rules get `paths.exclude: ["*_test.go"]`: the real-client tests start a client and dial the sensor, and the scan is blocking. `scripts/ci/semgrep-fixtures/sensors.go` gets a `ruleid:` line for each new pattern and an `ok:` line for `net.Listen`; in `scripts/ci/semgrep-test.sh` the group line becomes `sensors sensors-no-[a-z-]*` and a canary for the new rule writes `func canary() { _, _ = net.Dial("tcp", "127.0.0.1:1") }` into `agent/internal/sensors/__semgrep_canary.go`.

- [ ] **Step 1: Write the failing tests**

```go
// unit: env := testShellEnv("alice", "fs01", files notes.txt = "secret notes\n" and report.docx = 3 bytes with ArtifactOf "tok")
func TestShellCommands(t *testing.T) {
	// each line through runShellIO as an exec script, no PTY; (output, status):
	// "whoami" → "alice\n", 0
	// "id" → "uid=1000(alice) gid=1000(alice) groups=1000(alice),27(sudo)\n", 0;  as root → "uid=0(root) gid=0(root) groups=0(root)\n"
	// "hostname" → "fs01\n";  "uname -r" → "6.8.0-45-generic\n";  "uname -a" begins "Linux fs01 6.8.0-45-generic #45-Ubuntu"
	// "pwd" → "/home/alice\n";  "cd /etc; pwd" → "/etc\n";  "cd /nope" → "-bash: cd: /nope: No such file or directory\n", 1;  "cd notes.txt" → "…: Not a directory\n"
	// "ls" → "notes.txt\nreport.docx\n";  "ls -a" has ".bashrc";  "ls -l" has "total " and a line matching `^-rw-r--r-- 1 alice alice 13 \w{3} [ \d]\d [ \d:]{5} notes\.txt$`
	// "ls /nope" → "ls: cannot access '/nope': No such file or directory\n", 2
	// "cat notes.txt" → "secret notes\n";  "cat ~/notes.txt" and "cat /home/alice/notes.txt" the same;  "cat NOTES.TXT" → "cat: NOTES.TXT: No such file or directory\n", 1 (a Linux shell is case-sensitive)
	// "cat /etc/hostname" → "fs01\n";  "cat /etc/passwd" has "alice:x:1000:1000:";  "cat /etc/shadow" → "cat: /etc/shadow: Permission denied\n", 1
	// as root "cat /etc/shadow" has a line matching `^root:\$y\$j9T\$[./0-9A-Za-z]{22}\$[./0-9A-Za-z]{43}:`; two Seeds give two different lines
	// "env" has "HOME=/home/alice" and "USER=alice";  "whoami; history" ends "    1  whoami; history\n"
	// "frobnicate --now" → "bash: line 1: frobnicate: command not found\n", 127
	// "exit" → "", 0, and nothing after it on the line is run
}
func TestSplitCommandsAndArgv(t *testing.T) {
	// splitCommands("whoami; ls && cat a || id") == {"whoami", "ls", "cat a", "id"}
	// splitCommands(`echo 'a;b'; id`) == {`echo 'a;b'`, "id"};  17 commands on a line → 16
	// shellArgv(`cat "my file.txt" ~/x`) == {"cat", "my file.txt", "/home/alice/x"}
	// shellArgv("cat /etc/passwd | grep root") == {"cat", "/etc/passwd"};  shellArgv("cat a > /tmp/b") == {"cat", "a"};  shellArgv("ls $(id) `id` *") == {"ls", "$(id)", "`id`", "*"}
	// an unterminated quote takes the rest of the line as one word
}
func TestLineReaderWithAPTY(t *testing.T) {
	// input "whoamx\x7fi\r" → line "whoami"; echoed "whoamx\b \bi\r\n"
	// "ab\x15id\r" → "id";  "ls\x1b[A\x1b[D\r" → "ls";  "\x03" → errShellInterrupt, echoed "^C\r\n";  "\x04" on an empty line → io.EOF;  "a\x04b\r" → "ab"
	// "id\r\nls\r\n" → "id" then "ls", with no empty line between
	// 600 × "a" then "\r" → a 512-byte line; exactly 512 "a" echoed
	// noEcho: "hunter2\r" → "hunter2"; only "\r\n" echoed
}
func TestLineReaderWithoutAPTY(t *testing.T) // "id\r\nwhoami\n" → "id", "whoami", io.EOF; nothing echoed; a 2000-byte line → 512 bytes, then the next line is read from after its newline
// over SSH, through sshTestServer and a gossh client:
func TestSSHExecWithoutAPTYAnswersAndReportsEveryCommand(t *testing.T) { // Review Focus 3
	// session.Output("whoami; ls; cat notes.txt; sudo -l") → stdout "alice\nnotes.txt\nreport.docx\nsecret notes\n" followed by the two "sudo:" lines; an *ssh.ExitError with status 1
	// four command triggers, seq 1 to 4, command "whoami", "ls", "cat notes.txt", "sudo -l"; all one session id; pty false; the third has file "notes.txt"
	// session.Output("true-ish") → status 127
}
func TestSSHShellWithoutAPTYHasNoPromptAndNoEcho(t *testing.T) // Review Focus 3: stdin "id\nexit\n" → stdout exactly the id line; two command triggers
func TestSSHInteractiveShell(t *testing.T) {
	// RequestPty("xterm", 24, 80, nil); Shell(); read to "alice@fs01:~$ " (the banner's first line is "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)")
	// send "whoami\r" → "whoami\r\nalice\r\nalice@fs01:~$ ";  "cd /etc\r" → the prompt becomes "alice@fs01:/etc$ "
	// "sudo -l\r" → "[sudo] password for alice: "; send "hunter2\r": not echoed; "Sorry, try again."; twice more; "sudo: 3 incorrect password attempts"
	// three sudo_password triggers, each with password "hunter2", user "alice", command "sudo -l"; the agent's log (captured as TestSSHPasswordIsNotLogged does) has no "hunter2"
	// "\x03" → "^C" and a new prompt;  "exit\r" → "logout", exit status 0
	// as root the prompt is "root@fs01:~# "
}
func TestShellReportsAtMost64CommandsThenSaysSoOnce(t *testing.T) // a shell fed 70 lines of "id": 64 command triggers (seq 1 to 64), then exactly one session_truncated {reason: "commands"}; all 70 id lines are in the output
func TestShellCommandIsCappedAt512Bytes(t *testing.T)             // an exec of "cat " + 2000 × "a": the trigger's command is 512 bytes
func TestShellOutputIsCappedAt256KiB(t *testing.T)                // one 200 KiB file; "cat big; cat big; id": the client receives at most 262144 bytes; one session_truncated {reason: "output"}; the session ends
func TestShellRunsNothingOnTheHost(t *testing.T) {
	// marker := filepath.Join(t.TempDir(), "m"); exec lines: "touch "+marker, "sh -c 'echo x > "+marker+"'", "echo x > "+marker, "$(touch "+marker+")", "`touch "+marker+"`", "cat notes.txt | tee "+marker, "sudo touch "+marker
	// afterwards os.Stat(marker) is a not-exist error; "cat /etc/hostname" answered "fs01", not this machine's name
}
func TestShellSaysNothingThatNamesTheProduct(t *testing.T) // every command of the table, the banner and the prompts, as alice and as root: no "hpot", "deception", "honey", "canary", "decoy" in any case
func TestSensorsRunNoProcessAndDialNothing(t *testing.T)   // as described above
func FuzzShellLine(f *testing.F)       // runShellIO(env, string(data), nil, a writer, discard): returns; output at most shellMaxOutput; at most 16 commands emitted
func FuzzShellLineReader(f *testing.F) // ReadLine in a loop over the input, with and without a PTY: every line at most 512 bytes; ends in io.EOF
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors -run 'Shell|LineReader|SplitCommands|SSH|Sensors|EveryFuzz'` — FAIL.
- [ ] **Step 3: Implement** the three files, set the server's `Handler` to `runShell`, change the Semgrep rules, fixture and canary, and add `FuzzShellLine` and `FuzzShellLineReader` to the CI loop.
- [ ] **Step 4: Run** `cd agent && go test -race ./... && go vet ./... && gofmt -l .`; 30 seconds of each new target; `semgrep scan --config .semgrep.yml --error && sh scripts/ci/semgrep-test.sh`; `make -C agent build && node scripts/e2e/security.mjs 1 2 3 4` — all pass.
- [ ] **Step 5: Commit** `feat(agent): an emulated shell for the SSH honeypot: fixed commands answered from configuration, every command reported, nothing executed`

### Task 11: OpenSSH against the shell

**Files:**
- Create: `agent/internal/sensors/ssh_realclient_test.go`, `agent/internal/sensors/testdata/ssh/openssh-pty-input.bin`

**Interfaces:**
- Consumes: `sshTestServer`, `sshHostSigner` (Task 9); `runShellIO`, `shellInputTap` (Task 10); `updateFixtures` (Task 5).
- An SSH connection is encrypted under keys made for that connection, so its wire bytes cannot be replayed. The committed fixture is therefore what the shell received from OpenSSH **inside** the channel (its keystrokes, as `shellInputTap` saw them); the protocol itself is covered in CI by Tasks 9 and 10, whose tests use `golang.org/x/crypto/ssh`, a second real client implementation.

- [ ] **Step 1: Write the tests**

```go
func TestSSHRealClientOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if err != nil { t.Skip("ssh is not installed") }
	// one KeyStore; sshTestServer with files notes.txt; dir := t.TempDir(); an askpass script in dir that prints "x" (as scripts/e2e/security.mjs writes one)
	// run := func(strict string, stdin string) → exec.CommandContext(30 s, bin, "-F", "/dev/null", "-tt",
	//     "-o", "UserKnownHostsFile="+dir+"/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking="+strict,
	//     "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
	//     "-p", port, "alice@127.0.0.1") with SSH_ASKPASS and SSH_ASKPASS_REQUIRE=force
	// run 1, "accept-new", stdin "whoami\nls\ncat notes.txt\nsudo -l\nx1\nx2\nx3\nexit\n": exit status 0; stdout has "alice", "notes.txt", the file's text, "[sudo] password for alice:"
	//   triggers: credential_attempt (alice); command × 5 in order (whoami, ls, cat notes.txt, sudo -l, exit); sudo_password × 3
	// restart: cancel the server, start it again on the same port with the same KeyStore
	// run 2, "yes", stdin "exit\n": exit status 0 (the key in known_hosts still matches)
	// restart with a new KeyStore; run 3, "yes": a non-zero exit and "HOST IDENTIFICATION HAS CHANGED" on stderr (the control: run 2 passed for the right reason)
	// with -update-fixtures: testdata/ssh/openssh-pty-input.bin = what shellInputTap read in run 1
}
func TestShellFixtureFromOpenSSH(t *testing.T) {
	// runShellIO(a PTY env for alice, "", bytes.NewReader(openssh-pty-input.bin), a buffer, collect)
	// the same five command events in order and three sudo_password events; status 0; the buffer has "alice" and the file's text
}
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/sensors -run 'TestSSHRealClientOpenSSH|TestShellFixtureFromOpenSSH' -v -update-fixtures` — PASS with the client present, and the fixture is written. If OpenSSH sends bytes the line reader mishandles (the capture shows them), fix the reader and add the bytes to `TestLineReaderWithAPTY`.
- [ ] **Step 3: Run** `cd agent && go test ./... && go vet ./... && gofmt -l .` — PASS without `-update-fixtures`.
- [ ] **Step 4: Commit** the test and the fixture: `test(agent): OpenSSH against the SSH honeypot: the same host key twice, a session reported command by command`

---

## Part 5 — API, agent carry-overs, console

### Task 12: The API checks sensor configuration, delivers token files, and deploys the right one

**Files:**
- Create: `apps/api/src/decoy-files.ts`, `apps/api/src/sensor-config.test.ts`
- Modify: `apps/api/src/routes/agents.ts`, `packages/tokens-core/src/types.ts`, `packages/tokens-core/src/cloud-tokens.ts`; Test: the registry test in `packages/tokens-core/src/`

**Interfaces:**
- Consumes: `sensorConfigSchema`, `decoyFilesSchema`, `DECOY_FILE_LIMITS`, `DecoyFile`, `DeliveredDecoyFile` (Task 2).
- `TokenTypeDefinition` gains `plantFileIndex?: number` — which of the files `generate()` returns is the one to plant on a host or a share, counted among the artifacts that carry a file; 0 when absent. `aws_keys` and `azure_config` set `1` (index 0 is their readme).
- Produces in `apps/api/src/decoy-files.ts`:
  ```ts
  export function plantableFile(db: DbOrTx, tokenId: string, tokenType: string):
    { filename: string; contentType: string; data: string } | null;        // token_files at the type's plantFileIndex
  export function decoyFilesError(tx: DbOrTx, kind: string, files: DecoyFile[]): string | null;
  export function stampModified(files: DecoyFile[], sensorTokenId: string, now: Date): DecoyFile[];
  export function deliverSensorConfig(db: Db, config: Record<string, unknown>): Record<string, unknown>;
  ```
  - `decoyFilesError` answers the first problem as a sentence for the `400`: `sensor "smb" file "x.docx": token <id> not found`, `… is revoked` (the token's status), `… has no file to plant` (a `honeypot` token, a URL-only type), `… is larger than 262144 bytes`.
  - `stampModified` gives each file without `modified` the time `now − (1 + u32 % 180) days − (u16 % 86400) seconds`, where `u32` and `u16` are the first four and the next two bytes of `sha256(sensorTokenId + "\0" + name)`. A file that has `modified` keeps it: the console sends back what it loaded (Task 14), so a second save does not move a file's date.
  - `deliverSensorConfig` returns the config with `files` rewritten for the agent: an inline file as `{ name, modified, text }`; a token file as `{ name, modified, data, artifact_of }` from `plantableFile`. A file whose token is gone, no longer active, without a file or over the limit is left out and logged. Every other key is returned as stored.
- `routes/agents.ts`:
  - `SENSOR_CONFIG_SCHEMA`'s `config` becomes `sensorConfigSchema.default({})`. This is where `banner` (printable ASCII, at most 200), `share` and `files` are refused with `400`. The checks apply to any kind that carries the key.
  - `PUT /agents/:id/sensors`, inside its transaction and after the sensor's token id is known: `decoyFilesError` (→ `SensorTokenError`), then `stampModified`. What is stored is the reference (`token_id`), never the bytes.
  - `POST /agent/heartbeat` maps each sensor's `config` through `deliverSensorConfig`. `GET /agents` is unchanged: it shows what was stored.
  - `buildDeployment` takes its file from `plantableFile(db, tokenId, tokenType)` instead of `token_files` index 0.
- **For later plans:** section 6.3 changes what `aws_keys` and `azure_config` generate; it keeps `plantFileIndex` pointing at the credentials file. Section 6.2's `aws_profile` and `azure_profile` breadcrumbs call `plantableFile`.

- [ ] **Step 1: Write the failing tests** (`sensor-config.test.ts`, on the enrolled-agent fixture of `test-helpers.ts`; `save(sensors)` is the `PUT`, `beat()` the agent's heartbeat)

```ts
it("refuses a banner that is not 1 to 200 printable ASCII characters", async () => {
  for (const banner of ["SSH-2.0-OpenSSH_9.6\r\nX", "é", "", "a".repeat(201)])
    expect((await save([{ kind: "ssh", config: { banner } }])).statusCode, JSON.stringify(banner)).toBe(400);
  expect((await save([{ kind: "ssh", config: { banner: "a".repeat(200) } }])).statusCode).toBe(200);
});
it("refuses 17 files, 8193 bytes of text, a bad file name and a bad share name", …); // each 400; the message names `files` or `share`
it("refuses a file whose token is unknown, revoked or has no file, naming both", async () => {
  // unknown id → 400 and the message contains 'file "x.docx"' and the id; a revoked word_doc token → "is revoked"; a honeypot token → "has no file to plant"
  // nothing was saved: GET /agents still shows the previous sensors
});
it("stores the reference and not the bytes", …);             // GET /agents: files[0] has token_id and modified, and no data key
it("stamps modified once and keeps it across saves", async () => {
  // save without modified → GET shows a datetime between 1 and 181 days before now; save again with what GET returned → the same value
  // two files of one sensor get two different times
});
it("delivers a token's file in the heartbeat", async () => {
  // a word_doc token T; files [{ name: "Q3-forecast.docx", token_id: T }, { name: "notes.txt", text: "hi" }]
  // beat().sensors[0].config.files == [{ name: "Q3-forecast.docx", modified, data: <token_files idx 0 data of T>, artifact_of: T }, { name: "notes.txt", modified, text: "hi" }]
  // the first has no token_id key; deliveredDecoyFileSchema parses both
});
it("delivers the credentials file of an aws_keys token, not the readme", …); // Buffer.from(data, "base64").toString() starts "[default]\naws_access_key_id = "
it("leaves out a file whose token was revoked after the save", …);          // the other file is still delivered; the sensor's other keys are unchanged
it("deploys the credentials file of a cloud token", async () => {
  // POST /agents/:id/deploy with an aws_keys token → 201, filename "credentials", payload decodes to text starting "[default]"
  // azure_config → filename ".env.azure", text starting "AZURE_TENANT_ID="
  // a word_doc token still deploys its index 0 file
});
it("a save over the 1 MiB request limit is refused whole", …);              // 64 sensors × 16 files × 8 KiB: 413, nothing saved
// packages/tokens-core
it("every type's plantFileIndex names a file generate() returns", …);       // for each registered type: the artifacts with a file have an entry at plantFileIndex ?? 0, or the type has none
it("the cloud types plant their credentials", …);                           // aws_keys → "credentials"; azure_config → ".env.azure"
```

- [ ] **Step 2: Run** `pnpm --filter @f0/deception-tokens-core test` and `cd apps/api && npx vitest run src/sensor-config.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `pnpm build && pnpm typecheck && pnpm test` — PASS (but for the known `codesign.test` failure on this host).
- [ ] **Step 5: Commit** `feat(api): sensor configuration is checked (banner, share, files); token files are delivered to the agent; a cloud token deploys its credentials file`

### Task 13: Agent carry-overs: a refused state report, and a test that runs twice

**Files:**
- Modify: `agent/internal/api/client.go`, `agent/internal/api/heartbeat_test.go`, `agent/internal/sensors/lifecycle_test.go`

**Interfaces:**
- Produces in `client.go`: `var ErrHeartbeatRefused = errors.New("heartbeat refused")`; `Client` gains `refusedStates []byte` (the JSON of the states the console last refused), under a mutex.
  - `Heartbeat` encodes the states it would send. If that encoding equals `refusedStates`, the body goes without `sensors`.
  - A `400` to a body that carried `sensors`: `refusedStates` becomes that encoding; one log line `[heartbeat] the console refused this sensor-state report (400: <its message, at most 200 bytes>); it is not sent again until the states change`; the error wraps `ErrHeartbeatRefused`. The next heartbeat, a poll later, goes without the states and gets the configuration.
  - A `200` to a body that carried `sensors` clears `refusedStates`. A `400` to a body without `sensors` is the plain failure it is today.
  - `main.go` needs no change: the error is logged by its existing default branch, once, because the next heartbeat succeeds.
- `lifecycle_test.go`: `TestStartAllReleasesPortsBeforeRestart` registers its sensor with `registerFunc(t, name, portSensor{name: name, started: &started}.Start)` (which removes it when the test ends) instead of `Register`, which panics on the second run's duplicate name.

- [ ] **Step 1: Write the failing tests**

```go
func TestARefusedSensorStateReportIsNotSentAgainUntilItChanges(t *testing.T) {
	// the server answers 400 {"message":"sensors.0.kind: too long"} to a body with "sensors", 200 otherwise, and keeps every body
	// beat 1, states A: errors.Is(err, ErrHeartbeatRefused); body 1 has "sensors"
	// beat 2, states A: err == nil; body 2 has no "sensors" key
	// beat 3, states A: the same; the log holds "refused this sensor-state report" exactly once
	// beat 4, states B (A with panics 1): body 4 has "sensors"; refused again; the log line appears a second time
}
func TestAnAcceptedReportClearsTheRefusal(t *testing.T)     // A refused; B accepted with 200; A again: sent
func TestA400WithoutSensorStatesIsAPlainFailure(t *testing.T) // no states: the error is not ErrHeartbeatRefused and nothing is remembered
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/api -run 'Refus|400'` — FAIL; `go test ./internal/sensors -run TestStartAllReleasesPortsBeforeRestart -count=2` — FAIL with `sensor "test_port_sensor" registered twice`.
- [ ] **Step 3: Implement** both.
- [ ] **Step 4: Run** `cd agent && go test -count=2 ./internal/sensors ./internal/api && go test -race ./... && go vet ./... && gofmt -l .` — PASS. Any other test that fails only under `-count=2` for the same reason is moved to `registerFunc` in this commit.
- [ ] **Step 5: Commit** `fix(agent): a sensor-state report the console refused is not sent again until it changes; the lifecycle test passes under -count=2`

### Task 14: The console keeps what it does not show, and edits the share

**Files:**
- Modify: `packages/shared/src/agent.ts`, `packages/shared/src/agent.test.ts`, `apps/web/src/pages/agents.tsx`, `apps/web/src/lib/incident.ts`, `scripts/e2e/agents-ui.mjs`

**Interfaces:**
- Consumes: `decoyFilesSchema`, `smbShareNameSchema`, `DECOY_FILE_LIMITS` (Task 2); the API of Task 12.
- Produces in `packages/shared/src/agent.ts`: `export function mergeSensorConfig(stored: Record<string, unknown>, shown: Record<string, unknown>): Record<string, unknown>` — a copy of `stored` in which every key of `shown` is set, or deleted when its value is `undefined` or `""`. Keys of `stored` that `shown` does not name are kept. It lives in the shared package because that is where the console's logic can be tested; the console has no unit tests.
- `agents.tsx`:
  - `SensorRowState` gains `stored: Record<string, unknown>` (the config as loaded; `{}` for a new row), `share: string` and `files: DecoyFile[]`. Changing a row's `kind` sets `stored` to `{}`: one kind's keys do not follow the row to another.
  - `save()` sends `config: mergeSensorConfig(r.stored, { port, path, label, token_id, persona, domain, hostname, share, files })`, with `files` `undefined` when the list is empty. Today it rebuilds the config from seven fields, so `banner`, `app_name`, `alert_on_get`, `content`, `interval_seconds`, `watch_atime` and anything set through the API are lost at the next save.
  - `SensorField` gains `"share"`; `SENSOR_FIELDS.smb` is `["port", "share"]` (an input with the placeholder `share name`).
  - A files editor in the row's expanded section for `smb` and `ssh` (`const FILE_KINDS = new Set(["smb", "ssh"])`): one line per file with a name, a source (`text` or `token`), and a text area or a token id; `+ add file` is disabled at 16; the row shows the first issue of `decoyFilesSchema.safeParse(files)` (and of `smbShareNameSchema` for a non-empty share), and `save & deploy` is disabled while any row has one. For `smb` with files and no share it says `no share name: the files are not served and logons are refused`.
- `incident.ts`, `incidentSummary`: `file_read` → `<sensor>: file read "<file>" on <share>`; `share_listed` → `<sensor>: share <share> listed (<n> files)`; `write_refused` → `<sensor>: <operation> refused` and the file when present; `tree_connect` → `<sensor>: share <share> <connected|refused>`; `forward_refused` → `<sensor>: <kind> refused` and the target when present; `publickey_attempt` → `<sensor>: public key offered by "<user>"` with the fingerprint as the detail; `sudo_password` → the `credential_attempt` wording with `sudo` in it and the captured line; `connection_request` → adds `cookie user "<cookie_user>"` when present. `command` already reads the `command` field.

- [ ] **Step 1: Write the failing tests**

```ts
it("keeps the keys the form does not show", () =>
  expect(mergeSensorConfig({ port: 2222, banner: "SSH-2.0-OpenSSH_9.6", token_id: "t" }, { port: 2200, token_id: "t" }))
    .toEqual({ port: 2200, banner: "SSH-2.0-OpenSSH_9.6", token_id: "t" }));
it("drops a key the form cleared", () => {
  expect(mergeSensorConfig({ port: 445, share: "Finance", domain: "CORP" }, { port: 445, share: "", domain: undefined })).toEqual({ port: 445 });
});
it("does not change its arguments", …);
```

In `scripts/e2e/agents-ui.mjs`, three checks:
1. `the sensor editor keeps keys it does not show` — set `{ kind: "ssh", config: { port, banner: "SSH-2.0-OpenSSH_9.6p1" } }` and `{ kind: "http_login", config: { port, alert_on_get: true } }` through the API; in the drawer change the ssh port and save; `GET /agents` still shows `banner` and `alert_on_get`.
2. `the sensor editor sets a share and its files` — add an `smb` sensor, type the share `Finance`, add a file `notes.txt` with text; save; `GET /agents` shows `config.share === "Finance"`, `config.files[0].name === "notes.txt"` and a `modified`.
3. `a seventeenth file cannot be added, and a bad name blocks the save` — after 16 files `+ add file` is disabled; a file named `a/b` shows an issue and `save & deploy` is disabled.

- [ ] **Step 2: Run** `pnpm --filter @f0/deception-shared test` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `pnpm build && pnpm typecheck && pnpm test`; with the demo stack up, `node scripts/e2e/agents-ui.mjs` — PASS.
- [ ] **Step 5: Commit** `fix(web): the sensor editor keeps configuration it does not show; a share name and its files can be edited`

---

## Part 6 — End to end, and the documents

### Task 15: The real clients against a running stack

**Files:**
- Create: `scripts/e2e/honeypots.mjs`
- Modify: `package.json` (the `e2e` script runs it after `security.mjs`)

**Interfaces:**
- Consumes: `createStack`, `freeTcpPort`, `guard`, `stopChild`, `waitUntil`, `ROOT` from `scripts/e2e/stack.mjs`. It is self-contained as `security.mjs` is: it starts the built API (`apps/api/dist/server.js`) with an admin token, an enrollment token and a master key generated at run time, and the built agent with `HOME` in a temporary directory; no gateway, no MCP, no browser. It listens on loopback ports from `freeTcpPort`.
- Set-up: one `word_doc` token `T`; sensors `ssh` (`files`: `notes.txt` inline), `smb` (`share: "Finance"`, `files`: `notes.txt` inline and `Q3-forecast.docx` with `token_id: T`) and `rdp`.
- Usage `node scripts/e2e/honeypots.mjs [1 2 3]`; an unknown number exits 2. A check whose client binary is not on `PATH` prints `SKIP <n> <name>: <binary> is not installed` and does not fail the run; the last line is `<passed> of <run> passed, <skipped> skipped`; the exit code is 1 when any check that ran failed.

| # | Check | It passes when |
|---|---|---|
| 1 | `xfreerdp3 /v:127.0.0.1:<port> /u:alice /p:x /cert:ignore +auth-only` | the rdp token has a `connection_request` incident with `cookie_user: "alice"` and a `credssp_credentials` incident with `username: "alice"` whose `captured` lists `hashcat`; `<agent home>/.f0-deception/keys/rdp-<port>.pem` exists with mode `0600` |
| 2 | `smbclient //127.0.0.1/Finance -p <port> -U alice%x -s /dev/null -c 'ls; get notes.txt <tmp>/notes.txt; put <tmp>/up.txt up.txt'` | stdout names both files; the fetched file equals the configured text; stdout has `NT_STATUS_ACCESS_DENIED`; the smb token has `share_listed` (its `files` name both), `file_read` (`file: "notes.txt"`) and `write_refused` (`operation: "create"`, `file: "up.txt"`) |
| 3 | `ssh` twice, with the options and the askpass of `security.mjs`'s `sshLogin`, a `known_hosts` file of its own, and the command `whoami; ls; cat notes.txt; sudo -l; touch <tmp>/marker` | the first run (`StrictHostKeyChecking=accept-new`) prints the user, the file name and the file's text; then the agent process is stopped and started again; the second run (`StrictHostKeyChecking=yes`) succeeds: the same host key; the ssh token has five `command` incidents with those commands in order; `<tmp>/marker` does not exist; the key file `ssh-<port>.key` has mode `0600` |

- [ ] **Step 1: Write the script** with its three checks; run `node scripts/e2e/honeypots.mjs 9` — exit 2.
- [ ] **Step 2: Run** `pnpm build && make -C agent build && node scripts/e2e/honeypots.mjs` — `3 of 3 passed, 0 skipped` on the development machine. Run once with `PATH` stripped of `smbclient` (`PATH=/nonexistent:$(dirname $(command -v node)):$(dirname $(command -v ssh))`, adjusted so that `xfreerdp3` is found or not as intended): the SMB check prints `SKIP` and the exit code is 0.
- [ ] **Step 3: Run** `node scripts/e2e/security.mjs` — 12 of 12; `node scripts/e2e/pipeline.mjs` — 5 of 5.
- [ ] **Step 4: Commit** `test(e2e): xfreerdp3, smbclient and OpenSSH against a running stack`

### Task 16: Documents

**Files:**
- Modify: `docs/AGENT-GUIDE.md`, `docs/SECURITY-OVERVIEW.md`, `docs/TOKEN-TYPES.md`, `CHANGELOG.md`, `AGENTS.md`, `ARCHITECTURE.md` (the paragraph on endpoint agents, if it describes what a honeypot does), `scripts/e2e/security.mjs` (its header comment only, where it describes the sensors)

**Interfaces:** none. Every statement below is checked against the merged code and tests, not this plan; a behaviour the code does not have is not written.

- [ ] **Step 1: `docs/AGENT-GUIDE.md`.**
  - Sensor table. `ssh`: `port`, `banner` (now checked by the console as well), `hostname`, `files`; the host key; public keys reported and never accepted; the shell and its exact command list; the limits (512 bytes, 64 reports then `session_truncated`, 256 KiB); what is refused. `smb`: `port`, `share`, `files`; without a share it captures and refuses as before; with one, a guest session and a read-only share. `rdp`: the known-issue text goes; the request as parsed, the three answers, `cookie_user`, the certificate.
  - A new section **Decoy files (`files`)**: the two forms, the limits (16 files, 8 KiB inline, 256 KiB for a token's file), the name rule, `modified`, which file of a token is used, that a file is the same in the share's root and in the shell's home directory.
  - A new section **Keys in the state directory**: `keys/rdp-<port>.pem` and `keys/ssh-<port>.key`, mode `0600`, named by kind and port (changing a sensor's port makes a new key), what deleting one does, that they are not sent to the console.
  - A table of every event each sensor reports, with its severity and fields.
  - **Known protocol gaps**: remove the first (the SMB2 negotiate layout) and the third (the target type flags), both closed; the SMB1 `DomainName` gap stays.
- [ ] **Step 2: `docs/SECURITY-OVERVIEW.md`.**
  - Remove the Known limit "The RDP sensor does not report standard RDP clients."
  - Add Known limits, each one sentence of fact: the SMB share admits anyone who completes NTLM, as a guest, and serves exactly what the operator configured; it speaks SMB 2.0.2 and 2.1 without signing or encryption, which no current Windows server does, so a careful intruder can tell; a Windows client that refuses guest logons (the default in current releases) is captured and then refuses the share itself; SMB1 clients are captured and refused, there is no share for them; the SSH shell knows a fixed list of commands and is recognisable to someone who tries others; it offers one Ed25519 host key; the host key and the RDP private key are files readable by the agent's account, not encrypted; a token's file on a share reports its own opening only from a machine that can reach the gateway.
  - Agent trust: "a sensor runs no process and opens no connection" with its two checks; the new fuzz targets by name.
  - "How to verify": one row per claim, naming the test: the standard RDP layout (`TestRDPParsesTheStandardLayout`, `TestRDPFixtureFromXfreerdp`); keys `0600` and stable (`TestValuesAreWritten0600`, `TestSSHHostKeyIsTheSameAfterARestart`, `TestRDPCertificateSurvivesARestart`); the share is read-only (`TestSMB2EveryWriteIsRefusedAndReported`); nothing is executed or dialled (`TestShellRunsNothingOnTheHost`, `TestSensorsRunNoProcessAndDialNothing`, `TestSSHForwardingIsRefusedAndReported`, the Semgrep rules); the bounds (`TestShellReportsAtMost64CommandsThenSaysSoOnce`, `TestShellOutputIsCappedAt256KiB`, `TestParseDecoyFilesStopsAtSixteen`); the three real clients (`node scripts/e2e/honeypots.mjs`, 3 of 3, needs the three binaries).
  - "Not exercised end to end": `mstsc`; Windows Explorer or any Windows SMB client (the Windows query classes are from the specification); a Kerberos-first client; clients other than the three named.
- [ ] **Step 3: `docs/TOKEN-TYPES.md`.** A deployment of `aws_keys` or `azure_config` writes the credentials file, not the readme; a file-bearing token can be put on a honeypot's share or in its shell by naming it in `files`.
- [ ] **Step 4: `CHANGELOG.md`, Unreleased.** A summary paragraph. Remove the "Known issues" entry for RDP. Added, Changed and Fixed entries for each task. **Upgrade notes**, numbered after the existing ones:
  - The old RDP layout is gone: a sender that puts the type byte where the length belongs is no longer reported; `agent/scripts/rdp_credssp_test.py` sends the standard layout. RDP incidents carry `cookie_user`, `requested_protocols` and `selected` in place of `cookie_hint` and `requested_security`.
  - An `smb` sensor with a `share` configured now admits a guest session and serves its files read-only; one without is unchanged.
  - The SSH sensor reports one `command` incident per command in place of one `command_execution` per session, and new events (`publickey_attempt`, `sudo_password`, `forward_refused`, `session_truncated`); rules in a SIEM that match on the old name need the new one.
  - The SSH host key and the RDP certificate are now kept: a client that has seen an agent's old per-start key sees one last change after the upgrade.
  - The NTLM challenge's flags changed (clients that stopped before answering now answer).
  - A deployment of a cloud token writes its credentials file; earlier deployments wrote the readme and can be deployed again.
  - The console refuses a `banner` that is not 1 to 200 printable ASCII characters; an agent already running with such a banner keeps sending its default.
- [ ] **Step 5: `AGENTS.md`.** A new invariant 13: a sensor never runs a process, opens an outbound connection or executes input; the Semgrep rules `sensors-no-exec-in-handler` and `sensors-no-outbound-connection` and `TestSensorsRunNoProcessAndDialNothing` enforce it; real clients are run only from `_test.go` files. Invariant 3's examples gain the sensor config schemas. The roadmap gains a line for this phase's first part.
- [ ] **Step 6: Run** `./scripts/ci/check-identifiers.sh` — `no operational identifiers found`; `pnpm build && pnpm typecheck && pnpm test`; `cd agent && go test ./... && go vet ./... && gofmt -l .`; `semgrep scan --config .semgrep.yml --error`; `uvx zizmor@1.29.0 --format=github .github/workflows/`.
- [ ] **Step 7: Commit** `docs: honeypots that hold a real client: what each does, what it does not, and how to check`

---

## Acceptance map

| Design, section 8 | Proved by |
|---|---|
| 1. `xfreerdp3 … /u:alice /p:x` produces an incident with `cookie_user` or the NTLM user `alice` and a `hashcat` capture | Task 5 `TestRDPRealClientXfreerdp`, `TestRDPFixtureFromXfreerdp` (CI); Task 15 check 1 |
| 2. `smbclient … -c 'ls; get <file>'` lists and fetches; `share_listed` and `file_read` name them; a `put` is refused and reported | Task 8 `TestSMBRealClientSmbclient`, `TestSMBFixtureFromSmbclient` (CI); Task 15 check 2 |
| 3. `ssh` twice shows the same host key; `whoami; ls; cat <file>; sudo -l` is reported command by command and nothing is executed | Task 11 `TestSSHRealClientOpenSSH`; Task 10 `TestSSHExecWithoutAPTYAnswersAndReportsEveryCommand`, `TestShellRunsNothingOnTheHost` (CI); Task 15 check 3 |

## Self-review

**Spec coverage, section 6.1 sentence by sentence.**

| Design | Task |
|---|---|
| RDP: parse the X.224 request as the standard gives it; `cookie_user` capped | 4 |
| RDP: `RDP_NEG_RSP` for CredSSP, for TLS only; `RDP_NEG_FAILURE` after reporting | 4 |
| RDP: certificate generated once per sensor, in the state directory, subject from the persona's host name | 1, 5 |
| RDP: NTLM captured after CredSSP as today | 3, 5 |
| RDP: old layout not accepted; tests and the Python script use the standard one; a fuzz target past the TLS layer | 4, 5 (`FuzzRDPCredSSP`) |
| RDP: `xfreerdp3` test, skipped when absent; a committed byte fixture | 5 |
| SMB1 legacy account and domain from their real offsets | 6 |
| SMB2 up to 2.1, no signing required, no encryption; guest session when a share is configured | 6 |
| `TREE_CONNECT` (`IPC$` and the share), `CREATE`, `READ`, `CLOSE`, `TREE_DISCONNECT`, `LOGOFF` | 7 |
| `QUERY_DIRECTORY`, `QUERY_INFO` (the minimum a client needs) | 8 |
| Every write, rename, delete, IOCTL but the validation, pipe open and lock: `STATUS_ACCESS_DENIED`, reported | 7; the validation IOCTL in 8 |
| Share content: 16 files, name, size, inline text of at most 8 KiB or a token artifact the API resolves | 2, 12 |
| `share_listed` (medium), `file_read` with the name (high) | 8, 7 |
| `smbclient` test, fixture, a fuzz target for the new commands | 8, 7 (`FuzzSMB2Session`) |
| SSH host key once per sensor, in the state directory | 1, 9 |
| Public-key attempts reported (type and SHA-256 fingerprint), never accepted; passwords accepted as today | 9 |
| Emulated shell: prompt from persona; the command list; `sudo` asks and reports; read-only tree, shared file model; `command not found`; nothing executed | 10 |
| `exec` gets the same answers | 10 |
| Each command line reported, 512 bytes, 64 per session, one `session_truncated` | 10 |
| Port forwarding, agent forwarding, subsystems, X11 refused and reported | 9 |
| Existing connection cap and timeouts; output 256 KiB | 9 (unchanged), 10 |
| Carry-over: no re-send of a state report refused with 400 | 13 |
| Carry-over: the API validates `banner` | 2, 12 |
| Carry-over: `TestStartAllReleasesPortsBeforeRestart` under `-count=2` | 13 |
| Carry-over: the console keeps keys it does not show | 14 |
| Carry-over: a cloud token's deployment sends the credentials file | 12 |
| Section 7: caps, deadlines, guard on every listener path; a fuzz target per new parser, in CI | every agent task; targets `FuzzDecoyFiles`, `FuzzDER`, `FuzzRDPConnectionRequest`, `FuzzTSRequest`, `FuzzRDPCredSSP`, `FuzzSMB2Session`, `FuzzShellLine`, `FuzzShellLineReader` |
| Section 7: no child process, no outbound connection | 9, 10 |
| Section 7: keys `0600` in the state directory | 1 |
| Section 8 item 8, for this pull request's part | 16 |

**Names across tasks.** `KeyStore`, `sensorKeys`, `sensorKeyName` (1 → 5, 9). `DecoyFS`, `DecoyFile`, `ParseDecoyFiles` (2 → 6, 7, 8, 10). `derTLV`, `derRead`, `spnegoServerInit`, `spnegoSelectNTLM`, `spnegoChallenge`, `spnegoAccept`, `spnegoWrapped` (3 → 5, 6). `rdpCR`, `rdpCRBytes`, `parseRDPConnectionRequest` (4 → 5). `updateFixtures`, `newTeeConn` (5 → 8, 11). `smbConfig`, `smb2Conn`, `smb2Request`, `smb2Result`, `handle`, `fixSMBIDs`, `smb2Req`, `serveListenerFor` (6 → 7, 8). `smb2Open.next`, `decoyIndex`, `refuse` (7 → 8). `sshConfig`, `serveSSH`, `sshTestServer` (9 → 10, 11). `runShellIO`, `shellInputTap` (10 → 11). `sensorConfigSchema`, `decoyFilesSchema`, `deliveredDecoyFileSchema` (2 → 12, 14). `plantableFile` (12, and sections 6.2 and 6.3 later). Event names: `connection_request`, `credssp_credentials`, `ntlm_credentials`, `legacy_credentials`, `tree_connect`, `share_listed`, `file_read`, `write_refused`, `credential_attempt`, `publickey_attempt`, `command`, `sudo_password`, `session_truncated`, `forward_refused`: the same in the agent tasks, the console (14), the e2e script (15) and the documents (16).

**Review Focus.** 1 → `TestSMB2CompoundRelatedCommandsShareTheCreatedHandle` (7). 2 → `TestSMB2ListingThenNoMoreFilesThenRestart` (8). 3 → `TestSSHExecWithoutAPTYAnswersAndReportsEveryCommand`, `TestSSHShellWithoutAPTYHasNoPromptAndNoEcho` (10). 4 → `TestRDPAnswersByWhatTheClientOffers` (4). 5 → `TestASensorRestartEndsOpenSessions` (7), `TestSSHHostKeyIsTheSameAfterARestart` (9).

**Proportion.** The plan is longer than section 6.1 because the design leaves the wire formats to the specifications and an implementer writes what a task says: the length is byte tables and asserted values, not function bodies.

## Calls made where the design is silent or can be read two ways

1. **A key is named by sensor kind and port**, because the console's sensor ids do not survive a save (Task 1).
2. **A decoy file's size is its content's length**; the operator does not set one (Task 2).
3. **A token's file on a share is at most 256 KiB** (Task 2).
4. **The NTLM challenge's flags change** (Task 3). The design says the exchange is "captured as today"; with today's flags a current client does not answer.
5. **A request with no `RDP_NEG_REQ` gets a bare confirm, one with `requestedProtocols` zero gets `RDP_NEG_FAILURE`** (Task 4): the specification has no failure structure to send to a client that sent no request.
6. **An SMB1 negotiate that offers SMB2 is answered in SMB2 when a share is configured** (Task 6): otherwise a Windows client with SMB1 enabled never reaches the share.
7. **An SMB connection lasts up to 300 seconds when a share is configured**, 60 otherwise (Task 6).
8. **The guest flag is set as the design says**, knowing current Windows clients refuse guest sessions by default; this is a Known limit in the documents (Tasks 6, 16).
9. **Refusal reports are capped at 16 per connection**, SMB and SSH; the refusals themselves are not (Tasks 7, 9).
10. **`tree_connect` is reported**, though the design names only `share_listed` and `file_read`: which share an intruder asks for (`C$`, `ADMIN$`) is the cheapest signal the sensor has (Task 7).
11. **After 64 reported commands the shell goes on answering**, unreported (Task 10).
12. **No new Go module**: line editing is written by hand (Task 10).
13. **The SSH fixture is the channel's input, not the wire** (Task 11).
14. **The console gets a share field and a files editor** (Task 14): the design asks only that the form keep what it does not show, but a share nobody can configure from the console is not a feature of a console product.
15. **The real clients are driven by a new script**, `scripts/e2e/honeypots.mjs`, not by `security.mjs`, whose 12 checks are a security statement of their own (Task 15).

## Noticed, not planned

- `HashcatLine` prints an NTLMv1 capture as `user::domain:challenge:lm:nt`; hashcat's mode 5500 wants the challenge last. Not in section 6.1; worth an issue.
- The SMB1 extended-security negotiate response sets `ChallengeLength` to the security blob's length, where the specification wants zero. Unchanged here.
- The transport's "raw" mode (no 4-byte length prefix) matches no real client; every real client frames. It is left alone, and its fuzz target with it.
