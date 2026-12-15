# Directory decoys

An `ad_account` token is an account in the operator's own Active
Directory, and a `winlog` sensor on a domain controller reports the
controller's Security log events that name it
([`docs/TOKEN-TYPES.md`](agent-tokens.md#ad_account),
[`docs/AGENT-GUIDE.md`](winlog.md)).

**The product creates nothing in the directory and holds no credential of
it.** The token's files are two PowerShell scripts
(`packages/tokens-core/src/directory-tokens.ts`), which the operator reads
and runs with their own rights.

The create script draws the account's
password itself, 40 characters from the system's random number generator,
held only as an array of characters, appends them one at a time to a
secure string by method calls and clears the array: no cmdlet receives the
password, so PowerShell module logging (event 4103, which records the
values a cmdlet is called with) does not record it, and it is never
printed, written or returned.

Nobody knows it. The script prints the
new object's GUID and nothing else. The remove script deletes only the
object with the GUID it is given, and only when that object's
`sAMAccountName` is the decoy's; any other is left. It leaves out
`-Recursive` on purpose: an object with children is not removed.

Neither script nor the
object it makes names the product or holds the token id; a description is
set only when the operator typed one. A failed create stops with the
cmdlet's error, prints no GUID, and leaves any object it made (for
`asrep`, possibly an enabled account that still requires
pre-authentication) for the operator to find by name.

**What reaches a script.** Every configured value (account name, kind,
SPN, DNS host name, description) passes a strict schema that admits only
the characters a name of its kind needs (`adAccountConfigSchema`,
`packages/shared/src/directory.ts`), and is then written as a
single-quoted literal in which each of PowerShell's five single-quote
characters is doubled and a control character throws (`psLiteral`). A
stored configuration that no longer passes the schema yields no script.

**The sensor's input is an attacker's.** A client chooses the account name
a 4768 or 4625 event logs, in any letter case and form. The sensor parses
each event strictly (no DTD, no entity, a 64 KiB cap, every value cut to
256 bytes), matches names in the agent with ASCII letter case ignored, and
reports every text it takes from an event cut and cleaned of control and
format characters.

Nothing read from an event is put in the subscription's
query, run or written anywhere but the spool. The parser is fuzzed in CI
(`FuzzWinlogEvent`).

**Never `critical`.** A `winlog` report is an agent's report, recorded at
most `high` (invariant 12 of `AGENTS.md`); a successful logon as a decoy
is `high`. `critical` stays the API's own verdict on its two proofs
([Breadcrumbs](breadcrumb-trust.md), [Cloud decoys](cloud-trust.md)).

**Binding.** A listed token is bound to the agent only while an enabled
`winlog` sensor of that agent lists it; a save that drops it, disables the
sensor or removes it unbinds it, in the same transaction. An enabled
`winlog` sensor is refused for an agent that is not Windows
(`winlog_windows_only`), and an agent runs one at most
(`winlog_one_per_agent`).

An `ad_account` token is never deployed, never a
decoy file and never another sensor's own token; a breadcrumb never
targets a `winlog` sensor. A token any sensor lists, enabled or not, is
not hard-deleted (`409 directory_token_watched`, naming the agents): a
deleted one would still be watched, and the agent's reports of it refused
with a false `agent_report_refused`.

An agent re-enrolled on a system that
is not Windows has its `winlog` sensors disabled and its `ad_account`
bindings removed in the enrolment's transaction.
