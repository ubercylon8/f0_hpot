# Pilot placement plan

Use this worksheet during [14.1A](pilot.md).
The table is a proposed sequence. No row grants authorization. Review
scope with the asset owner before each change.

| Alias | Location and owner role | Controlled action | Expected evidence |
|---|---|---|---|
| Q01 | Untouched test document, operator | Leave the reference unused | No callback during the stated interval |
| E01 | Approved endpoint, desktop owner | Follow a unique Markdown reference | Web Bug incident and intended delivery |
| E02–E10 | Remaining approved cohort, desktop owners | Repeat E01 once per selected host | Independent evidence per host and network path |
| S01 | Dedicated test folder, share owner | Compare browsing with deliberate reference access | Link request only establishes a fetch |
| H01 | Isolated decoy host, infrastructure owner | Send one approved non-authenticating probe | Matching sensor event on the intended agent |
| A01 | Disposable assistant profile, developer lead | Compare startup, tool listing and simulated call | Discovery distinct from explicit invocation |
| A02 | Test search index, knowledge owner | Index, retrieve, then request a document reference | Separate observations for each action |

Create a new alias and unique token per placement and client version.
Keep quiet controls outside all automation where practical. Compare them
with a separate positive control from the same zone. A quiet token alone
cannot prove a working route.

## Private register

Copy one entry per placement into the approved change system. Keep the
exact host, file location, token identifiers and local evidence references
there. Include every manually copied file.

```text
Alias and wave | owner role | approval reference | expiry and review date
Zone and client version | synthetic content | expected action and severity
Expected routes | immediate or digest | ack deadline | quiet interval
Routine jobs and times | baseline counters | rollback and removal owner
Actual result | evidence reference | last verified | outstanding cleanup
```

## Endpoints

1. Check the approved agent's heartbeat, host writer and available space.
   Use a dedicated directory with no existing file at the target.
2. Follow [First campaign](coverage.md#first-campaign) with **Knowledge base**.
   Preview one host first. Verify the destination, expiry, routing tag
   and owner. Avoid changing a suppression to make the test pass.
3. Confirm **done** on the intended host. Start with a quiet interval.
   Follow the reference once and reconcile the event, receipt and human
   acknowledgement. Record unexpected preview traffic separately.
4. Retire a disposable test deployment. Verify removal and preserved
   files before expanding. Use fresh placements for sustained observation.

## Shares and sensors

For S01, have the owner place a synthetic document in a dedicated test
folder on an approved internal share. Leave access permissions unchanged.
Use a separate Web Bug for this manual placement. The owner records and
removes the copy. A campaign retirement cannot clean up a manual copy.

Browse the folder, preview the file and follow the reference in separate
windows. Compare each interval with existing approved audit records,
indexers and scanner logs. If folder access is the objective, require
independent share audit evidence. Mark the objective unverified if only
the URL was fetched.

For H01, use a dedicated isolated host, an unused port and an allowlist
limited to the test source. Confirm the [sensor event](sensors.md) and
privacy implications in staging first. Use a single approved probe
without authentication. For example, the [SMB sensor](smb.md) reports a
non-SMB request as a probe. Avoid clients that automatically offer
credentials. Skip the exercise if isolation cannot be demonstrated.
Disable the sensor and confirm the listener is gone after the test.

Compare all results with the [routine scanner window](placement-and-scanners.md#run-a-scanner-pilot).
Never start a new scan as an implicit part of this pilot.

## AI clients

Use [client validation](client-evidence.md) with one disposable profile
and synthetic data per client version. Measure startup before adding a
configuration and after removing it. Record observation windows and
operator actions. Never attach a live key or an unrestricted production
workspace to the test.

For A01, keep tool discovery and an explicit operator request separate.
For A02, record document retrieval in the test application's own evidence.
A request for a reference can come from a previewer. A silent retrieval
can be normal. Record blocked egress separately from a missing incident
after a confirmed request.

If testing a synthetic API marker, use only the generated decoy destination.
Record a probe and a marker match separately. Leave model-driven invocation
untested unless independently approved and corroborated.

```text
14.4 | client family and version | alias | observation minutes =
Empty profile / configured startup / tool list =
Operator call / model-selected action / synthetic marker =
Index / retrieve / deliberate link request =
After profile removal =
Per step use quiet, observed stage, blocked, missed or untested
Independent evidence type and unexpected activity =
```
