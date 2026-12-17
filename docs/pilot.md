# Phase 14 · guided network pilot

Start here with the security lead, service operator and asset owners.
The first decision is whether to prepare a pilot. Keep the network unchanged
until the relevant owners approve the scope and the readiness checks pass.

## How to work through the pilot

1. Begin with **14.1A** below. Answer only what you know. Use **unknown**
   for gaps. A partial report is useful.
2. Keep one private [pilot tracker](pilot-tracker.md) per rollout. Keep
   raw evidence in the approved change or incident system. Use aliases
   such as E01 and S01 for locations.
3. Paste the short report for the current step into the conversation.
   Ask for a tracker update, a decision, unresolved items and the next
   action. Carry the latest summary forward if you start a new conversation.
4. Wait for the review before expanding. **Ready** means the evidence
   supports the next step, subject to local approval. **Hold** means resolve
   the listed gaps or collect missing evidence. **Stop** means halt the
   affected test and follow the response procedure below.

Share only counts, aliases, durations and sanitized outcomes. Omit addresses,
domains, paths, identifiers from the console, names, URLs, keys, captured
values, logs and screenshots. Keep completed worksheets out of source control.

## 14.1A · scope interview

**Days 1–2, planning only.** Use the [deployment decisions](enterprise-deployment.md)
to identify who can authorize a test and stop it. Choose a small group
whose routine activity the team can explain. Include remote endpoints
only if the network path is in scope.

Copy this first report. Approximate counts are sufficient.

```text
Phase 14.1A | planning
Approval and owner roles = approved / pending / unknown
Candidate endpoints = Windows __, Linux __, other __
Network paths = office / remote / restricted / other
Shares and isolated honeypot host available = yes / no / unknown per item
AI clients and versions, approved test profiles =
Normal scanners, backups, indexing and preview schedules =
Alert routes, responder coverage and stop contact role =
Privacy, retention, excluded systems and change window =
Off-host backup and last isolated restore =
Constraints or questions =
```

**Decision.** Review the answers and draft the [placement plan](pilot-placements.md).
Resolve unknown ownership, evidence handling and boundaries before live
tests. Exclude domain controllers, privileged identities, critical servers,
live cloud secrets and customer data from this first pilot. A lab result
remains lab evidence until the intended production path is verified.

## 14.1B · readiness assessment

Complete this with the responsible teams. Mark each item **pass**, **fail**
or **unknown**. Resolve a failed or unknown item before placing files on
user endpoints. Record a private evidence reference and verification date
for each pass. Use staging for disruptive exercises.

| ID | Check | Evidence for a pass |
|---|---|---|
| R1 | Authority | Approved scope, dates, exclusions, owners, stop contact and rollback window |
| R2 | Privacy and access | Approved fields, retention, least privilege, encryption and access review. Exclude tests that collect credentials. |
| R3 | Platform | [Doctor](doctor.md) with failures resolved and warnings reviewed, healthy gateway, synchronized clocks and working DNS and TLS from each approved path |
| R4 | Capacity | Baseline of disk headroom, queue age, drop counters and agent health. Independent outage monitor and agreed limits. |
| R5 | Recovery | Recent recoverable off-host copy and matching key available separately. [Isolated restore](backup.md) demonstrated within agreed recovery time and data loss targets. |
| R6 | Alert delivery | Approved synthetic control from each path matched an incident. Each required recipient route confirmed receipt and a responder acknowledged it. Test fallback and receiver failure in staging. |
| R7 | Safety and cleanup | Lab placement, retirement and confirmation of removal succeeded. A pre-existing or changed test file survived. Team can pause the campaign and disable test sensors. |
| R8 | Baseline | Approved placement register, expected traffic, scanner window, planned controls, time limits and separate quiet control agreed |

Start R6 only after R1–R5 pass and recipients expect the test. Use a unique
[Web Bug](first-incident.md) in an approved test workspace. Follow its
reference once. Check [delivery](delivery.md) through actual receipt. Retire
the test token afterward. Rehearse R7 on a disposable host.

```text
Phase 14.1B | readiness | date and build =
R1= R2= R3= R4= R5= R6= R7= R8=
Paths verified / planned =
Restore time and snapshot age vs agreed targets =
Immediate deliveries received / expected, acknowledged, delays in seconds =
Warnings, gaps, owner roles and next review =
```

**Decision.** All eight checks must pass before 14.2. Record the decision
in the tracker. A prior upgrade backup alone does not demonstrate recovery.

## 14.2 · endpoints

**Days 3–9.** Start with one approved endpoint and its owner. Use the
[endpoint plan](pilot-placements.md#endpoints). Verify a positive control,
a quiet control, actual receipt and safe removal on a disposable placement.
Review the first report before expanding to the agreed cohort of 5–10.
Include a routine scan or backup window. Extend the observation period
if the relevant job has yet to run.

**Report** using the [wave report](pilot-tracker.md#wave-report) after
the first host and again after the cohort. Advance only when the
[scorecard](pilot-scorecard.md) passes and the owner confirms normal service.

## 14.3 · network shares and sensors

**Days 10–16.** Test one approved share and one isolated internal sensor
separately. Follow the [share plan](pilot-placements.md#shares-and-sensors).
Confirm the evidence actually answers the intended question. Reconcile
routine activity with authorized job logs.

**Report** each test separately using the wave report. Require the scorecard
and owner sign-off. A missing share access signal remains a gap even when
a document callback succeeds.

## 14.4 · AI clients

**Days 17–23.** Start with the most widely used approved client. Run the
[AI comparison](pilot-placements.md#ai-clients) for each approved version.
Use isolated profiles and synthetic documents. Keep production accounts
and model-selected actions out of scope unless separately approved.

**Report** a wave report and one AI comparison per version. Require
repeatable evidence for each claimed signal. Keep blocked and untested
clients visible when assessing coverage.

## 14.5 · close or expand

**Days 24–30.** Reconcile every placement, incident, delivery and exception.
Repeat the controls after fixes. Review the [final scorecard](pilot-scorecard.md)
and submit the [closeout report](pilot-tracker.md#closeout-report).
Choose a limited next cohort, extend observation, or retire the pilot.
Record owner approval and the next review date for anything retained.

The dates are planning estimates. An elapsed week never authorizes expansion.
If a whole wave is outside the approved scope, record the owner's decision
and report it as untested. Do not claim coverage for it.

## Stop and recover

Stop new placements on a missed control, unexplained drops, growing backlog,
service degradation, unexpected sensitive data or unauthorized exposure.
Notify the stop contact. Handle suspicious activity through the incident
process and preserve evidence before cleanup. Avoid broad suppressions.

Pause affected tokens. Disable test sensors separately. When authorized,
[retire the campaign](coverage.md#first-campaign) and confirm host results.
Track offline agents and preserved files until owners resolve them.
Remove manual copies and disposable profiles separately. Record the cause,
fix and repeat test. Resume only after owner approval.
