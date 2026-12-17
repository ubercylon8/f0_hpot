# Pilot tracker and reports

Start with the [scope interview](pilot.md). Keep the working copy private.
Use the same pilot alias across reports and a new report number for each
update. A correction should identify the earlier report it replaces.
Use **unknown** for missing facts and **untested** for actions never run.

## Progress register

| Step | Evidence needed | Initial status |
|---|---|---|
| 14.1A | Scope, approval status and constraints | Awaiting interview |
| 14.1B | Eight readiness results and recovery evidence | Pending |
| 14.2a | One endpoint and cleanup | Pending |
| 14.2b | Approved cohort and scheduled activity | Pending |
| 14.3 | Share and isolated sensor, scored separately | Pending |
| 14.4 | [Client comparison](pilot-placements.md#ai-clients) per version | Pending |
| 14.5 | Cumulative results, residual risk and owner decision | Pending |

After each report, keep a dated decision entry and update the current
step. Keep real identifiers, evidence and contacts in your approved
internal systems. Share only the sanitized report.

## Wave report

Copy the relevant section. Send incident counts for the current window
only. Specify any overlap with earlier reports. Use durations in seconds.

```text
Phase 14.__ | pilot alias __ | report number __ | UTC window __
Build, client versions and placement aliases =
Approved scope, exclusions and changes since last report =
Zones verified / planned =
Positive controls matched / executed / planned =
Quiet controls quiet / run, observation minutes =
Immediate receipts / expected, individual delays in seconds =
Digest receipts / expected, pending and overdue =
Acknowledged on time / expected, deadline =
Unexpected events / investigated / still unresolved =
Scanner, backup and preview observations =
Drops delta, backlog trend, agent health and business impact =
Cleanup confirmed / due, preserved files, outstanding manual copies =
Blocked or untested actions, failures and corrective action =
Owner decision, next review and questions =
```

For 14.4, append the AI comparison. For a failed control, include the
expected result, observed result and what changed on retry. Do not wait
for a scheduled report if a stop condition occurs.

## Stop report

Contact the local incident or change lead first. This report helps
coordinate follow-up after the immediate response.

```text
STOP | wave and alias | time =
Expected vs observed =
Impact and affected scope =
Actions halted, containment and evidence preserved =
Owner role notified, outstanding risks and next safe review =
```

## Decision log

Use this response format after each report. Keep earlier entries. Where
the evidence is incomplete, ask for the smallest missing observation.

```text
Report number and date =
Decision = Ready / Hold / Stop
Evidence accepted and scorecard calculations =
Unverified items and open findings =
One next action, responsible role and due date =
Approval still needed =
Next report to submit =
```

## Closeout report

```text
14.5 | pilot alias | dates and builds =
Verified zones / approved zones, excluded or untested scope =
Cumulative controls, receipts, acknowledgements, speed and max =
Unexpected activity, investigation outcomes and operational impact =
Recovery and cleanup results =
Retained placements, owner roles and next review dates =
Open gaps, retest results and roadmap priorities =
Requested decision = expand one cohort / extend / retire
Owner approval status =
```

Use the [scorecard](pilot-scorecard.md) to review the decision. Record
any new product gap with a reproducible synthetic case and a proposed
acceptance test. Keep operational evidence private.
