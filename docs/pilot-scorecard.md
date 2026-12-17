# Pilot scorecard

Agree on these proposed targets with the pilot owner before testing.
Use one [wave report](pilot-tracker.md#wave-report) per cohort. Maintain
the cumulative totals from distinct tests. Record retries as new attempts
and keep the original failures visible.

## Count consistently

Before each action, assign a test alias, a time window, the expected
event and one expected delivery per required route. If one action should
produce several stages, score each expected stage separately. Match each
one to its own evidence. Exclude unrelated events and duplicates from
success counts. Track negative controls separately.

Use synchronized UTC clocks. Measure from controlled action to receiver
receipt. Measure responder acknowledgement independently. A **sent**
status only confirms channel acceptance. Keep digests on their own agreed
schedule. Never drop a missing receipt from the expected count.

| Measure | Calculation and suggested gate |
|---|---|
| Detection | Matched positive controls divided by executed positive controls. Require 100%. |
| Delivery | Confirmed receipts divided by expected deliveries. Require 100%, including due digests. |
| Response | Acknowledged deliveries divided by expected deliveries. Require 100% within the agreed deadline. |
| Speed | At least 95% of expected immediate deliveries arrive in under 60 seconds. Report sample size, p95 and maximum. |
| Coverage | Verified zones divided by approved zones. Verify each intended path before claiming coverage. List every untested zone and client. |
| Noise | Record unexpected events, investigated events and open cases. Investigate all and resolve unexplained activity before expansion. |
| Reliability | Zero unexplained losses or drops, growing backlogs or business disruption. Compare with pre-wave counters. |
| Cleanup | Confirm every removal due, account for manual copies and compare unchanged files. Require owner disposition for exceptions. |
| Recovery | Confirm restore within local targets, fallback route tested and removal rehearsal passed. Repeat after material changes. |

A zero denominator gives **untested**. A future digest is **pending**.
An approved exclusion is **out of scope**. None earns a pass.
An expected control blocked before execution remains unverified.
Track it separately and resolve the gap before relying on that path.

## Calculate delivery time

Sort immediate receipt delays in ascending order. Use the value at
position `ceil(0.95 × sample size)`, starting at one. Report missing
receipts separately. With fewer than 20 observations, this percentile
equals the maximum. Pool individual delays across waves to calculate
an overall percentile. Averaging wave percentiles gives a misleading result.

For example, one test across two routes and a second test across one
route yield three expected deliveries. If the delays are 12, 18 and
64 seconds, receipt is 3/3 and speed is 2/3. The p95 is 64 seconds.
**Hold** and investigate the slow route even if everyone acknowledged.

## Decide

- **Stop** takes precedence for any [stop condition](pilot.md#stop-and-recover).
  Escalate, preserve evidence and contain the issue.
- **Hold** if any required check is unknown, pending, below target or
  missing supporting evidence. Assign an owner and a retest date.
- **Ready** requires evidence for every in-scope gate, completed baseline
  observation, owner acceptance and documented resolution of prior failures.
  A passing retest can close a finding. Keep both the original result and
  the retest score. Record the approved window used for the decision.

A successful wave supports only the tested clients and paths. At closeout
choose an approved limited expansion, more observation, or retirement.
