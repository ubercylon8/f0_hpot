# Throttle and digests

Throttling applies to **throttled** channels (the default) and is kept in
the database per `(token, source IP)`, so it survives a restart
(`apps/api/src/alerts/throttle.ts`).

1. The first hit for a pair alerts and opens a 60 s window. Up to
   `F0_MAX_ALERTS_PER_MINUTE` (default 1) hits alert in that window.
2. Further hits in the window are recorded as incidents but do not alert;
   they are counted.
3. When a window closes with counted hits, one `digest` alert reports them
   (count, first and last time, the latest incident, the highest
   severity, `critical` included), and the next window opens at the next length:
   **60 s → 5 min → 15 min → 60 min**, then 60 min repeating. In these
   later windows every hit is counted for the digest.
4. A window also closes once its pair has been quiet for 5 minutes, so the
   last digest follows the end of the activity by minutes.
5. A window that closes with nothing counted ends the run; the next hit
   starts over.
6. A hit more severe than anything the pair has alerted on in the current
   run alerts at once, whatever the window: a `critical` hit after `high`
   ones is sent, never only counted.

A persistent source therefore produces one alert, then digests at about
+1, +6, +21 and +81 minutes, then hourly, and a last one about five
minutes after it stops. The counts in the alert and the digests add up to
the incidents recorded. An incident that did not alert is marked
`throttled` and the console says it was counted in a digest.

**Per-token ceiling.** `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` (default 10)
caps immediate alerts for one token across all its sources. Hits beyond
it are counted on one token-level row and reported by one digest that
names the number of distinct sources and the top five. This bounds both
the alert rate and the table when a DNS token is hit from spoofed
addresses.

Severity escalation still applies above the ceiling. The
token-level digest ranks its top five sources by their most severe
counted hit first, then by count, so one counted `critical` is named
before hundreds of probes from a few loud sources; past 200 tracked
sources a more severe hit takes the place of the least severe one.

**Hits that alert whatever the throttle holds.**

- A breadcrumb's password proved on a token alerts the first time in an
  hour (see [`breadcrumb`](payload.md)).
- A cloud decoy's `key_used` (`aws_keys`, `azure_config`) alerts once per
  source per hour, for at most `KEY_USED_FORCED_PER_HOUR` (10) a token in
  an hour, counted by when the uses were received
  (`apps/api/src/alerts/pipeline.ts`, `keyUsedForced`). An IPv6 source
  counts by its /64 here, and an event that stated no address is one
  source.

  A repeated use from one source in the hour, and any use past
  the 10, is throttled like any other hit and reported in a digest.
  Whoever holds the token's ingest secret (see
  [`docs/SECURITY-OVERVIEW.md`](limits.md)) can
  post forged uses and spend the 10, so that a real use after them is
  reported in a `critical` digest, up to an hour later; its incident is
  recorded `critical` at once.

**A suppressed incident never reaches the throttle.** An incident that an
active suppression covers ([Sources](sources.md)) is recorded,
grouped and listed with the suppression's reason, but the throttle never
sees it: no throttle row is read or written, no window counts it, no
digest reports it, and no channel, throttled or every-incident, is sent
anything for it.

A flood from a suppressed scanner therefore spends none of
a token's per-token ceiling, and the first hit from another source on the
same token alerts as usual. A `critical` incident is never suppressed
(`AGENTS.md`, invariant 18).
