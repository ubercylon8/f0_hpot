# Channel health

A channel is never disabled by the code: `enabled` is the operator's
switch alone. Health is tracked beside it
(`apps/api/src/alerts/health.ts`):

- `failureCount` counts consecutive failed attempts and is reset by any
  success.
- At 3 the channel is **failing**: the console shows it, every other
  channel is told (`channel_failing`), and alerts keep queueing for it.
- The next successful delivery clears it and the others are told
  (`channel_recovered`).
- Disabling a channel cancels its pending deliveries; enabling it clears
  its failing state and last error.

`GET /api/v1/alert-channels` returns each channel's `health`:
`{state, failingSince, lastSuccessAt, lastError, lastErrorClass, queued,
nextAttemptAt}`. `lastErrorClass` is the kind of the last failure, in the
API's own words: `HTTP <status>`, `timeout`, `connection refused`,
`TLS error`, `refused redirect` or `other`; `null` when no failure is
recorded. The console shows it as a badge beside the last error.

A channel whose stored secret cannot be opened (the API runs with a
different master key than the one the secret was sealed with, or the
stored value is damaged) carries `storedSecretError` in the same answer
and cannot send. The console marks it **stored secret unreadable** and
turns editing off, so nothing overwrites what is stored.

Start the API
with the right master key; if it already has it, delete the channel and
add it again, entering the secret anew.

`lastError` is for the console only: anyone with read access sees it on
the channel and incident pages. It never goes into an alert. An
Elasticsearch or Loki reply quoted in it, or an SMTP server's reply quoted
in an email failure, has the parts of the channel URL removed, and every
form of the credential the sender sent or holds (an Elasticsearch
channel's Basic value and password; an email channel's password, the
base64 forms AUTH LOGIN and AUTH PLAIN send, and the base64 of the user
name) replaced by `[redacted]`; the user name itself stays.

It is replaced
by `reply withheld` when that cannot be done safely, and always when the
password is shorter than four characters. A webhook's failure quotes no
reply. A sender that fails in a way it does not expect (a fault rather
than a refusal from the receiver) is stored as a fixed text,
`<kind> sender failed unexpectedly (<error class>)`, never the error's own
message; the API's log gets the same text and the stack frames.

The `channel_failing` alert carries only a reason class instead:
`HTTP <status>`, `timeout`, `connection refused`, `TLS error`,
`refused redirect` or `other`. A receiver's reply can hold anything,
including a fragment of what it was sent, and the other channels may be
read by more people than the console.

Channels that the circuit breaker in earlier versions turned off (disabled
with five or more failures) are flagged once on upgrade
(`legacyBreakerDisabled`), stay disabled, and are listed under "needs
attention" until someone enables them.

## Recovery without a storm

When a failing **throttled** channel delivers again and more than 20
incident or digest alerts are queued for it, it gets one `backlog_summary`
instead: counts by severity, the time range, the top five tokens by
number of queued alerts, and "See Alert deliveries in the console."

The
queued deliveries are held back until the summary is delivered and then
marked `summarized`; if the summary itself expires they are released and
drain normally. With 20 or fewer queued, and always for an every-incident
channel, the backlog drains in order at no more than 5 a second.
