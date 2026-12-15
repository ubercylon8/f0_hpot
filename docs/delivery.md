# Delivery and retries

## Delivery path

The API queues a delivery for each matching enabled channel. A worker retries failures until delivery succeeds or expires.

```mermaid
flowchart TD
  Route --> Queue --> Worker --> Destination
  Worker -->|Retry due| Queue
```

## Queue and retry behavior

Ingest writes the incident, the [throttle decision](throttle.md), an `alerts` row
and one `alert_deliveries` row per channel in one SQLite transaction, then
wakes the worker. A crash at any point either keeps all of it or none of
it, so an incident is never recorded without the alert it should have
raised (`apps/api/src/alerts/pipeline.ts`, `outbox.ts`).

The worker (`apps/api/src/alerts/worker.ts`) runs inside the API process.
It wakes on every new alert and every 2 s, and per channel sends one
delivery at a time, oldest first; channels run concurrently. A send that
has not settled after 15 s counts as failed (the webhook, Elasticsearch
and Loki senders give up after 10 s, the email sender after 12 s).

**Redirects are not followed.** The webhook, Elasticsearch and Loki
senders treat a `3xx` answer as a failed delivery (`refused redirect`), so
an alert, its signature or a channel credential never goes to an address
the operator did not configure. Point a channel at the address that
answers directly. They read at most 64 KiB of a receiver's reply.

| After failed attempt | Next attempt in |
|---|---|
| 1 | 5 s |
| 2 | 30 s |
| 3 | 2 min |
| 4 | 10 min |
| 5 | 30 min |
| 6 and later | 60 min |

Each delay is jittered ±20 % (`backoff.ts`). No status code makes a
delivery fail for good; only age does. A delivery still undelivered
`F0_ALERT_MAX_AGE_HOURS` (default 24) after it was created becomes `dead`
and raises `alerts_expired`.

- **Endpoint down** — a network error, timeout, 5xx, 408 or 429. The
  failed delivery stays at the head of the channel's queue and the
  deliveries behind it wait, so a dead endpoint gets one probe per retry
  step, not one per queued alert.
- **Delivery rejected** — any other 4xx (a mapping conflict, wrong
  credentials). That delivery retries on its own schedule and the queue
  moves on behind it.
- **Cannot render** — the sender could not build its message from the
  stored alert (the endpoint was never contacted). Treated like a rejected
  delivery: it retries on its own and the queue moves on.
- **Manual retry** — `POST /api/v1/alert-deliveries/:id/retry` (the console's
  "retry now") makes a `pending` or `dead` delivery due now, with at least
  an hour to succeed. It never shortens a delivery's life: a `pending`
  delivery with more than an hour left keeps its expiry.
- **Restart** — at startup a delivery left `sending` (the API stopped
  mid-send) goes back to `pending` and is sent again. The receiver may
  therefore get the same alert twice.

**Receivers should dedupe on `alertId`.** Delivery is at least once: the
same alert can arrive twice after a crash or a timeout whose request did
in fact land, and it always carries the same `alertId`.

A delivery is `pending`, `sending`, `sent`, `dead`, `cancelled` (its channel
was disabled) or `summarized` (covered by a [backlog summary](health.md)). A
daily sweep removes `sent` deliveries after 7 days and the other terminal
states after 30, then any alert left with no delivery.
`GET /api/v1/alert-channels/:id/deliveries` lists a channel's recent
deliveries, newest first.
