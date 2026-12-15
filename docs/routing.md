# Routing filters

Each channel has a `label` (required when creating one), an optional
`filter` and a `throttle` switch (`apps/api/src/alerts/routing.ts`):

- `filter` is `{ minSeverity?, tokenTypes?, tokenIds?, tags?, system? }`; an
  absent field matches everything. `minSeverity`, `tokenTypes`,
  `tokenIds` and `tags` combine with AND and apply to incident and digest alerts (a
  digest is matched on its token and its highest severity). `tags` (the
  console's "Token tags (any of)", at most 32, folded to lower case) lets an
  alert through when the token carries any one of them, as tagged at the
  time of the hit; a token with no tags never passes a non-empty `tags`, and
  an empty list matches everything.

  A digest is routed by the union of the
  token's tags at the hit that opened its window and when the digest is
  written, so a channel that received the first alert also receives its
  digest after a re-tag. System alerts carry no tags: `tags` never holds one
  back.

  Tags are for routing only: no alert payload carries a token's tags,
  owner or placement. `minSeverity`
  is a threshold, compared in the order `low` < `medium` < `high` <
  `critical`: a channel set to `high` (saved before `critical` existed or
  since) receives `critical` too, and one set to `critical` receives
  nothing lower.

  `system`
  (default true) is the only field that applies to system alerts, so a
  pager set to `minSeverity: high` still hears that a channel recovered.
  `tokenIds` is API-only.
- `throttle: true` — the channel follows the [throttle](throttle.md) and receives
  digests.
- `throttle: false` — **every incident**: the channel receives every
  matching incident and no digests. Use it for a SIEM or anything that
  correlates hits. The console's add dialog defaults to it for
  `elasticsearch`, `loki` and `syslog`; the API defaults to `true`.
