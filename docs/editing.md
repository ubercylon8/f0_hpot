# Edit channel secrets

`GET /api/v1/alert-channels` never returns real secret values — any config
key whose name matches `pass|secret|token|key` (case-insensitive) comes
back masked as `•••` (`SECRET_MASK` in `apps/api/src/routes/alerts.ts`).
With a master key, those fields and the channel's `url` are stored
encrypted. The `url` is returned whole only to a role with
`channels:write` (operator, admin).

A viewer or analyst gets its scheme,
host and port followed by `/…` (`https://hooks.example.com/…`): for an
incoming webhook the path is the credential, and whoever holds it can post
to the receiver. Two channels on one host then differ, for those roles, by
label only.

Because of that, `PATCH /api/v1/alert-channels/:id` treats a secret field
in the submitted config as **unchanged** if it is omitted, empty, or still
the mask string — only a genuinely new, non-empty value overwrites what's
stored. This is deliberate: an edit form that shows the mask (or a UI that
only sends the fields the user touched) must not be able to overwrite a
real secret with an empty string just because the user didn't retype it.

**A kept secret stays with its destination.** An edit that keeps a stored
secret (omitted, empty or the mask) may not change where the channel
sends:

| Kind | What counts as the destination |
|---|---|
| `webhook`, `elasticsearch`, `loki` | The `url`'s scheme, host, port and path. A different spelling of the same URL (upper-case host, default port written out) and a changed query string are not a change |
| `email` | `smtp_host` and `smtp_port` |
| `syslog` | Holds no secret: host and port change freely |

Nor may it switch a webhook's `signing` from `hmac` to `legacy`, which
sends the secret itself in a header. In both cases the API answers
`400 {"error":"secret_required", …}` and changes nothing; send the secret
again in the same request and it is accepted. Without this rule, anyone
with `channels:write` could point a channel at a server of their own, press
**test**, and read a secret the API never shows.

In the console the edit
form says so under the secret field. Changing the label, the filter, the
throttle mode or `enabled`, or switching to HMAC, never needs the secret.
The audit row of an edit (`channel.update`) lists the config fields that
changed, by name only, and `destinationChanged`.

The other consequence: there is no way to set a secret field to *empty* through
this endpoint — "blank" always means "leave it alone." If you genuinely
need to clear a stored secret, delete the channel and recreate it.
Changing a channel's `kind` isn't supported either, for the same
config-shape reason: a different kind is a different config schema, so
that's a delete-and-recreate too, not an edit.
