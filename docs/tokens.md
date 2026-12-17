# Manage tokens

Choose **New token**, select a [token type](TOKEN-TYPES.md) and configure it. After creation, copy or download the artifact.

Search or filter the table to find an existing token. Open its row to review incidents, upload a custom image or pause, resume, revoke or delete the token.

## AI packs and campaigns

Use **AI packs and investigations** for manual placement. Keep the generated tag to investigate related activity and export a timeline. Retire each artifact when testing ends.

For approved agents, use [Campaigns](coverage.md#first-campaign) to preview files and set an expiry. Editing a review date or a tag does not change the schedule. Review [client evidence](client-evidence.md) per placement.

## Organize tokens

Each token can carry **tags** (up to 16, each up to 32 of the letters
a–z, digits, `.`, `_` and `-`, starting with a letter or digit; folded to
lower case, kept sorted and without repeats), an **owner** (who answers for it, up to 120
characters), a **placement** (where and how it was planted, up to 500)
and a **review date**.

Set them in the create dialog or on the drawer's
**Organisation** card (`tokens:write`; other roles see the card read-only).
Placement and owner are for you: they are never written into a token's
files or its alerts, but every role that can read tokens sees them, the
MCP server's `list_tokens` included.

A review date only alerts: when
it passes on an active token, the channels that take system alerts get
one `token_review_due` alert (again only if you set a new date and it
passes too), the row shows "review due", and the token keeps detecting
and alerting as before; it is never paused or revoked for it.

The
filters above the table (type, status, tags, where every tag listed must
match, owner, a search over id, memo, owner and placement (and an
ad_account's account name), and a **review
due** switch) run on the server and stay in the address, so a filtered
view can be bookmarked.

The table shows 100 rows at a time, with
**load more** and "showing n of total". Select rows to **add tags…** or
**remove tags…** on up to 1000 tokens at once; a change that would leave
any token with more than 16 tags is refused whole, naming up to 20 of
them.

A tag change that adds or removes a tag a live suppression or an
enabled channel's tag filter names is announced to every channel that
takes system alerts (`token_tags_changed`).
Hit counts include suppressed incidents.

![The tokens table: types, memos, hit counts and status](img/console-tokens.png)
