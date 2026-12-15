# Outbound requests

The API sends requests to addresses an operator chose: alert channels and
website clones. It sends none to a cloud provider: a cloud decoy's key is
checked by its shape alone, and the cloud posts its events to the gateway
([Cloud decoys](cloud-trust.md)).

- **Alert channels.** Webhook, Elasticsearch and Loki senders do not follow
  redirects (a `3xx` is a failed delivery), give up after 10 seconds, and
  read at most 64 KiB of a reply. A delivery's last error is shown on the
  channel and incident pages to anyone with `read`.

  An Elasticsearch or
  Loki reply, or an SMTP server's reply quoted in an email failure, has the
  parts of the channel URL and every form of the credential the sender
  sent or holds replaced by `[redacted]`: an Elasticsearch channel's Basic
  value and password; an email channel's password, its base64 (AUTH
  LOGIN), the base64 of `\0user\0password` (AUTH PLAIN) and the base64 of
  the user name.

  The user name itself is not hidden. The reply is withheld
  instead when a cut echo of a credential remains (also one quoted a few
  characters a line across an SMTP reply's lines), or when the password is
  shorter than four characters, too short to replace without shredding
  ordinary words.

  A webhook's failure never quotes the reply, so its
  secret and signature cannot reach it; a syslog channel gets no reply. The `channel_failing` alert
  carries only a reason class (`HTTP 503`, `timeout`, `connection
  refused`, `TLS error`, `refused redirect`, `other`), never the receiver's
  text. Channel URLs are at most 2 048 characters on create and update.

  An email session reads at most 32 KiB from the SMTP server and lasts at
  most 12 seconds, the channel test included (`apps/api/src/alerts/smtp-socket.ts`).
  It signs in with PLAIN, LOGIN or CRAM-MD5; a server offering only
  XOAUTH2 is a failed delivery.

  Before STARTTLS a fault in the SMTP
  client's handling of an answer also ends as a failed delivery; after it,
  the server has passed certificate checks, the byte count is checked
  every 20 ms, and a flood of reply lines can hold the API for about ten
  seconds on a fast processor, longer on a slow one, before the session
  is cut.
- **What is sent in cleartext.** The API encrypts a delivery only when the
  channel's own settings do. Email is sent over SMTP with STARTTLS when
  the server offers it and in cleartext when it does not: there is no
  setting that requires TLS, so someone on the path who removes the offer
  reads the alert and the SMTP password.

  Syslog is sent over UDP, always
  in cleartext. A webhook, Elasticsearch or Loki channel whose URL begins
  `http://` sends the alert, its basic-auth password and, for a legacy
  webhook, the secret in cleartext. Use `https://` URLs, and keep email
  and syslog receivers on a network you trust.
- **Webhook signatures.** A webhook channel with a secret signs each
  attempt with `x-f0-signature-256: t=<unix seconds>,v1=<hex
  HMAC-SHA256(secret, "<t>." + body)>` and does not send the secret. New
  webhooks use it. Webhooks created before this release keep sending the
  secret itself in `x-f0-signature` until an operator switches them; the
  console says which a channel uses. The receiver recipe is in
  [`docs/ALERTING.md`](signatures.md).
- **Website clone** (`tokens:write`) refuses a URL whose host resolves to a
  loopback, private, link-local (the cloud metadata address included),
  carrier-grade NAT, benchmarking, IETF protocol-assignment, multicast or
  reserved IPv4 address, an IPv6 link-local, site-local, unique-local or
  multicast address, or an IPv6 address that embeds a blocked IPv4 one
  (IPv4-mapped, -compatible and -translated forms, the NAT64 well-known
  and local-use prefixes, 6to4).

  It connects to the address it checked,
  follows at most 5 redirects, never from `https:` to `http:`, and checks
  each hop. Target URLs are at most 2 048
  characters. `F0_CLONE_ALLOW_PRIVATE=1` lifts the address check, for labs.
