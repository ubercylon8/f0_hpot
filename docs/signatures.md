# Webhook signatures

A webhook channel with a secret and `signing: "hmac"` sends, with every
attempt,

```text
x-f0-signature-256: t=<unix seconds>,v1=<HMAC-SHA256 in lowercase hex>
```

where the MAC is computed with the channel's secret over the ASCII text
`<t>.` followed by the request body exactly as sent. Each attempt, retries
included, is signed afresh with its own `t`. The secret itself is never
sent.

A receiver verifies it in four steps:

1. Read the body as raw bytes, before any JSON parsing: re-serialising
   parsed JSON changes the bytes and the MAC no longer matches.
2. Parse the header; refuse a request without one, or with any other form.
3. Refuse a `t` more than five minutes from your own clock, so a captured
   request cannot be replayed later.
4. Compute the MAC over `<t>.` and the raw body, and compare it with `v1`
   in constant time, never with `==` on strings.

In Node:

```js
import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const TOLERANCE_SECONDS = 300;

// header: the x-f0-signature-256 request header; rawBody: the body as
// received (a Buffer); secret: the channel's secret.
export function verifyF0Signature(header, rawBody, secret) {
  if (typeof secret !== "string" || secret === "") return false;
  const match = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(typeof header === "string" ? header : "");
  if (match === null) return false;
  const [, t, v1] = match;
  if (Math.abs(Date.now() / 1000 - Number(t)) > TOLERANCE_SECONDS) return false;
  const expected = createHmac("sha256", secret).update(`${t}.`).update(rawBody).digest();
  const given = Buffer.from(v1, "hex");
  // timingSafeEqual throws on buffers of different lengths.
  return given.length === expected.length && timingSafeEqual(given, expected);
}

// The body is read before it can be verified, so cap it: otherwise anyone
// who can reach the receiver can make it buffer an endless request. An
// alert is far smaller (the API takes an incident of at most 128 KiB).
const MAX_BODY_BYTES = 1024 * 1024;

createServer((req, res) => {
  const chunks = [];
  let size = 0;
  req.on("data", (chunk) => {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      if (!res.headersSent) res.writeHead(413, { connection: "close" }).end(() => req.destroy());
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (size > MAX_BODY_BYTES) return;
    const rawBody = Buffer.concat(chunks);
    if (!verifyF0Signature(req.headers["x-f0-signature-256"], rawBody, process.env.WEBHOOK_SECRET)) {
      res.writeHead(401).end();
      return;
    }
    let alert;
    try {
      alert = JSON.parse(rawBody.toString("utf8"));
    } catch {
      res.writeHead(400).end(); // signed, but not JSON
      return;
    }
    // Delivery is at least once: dedupe on alert.alertId.
    res.writeHead(204).end();
  });
}).listen(8080);
```

A missing secret, a malformed header, a `v1` of the wrong length or a
stale `t` returns `false`; nothing in `verifyF0Signature` throws for any
header a sender can send.

## Moving a webhook to HMAC

A webhook created before HMAC signing existed keeps sending its secret in
`x-f0-signature` until you switch it; the Channels page labels it "Legacy
secret header". To switch without losing an alert:

1. Change the receiver to accept either: verify `x-f0-signature-256` as
   above when it is present, and otherwise compare `x-f0-signature` with
   the secret in constant time. Deploy it.
2. On the Channels page choose **Switch to HMAC** on the channel (or send
   `PATCH /api/v1/alert-channels/<id>` with
   `{"config":{"signing":"hmac"}}`; nothing else in the channel changes).
   Every attempt from then on, retries of alerts already queued included,
   is signed and no longer carries the secret.
3. Press **test** on the channel and check that the receiver accepted it.
4. Replace the secret. Until now the channel sent it in the clear, in a
   header, with every delivery, so it may sit in the receiver's or a
   proxy's logs. In this order, so that no alert is refused:
   1. Give the receiver a new secret and have it accept a signature made
      with either the old or the new one.
   2. Edit the channel on the Channels page and type the new secret.
      Every attempt from then on is signed with it, retries included.
   3. Press **test** again and check that the receiver accepted it.
5. Remove from the receiver the legacy check and the old secret.

An alert the receiver refuses during the switch is not lost: the delivery
fails and is retried on the schedule above. Switching back needs the
secret again, because legacy signing sends it on the wire: send the
channel's config with the secret typed in,
`{"config":{"url":"<the url>","secret":"<the secret>","signing":"legacy"}}`.
`{"config":{"signing":"legacy"}}` alone answers `400 secret_required`.
