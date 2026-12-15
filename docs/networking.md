# TLS, mail and DNS

## Service boundaries

Route console traffic through the TLS proxy. Token traffic goes to the gateway. Keep the API and SQLite private.

```mermaid
flowchart TD
  Browser --> Caddy[Console and Caddy] --> API
  Public[Public token traffic] --> Gateway --> API
```

## TLS: shipped, not something you add

The production compose (`deploy/docker-compose.yml`) already runs Caddy
with ACME for the console — you do not need to put your own reverse proxy
in front of it. The compose file states the reasoning directly: *"No :80
publish — the gateway owns public :80 for token reach-backs (source IPs
must arrive unproxied); the console cert uses the TLS-ALPN-01 challenge,
which needs only :443."* The installer renders Caddy's config for you
(`deploy/Caddyfile`, from `deploy/Caddyfile.template`) based on your
console-exposure and token-TLS answers; don't hand-edit it, re-run the
installer instead.

Choose **acme** for automatic HTTPS on the token domain. Provide a contact
email even with a private console. Delegate the token zone and allow inbound
TCP 443 for issuance and renewal. Use a separate name for a public console.
Caddy uses TLS-ALPN-01 and forwards HTTPS requests to the gateway. Port 80
continues to serve existing HTTP links directly. For HTTPS on subdomains,
choose **import** with a certificate covering the base name and its wildcard.

To migrate a manually configured token site, select **acme** on the first
installer rerun or set `"tlsMode": "acme"` and `acmeEmail` in your answers.
The installer regenerates the Caddyfile. The interactive prompt remembers
the saved mode on later runs. New files use HTTPS. Create replacement tokens
for previously stored files that need updated links.

If you skip Docker Compose entirely (bare metal, below), there's no Caddy
container — put a reverse proxy (Caddy/Nginx) in front of the API/console
yourself for TLS.

## Bare metal

Same as local, but run services under systemd with the standard ports,
`F0_TOKEN_DOMAINS` set to your domain, and your own reverse proxy + TLS in
front of the console/API (see above — this path doesn't get Caddy for
free).

## Mail-server coexistence

Internet SMTP senders always deliver to port 25, no matter what the MX
record says (RFC 5321) — so a host that will actually receive real
`email` token triggers from the Internet needs port 25 free. The
installer defaults the gateway's SMTP ingest port to `2525` precisely
because a VPS often already runs a mail stack (Postfix, Mail-in-a-Box,
etc.) bound to `:25`, and colliding with it would break both.

If you want
`email` tokens to fire from real Internet mail, you have two options:
stop/move the existing MTA and answer `25` at the installer's SMTP-port
prompt (`F0_SMTP_PORT`, also the `docker-compose.yml` port mapping), or
accept that at the default `2525` the address only works for senders you
point at that port directly (manual testing, not real inbound mail).

## DNS: delegation, not a record in your existing zone

The token domain must be **delegated** to the gateway by an `NS` record —
adding the token domain as a plain record inside your existing DNS zone
does not work, because the gateway needs to be *authoritative* for every
name under it (it answers arbitrary token-id subdomains it has never seen
before). Concretely:

```
NS <token-domain>     → ns1.<token-domain>      # the delegation itself
A  ns1.<token-domain> → <gateway-ip>             # glue: the NS needs an address
```

NS values must be hostnames, not IPs (some DNS panels reject an IP there
with "Invalid value"). No wildcard `A` record is needed or wanted — the
gateway's own DNS server answers every name under the delegated zone, so
adding one at the parent would just be occluded by the delegation anyway.

Once the zone is delegated, any other record you might add at or below
that name in the *parent* zone (wildcard `A`, `MX`) is invisible to
resolvers — the parent answers with a referral, not the record, and the
child (gateway) answers instead.
