# Operations

Run these commands from the repository root. For a first interactive setup, see [Install](INSTALL.md).

## Unattended install

Copy [answers.example.json](https://github.com/ubercylon8/f0_hpot/blob/master/deploy/answers.example.json) outside the checkout and
edit it for the host. Run from the repository root with Node 20 or newer.

```sh
node deploy/install.mjs --answers /path/to/answers.json --dry-run
node deploy/install.mjs install --answers /path/to/answers.json
```

Both commands validate one JSON object and require Docker daemon access,
Compose, Git, OpenSSL, curl and dig. Install Go and make for binary builds.
The installer reports missing prerequisites without prompting, installing
packages or invoking sudo. The dry run **writes** the private environment
file, Caddyfile and any imported certificate files.

It skips DNS checks,
downloads, binary builds and launch. A repeated run keeps existing secrets.

| Field | Value |
|---|---|
| `ip` | Gateway IPv4 address, for example `203.0.113.10` |
| `tokenDomain` | Delegated domain, for example `tokens.example.com` |
| `consoleMode` | `private` for loopback or `public` for HTTPS |
| `consoleDomain` | Console DNS name, required for a public console |
| `acmeEmail` | Certificate contact email, required for a public console or token TLS mode `acme` |
| `mailDomain` | Email-token domain, defaults to `tokenDomain` |
| `tlsMode` | `http` (default), `acme` for automatic HTTPS on the exact token domain, or `import` for wildcard TLS |
| `certPath` | Existing wildcard certificate chain file, required for import |
| `keyPath` | Existing private key file, required for import |
| `smtpPort` | Integer from 1 to 65535, default 2525 |
| `geoip` | Boolean, default true |
| `buildBinaries` | Boolean, default false |
| `dnsWaitSeconds` | Integer from 0 to 3600, default 0. Check immediately and wait up to this long, polling every 30 seconds |
| `oidc` | Optional [single sign-on](SSO.md) object described below |
| `achillesUrl` | Optional HTTPS origin for the f0_csv sidebar link |

Use absolute file paths. Relative paths start at the directory where you
run the command. The optional `oidc` object requires `issuer`, `clientId`,
`clientSecretFile` (a host file containing a single line) and `roleMap`
(for example `admin=manage,viewer=read`). Optional strings are `roleClaim`
(default `roles`), `providerName` (default `your organization`), `scopes`
(default `openid profile email`) and `tokenAuthMethod` (default `basic`,
or `post`).

The installer copies the trimmed secret into `deploy/.env`.
Protect both files. To rotate it, remove the `F0_OIDC_CLIENT_SECRET` line
and rerun with the new file. Omitting the object keeps existing settings.

Register the redirect URI printed by the installer. For a private console
use `http://127.0.0.1:8080` through the tunnel so the browser returns to
the same origin. For a public console use `https://` and its DNS name.
Both append `/api/v1/auth/oidc/callback`.

| Exit | Meaning |
|---|---|
| 0 | Finished, including a successful dry run |
| 1 | Installation or prerequisite failed |
| 2 | Invalid arguments or answers. Correct every reported problem and rerun |
| 3 | Launched with DNS records still missing. Add the listed records and run doctor |

If the public console A record is missing, installation checks the API
container's health instead of contacting the console. Once the other
checks pass, it records the version, prints the finish card and exits
with code 3. Add the missing records, then run doctor.

## In this guide

- [Back up and restore](backup.md)
- [Upgrade the server](upgrade.md)
- [Check an installation](doctor.md)
