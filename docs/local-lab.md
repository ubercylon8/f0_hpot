# Local test installation

Use an isolated test machine. The API and gateway listen on all interfaces
and this example enables unauthenticated access. Keep the listeners off
shared networks. DNS and email tokens need extra steps noted below.

## Prerequisites

- Node.js ≥ 22 + pnpm (`npm i -g pnpm`)
- Go ≥ 1.26.5 (only for the agent; the version `agent/go.mod` declares)

## 1. Build

```sh
git clone https://github.com/ubercylon8/f0_hpot && cd f0_hpot
pnpm install
pnpm build            # builds api, gateway, web, mcp
(cd agent && go build -o /tmp/f0-deception-agent .)
```

## 2. Start the platform

Use distinct shells, or append `&`:

```sh
# Terminal 1 — API (console backend) on :18443
F0_OPEN_MODE=1 F0_API_PORT=18443 F0_DB_PATH=/tmp/f0-demo.db \
F0_ENROLLMENT_TOKEN=bootstrap-test-123 \
F0_GATEWAY_ORIGIN=http://localhost:18080 \
F0_TOKEN_DOMAINS=localhost,tokens.example.com \
pnpm --filter @f0/deception-api dev

# Terminal 2 — Gateway on :18080 (HTTP triggers) + :15353/udp (DNS)
F0_API_BASE_URL=http://127.0.0.1:18443 \
F0_HTTP_PORT=18080 F0_DNS_PORT=15353 \
F0_TOKEN_DOMAINS=localhost,tokens.example.com \
F0_GATEWAY_ORIGIN=http://localhost:18080 \
pnpm --filter @f0/deception-gateway dev

# Terminal 3 — Console (Vite dev server) on :5173
F0_API_PORT=18443 pnpm --filter @f0/deception-web dev
```

Then open <http://localhost:5173>.

> **Five things this block gets wrong if you trim it:**
>
> - **`F0_OPEN_MODE=1` is what lets this API start.** An API with no
>   `F0_ADMIN_TOKEN`, no `F0_INTERNAL_SECRET` and no access key refuses to
>   start unless that variable is set; with it, the console and API need no
>   sign-in and the API logs a warning at every start.

>   Use it only on a
>   machine nothing else can reach. Creating an access key, or setting
>   either variable, ends open mode; the first key created must be an
>   admin key.
>
> - **`F0_API_PORT` is not optional on the API.** Without it the server binds
>   its default `:8443`, and every other command here — the gateway's
>   `F0_API_BASE_URL`, the `$F0` exports below — points at `:18443` and finds
>   nothing listening.
> - **The console has to be the Vite dev server, not a static file server.**
>   `apps/web/index.html` loads `/src/main.tsx`, which no browser can execute;
>   serving the directory statically renders a blank page. Vite also proxies
>   `/api` to `F0_API_PORT`, so that variable has to match the API's port here
>   too — without the proxy the console loads but every request 404s.
> - **`F0_ENROLLMENT_TOKEN` has to be set before step 3.** It is the
>   credential `--enroll bootstrap-test-123` presents; unset, enrollment is
>   rejected.
> - **`localhost` must come first in `F0_TOKEN_DOMAINS`.** The API builds
>   every artifact URL from the first entry, so any other order produces
>   tokens pointing at a name you cannot reach from this machine.

## 3. Enroll an agent + deploy honeypots

```sh
export F0=http://localhost:18443
curl -s $F0/api/v1/agents   # empty until you enroll

# enroll (one-shot; saves identity to ~/.f0-deception/)
/tmp/f0-deception-agent --server $F0 --enroll bootstrap-test-123

# deploy sensors via the console (Agents tab → sensor editor),
# or via API. Leave token_id out: the API mints one honeypot token per
# sensor, memoed "<host> · <kind>", so there is no token to create first.
AID=$(curl -s $F0/api/v1/agents | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')

curl -s -X PUT $F0/api/v1/agents/$AID/sensors -H 'content-type: application/json' -d '{
  "sensorsVersion": 0,
  "sensors": [
    {"kind":"ssh","enabled":true,"config":{"port":12222}},
    {"kind":"http_login","enabled":true,"config":{"port":18081}},
    {"kind":"smb","enabled":true,"config":{"port":1445}},
    {"kind":"rdp","enabled":true,"config":{"port":13389}}
  ]}'

/tmp/f0-deception-agent    # run the agent (foreground)
```

On later saves, send the `sensorsVersion` returned by the previous save.
Omitting it gives `400 sensors_version_required`.

> Set `token_id` explicitly only when you want several sensors reporting
> against one shared token — create a `honeypot`-type token for that and
> paste its id. A supplied id must name an **active** token or the whole save
> is rejected, which is deliberate: a sensor pointed at a revoked or
> mistyped token would swallow every detection it makes.
>
> Honeypot sensors can be saved as soon as the agent is enrolled. A token
> deployment, a `planted_credential` sensor or a breadcrumb waits for the
> agent's first heartbeat, which carries its host-write record: before it
> the API answers `409 agent_too_old`.

## 4. Fire a test attack

```sh
# SSH honeypot
ssh -p 12222 admin@127.0.0.1          # any password → captured

# HTTP login honeypot
curl -s "http://127.0.0.1:18081/?user=admin&pass=hunter2"

# SMB: any scanner, or smbclient against 127.0.0.1:1445
smbclient -L //127.0.0.1 -p 1445 -U alice%x
# RDP: a standard client; FreeRDP's NLA logon is captured
xfreerdp3 /v:127.0.0.1:13389 /u:alice /p:x /cert:ignore +auth-only
```

Open the console → **Incidents** appear within seconds.

## Notes per token type (local mode)

| Token | Works locally? | Notes |
|---|---|---|
| http_login, ssh, smb honeypots | ✅ | fully functional on high ports |
| rdp honeypot | ✅ | reports each connection request and captures a CredSSP (NLA) logon; exercised with FreeRDP, not `mstsc` (`docs/AGENT-GUIDE.md`, "The `rdp` sensor") |
| cloned_website | ✅ | clone any public page; a page on `localhost` or a private address is refused unless the API runs with `F0_CLONE_ALLOW_PRIVATE=1` |
| pdf_doc | ✅ | generates fine |
| aws_keys, azure_config | ❌ | the token and its readme are made, but its Terraform module, and arming it, are refused (`409 gateway_origin_not_https`): the cloud posts each event to the gateway's public `https` origin (`F0_GATEWAY_ORIGIN`), which `http://localhost:18080` is not, and that origin's host must also be one of `F0_TOKEN_DOMAINS` (`409 gateway_origin_not_token_domain`). See `docs/TOKEN-TYPES.md`, "Cloud decoys" |
| ad_account, winlog sensor | ❌ | the token and its two PowerShell scripts are made, but the scripts need an Active Directory domain, and an enabled `winlog` sensor is saved only for a Windows agent (`400 winlog_windows_only`), and it is meant to read a domain controller's Security log. See `docs/TOKEN-TYPES.md`, "`ad_account`" |
| dns | ⚠️ | gateway listens on :15353/udp — test with `dig -p 15353 @127.0.0.1 <id>.tokens.example.com` |
| email | ❌ | needs production MX |

---
