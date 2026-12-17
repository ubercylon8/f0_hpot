# Live token checks

Run from the repository root with Node 22 or newer. The SSH aliases
`debian` and `win` must support noninteractive login. Both need curl.
Debian uses getent and Windows uses PowerShell Resolve-DnsName.

Use a dedicated instance with one enabled channel, an email channel named
`f0 lab regression` filtered to the tag `f0-lab`. Set F0_LAB_TO to its
recipient. Supply the temporary API key as a single line on stdin.

```sh
export F0_CONSOLE_URL=https://console.example.org
export F0_GATEWAY_ORIGIN=http://canary.example.org
export F0_LAB_TO=lab@example.org
pnpm --silent lab:tokens < /path/to/private-key-text
```

The default run creates four tokens for HTTP pixels and DNS. Pass one or
more type names to limit the run, or use `--all` for all 16 types supported
by this runner on each host. All runs send real email.

```sh
pnpm --silent lab:tokens word_doc windows_folder < /path/to/private-key-text
pnpm --silent lab:tokens --all < /path/to/private-key-text
```

The expanded run downloads files through the API. It checks the generated
callbacks from the hosts without launching Office, Explorer or a PDF reader.
The QR case fetches the encoded target directly. The clone uses the public
example.org page. The redirect is checked without following it. SMTP posts
a synthetic message directly to port 25 of the gateway domain. Both hosts
need curl with SMTP support for this case.

The two cloud types exercise the low-severity probe paths without provider
accounts. The AD case checks both script downloads and returns
`ARTIFACT_ONLY`. No account is created. The agent-only honeypot type is
covered separately by `node scripts/e2e/honeypots.mjs`.

Multiple recursive resolvers can produce several alerts per DNS lookup. The runner checks every
incident observed until the list is stable for three seconds and email has
been sent. It waits up to a minute for delivery. The API's sent status
indicates SMTP acceptance. It cannot confirm inbox placement.

Each case emits one JSON line. The runner revokes its tokens in a finally
block and preserves the incidents. After an interruption, check the console
for active tokens with the run timestamp in their memo and revoke those.
