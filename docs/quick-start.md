# Quick start

Run a disposable local console and gateway. You need a [repository checkout](https://github.com/ubercylon8/f0_hpot), Node.js 22 or newer and pnpm 11.23.0. No agent or public domain is required.

:::warning[Use an isolated test machine]
The API and gateway listen on all interfaces. This demo enables unauthenticated admin access and stores data in memory. Keep it off shared networks. For a persistent installation, follow [production deployment](production.md).
:::

## 1. Build and start the API

Run each terminal from the repository root. Leave all three running through the first incident.

```sh
pnpm install && pnpm build
F0_OPEN_MODE=1 F0_DB_PATH=:memory: F0_API_PORT=18443 \
  F0_TOKEN_DOMAINS=localhost F0_GATEWAY_ORIGIN=http://localhost:18080 \
  node apps/api/dist/server.js
```

## 2. Start the gateway in another terminal

```sh
F0_API_BASE_URL=http://127.0.0.1:18443 F0_TOKEN_DOMAINS=localhost \
  F0_HTTP_PORT=18080 F0_DNS_PORT=15353 F0_SMTP_PORT=12525 \
  node apps/gateway/dist/server.js
```

## 3. Start the console in a third terminal

```sh
F0_API_PORT=18443 pnpm --filter @f0/deception-web dev
```

Open [the local console](http://localhost:5173). Check that the dashboard loads. The open mode and encryption warnings are expected in this demo.

[Create your first incident](first-incident.md). When you finish, press Ctrl+C in each terminal. Stopping the API clears the demo database.
