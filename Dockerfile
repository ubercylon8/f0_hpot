# Shared build: pnpm workspace
FROM node:22-slim AS base
RUN corepack enable && corepack prepare pnpm@11.23.0 --activate
WORKDIR /app

FROM base AS build
# better-sqlite3 13 compiles its native addon during install. Keep the toolchain in this stage.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
# The lockfile pins every dependency: the install fails, rather than
# resolving afresh, when a package.json no longer matches it. Only the
# workspace packages the images build are copied; pnpm installs the
# lockfile's entries for those and skips the rest (apps/mcp).
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.base.json turbo.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/tokens-core/package.json packages/tokens-core/
COPY apps/api/package.json apps/api/
COPY apps/gateway/package.json apps/gateway/
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile
COPY packages/shared/ packages/shared/
COPY packages/tokens-core/ packages/tokens-core/
COPY apps/api/ apps/api/
COPY apps/gateway/ apps/gateway/
COPY apps/web/ apps/web/
# API test sources compile with the service. Only their declarations are
# needed here. The fixture implementations stay out of the images.
COPY scripts/bench/lib/estate.d.mts scripts/bench/lib/
COPY scripts/lib/fake-oidc-provider.d.mts scripts/lib/
RUN pnpm build
# The final stages copy from here and run as uid 1000. COPY keeps the build
# context's mode bits, so a checkout made under umask 077 would ship 0600
# files owned by root that uid 1000 cannot read. Everything becomes readable
# (directories searchable) by all and writable by its owner, root, only.
RUN chmod -R a+rX,go-w /app

# --- API ---
FROM node:22-slim AS api
# Code signing runs on the API host: openssl for key/cert handling and the
# Ed25519 release manifests, osslsigncode for Authenticode. Shipping them
# here means the console's signing features work on a fresh install instead
# of failing with "spawn openssl ENOENT" the first time an operator tries.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl osslsigncode \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages ./packages
COPY --from=build /app/apps/api ./apps/api
# Run by the one-shot init-perms service (compose), as root, to hand the
# volumes of an install made when the services ran as root to uid 1000.
COPY --chmod=0755 deploy/init-perms.sh /usr/local/bin/f0-init-perms
# The online backup (`docker compose exec api f0-backup`), run as uid 1000
# like the API: it runs apps/api/dist/backup-cli.js with this image's
# better-sqlite3.
COPY --chmod=0755 deploy/f0-backup.sh /usr/local/bin/f0-backup
USER 1000:1000
EXPOSE 8443
CMD ["node", "apps/api/dist/server.js"]

# --- Gateway ---
FROM node:22-slim AS gateway
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages ./packages
COPY --from=build /app/apps/gateway ./apps/gateway
# Low ports are bound through the ip_unprivileged_port_start sysctl (compose).
USER 1000:1000
EXPOSE 80 53/udp 2525
CMD ["node", "apps/gateway/dist/server.js"]

# --- Web (static, served by Caddy in production) ---
FROM node:22-slim AS web-build
WORKDIR /app
COPY --from=build /app/apps/web/dist ./dist
FROM caddy:2-alpine AS web
# The base image gives the binary a file capability (cap_net_bind_service).
# Removed: Caddy starts like every other service, as uid 1000 with no
# capability at all, and binds its low ports through the sysctl in compose.
# setcap -r fails on a binary without one, hence the test. Each getcap must
# succeed and print nothing (its errors count as output: it reports a missing
# file on stderr with exit status 0), so the build fails if getcap is missing
# or fails, and if any capability is left.
RUN caps=$(getcap /usr/bin/caddy 2>&1) \
 && if [ -n "$caps" ]; then setcap -r /usr/bin/caddy; fi \
 && caps=$(getcap /usr/bin/caddy 2>&1) \
 && [ -z "$caps" ]
COPY --chmod=0644 deploy/Caddyfile /etc/caddy/Caddyfile
COPY --from=web-build /app/dist /srv/www
USER 1000:1000
