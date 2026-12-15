# Container isolation

Every image declares `USER 1000:1000`. In the compose deployment every
long-running service runs as uid 1000 with all capabilities dropped (none left in its
bounding set) and `no-new-privileges`. The gateway and Caddy bind their
low ports through the `net.ipv4.ip_unprivileged_port_start=0` sysctl of
their own network namespace, not through a capability.

A one-shot
`init-perms` service, run as root with only `CHOWN` and `DAC_READ_SEARCH`,
no network and a read-only root file system, gives the data volume,
Caddy's volumes, `deploy/certs` and `deploy/release-bin` to uid 1000 at
first start and exits. The uid is fixed at 1000.

Images install exactly the dependencies the lockfile pins
(`pnpm install --frozen-lockfile`, no fallback), and a `.dockerignore`
keeps `.env` files, databases, keys and certificates out of the build
context.

On the host, the data volume, `deploy/certs` and `deploy/release-bin`
belong to uid 1000. A host account with uid 1000 has the same uid as
every service process, and those processes hold no capabilities that set
them apart: treat such an account as having full control of the
deployment.

It can read and write the data volume, the certificates and
the release binaries, read the services' environment (which holds the
master key, the admin token and the internal secret), and signal the
services. Make sure no interactive or shared account on the host has uid
1000: `getent passwd 1000` prints nothing when none does.
`deploy/README.md` ("Unprivileged services") covers the details and the
setups that are not supported.
