#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# f0-backup, on the PATH of the API image: a verified online copy of the
# API's database (F0_DB_PATH) in backups/ beside it. Run it as the API's own
# user, inside the running API container:
#
#   docker compose -f deploy/docker-compose.yml exec api f0-backup [--out <name>]
#
# The work is done by apps/api/src/backup.ts (compiled to dist), so it uses
# the image's own better-sqlite3 build. See deploy/README.md, Operations.
exec node /app/apps/api/dist/backup-cli.js "$@"
