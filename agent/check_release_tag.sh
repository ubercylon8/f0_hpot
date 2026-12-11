#!/usr/bin/env bash
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
# Fails unless the given release tag is a plain dotted number the agent's
# forward-only updater can parse (see internal/update/version.go): a leading
# "v", then one to four dot-separated numbers of 1-9 digits. release.yml runs this first.
# Usage: ./check_release_tag.sh <tag>
set -euo pipefail

TAG_PATTERN='^v[0-9]{1,9}(\.[0-9]{1,9}){0,3}$'

# Bash [[ =~ ]] anchors the whole string, so a tag with a newline cannot slip
# through the way it can with line-oriented grep.
if [[ "${1:-}" =~ $TAG_PATTERN ]]; then
  exit 0
fi
echo "release tag '${1:-}' must match $TAG_PATTERN" >&2
exit 1
