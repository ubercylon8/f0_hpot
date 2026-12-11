#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Proves the gateway Semgrep rules can fail. Run from the repository root.
#   1. the rules (without their `paths:` scope) match every annotated line of the fixture (semgrep --test);
#   2. a violation written into the real gateway directory fails the scan;
#   3. the gateway directory as it stands passes the scan.
set -eu

fixture=scripts/ci/semgrep-fixtures/gateway.ts
canary=apps/gateway/src/__semgrep_canary.ts
work=$(mktemp -d)

cleanup() {
  rm -f "$canary"
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# 1. semgrep --test pairs gateway.yml with gateway.ts. This semgrep version applies
#    `paths:` to the temporary directory too, so the copy keeps only the gateway-*
#    rules and drops their three-line `paths:` blocks; step 2 is what proves the
#    real `paths:` scope covers apps/gateway/src.
awk '
  BEGIN { print "rules:" }
  /^  - id: / { keep = ($0 ~ /^  - id: gateway-/) }
  /^    paths:$/ { skip = 3 }
  skip > 0 { skip--; next }
  keep { print }
' .semgrep.yml > "$work/gateway.yml"
cp "$fixture" "$work/gateway.ts"
semgrep --test "$work"
echo "ok: fixture annotations match"

# 2. A forbidden import in the real directory must fail the scan.
printf 'import { spawn } from "child_process";\nexport const canary = spawn;\n' > "$canary"
status=0
semgrep scan --config .semgrep.yml --error --quiet apps/gateway/src >/dev/null 2>&1 || status=$?
if [ "$status" -ne 1 ]; then
  echo "FAIL: expected findings (exit 1) for a child_process import in apps/gateway/src, got exit $status" >&2
  exit 1
fi
echo "ok: canary in apps/gateway/src fails the scan"
rm -f "$canary"

# 3. Without the canary the gateway must be clean.
if ! semgrep scan --config .semgrep.yml --error --quiet apps/gateway/src; then
  echo "FAIL: apps/gateway/src does not pass the scan" >&2
  exit 1
fi
echo "ok: apps/gateway/src is clean"
