#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Command of the one-shot init-perms service (deploy/docker-compose.yml). The
# services run as uid and gid 1000; the volumes of an install made when they
# ran as root are owned by root. Before the services start, this gives
# everything in each directory named on the command line to 1000:1000, then
# exits. It runs as root with CHOWN and DAC_READ_SEARCH only.
#
# - Only what is not 1000:1000 yet changes: a second run changes nothing.
# - Nothing changes unless the whole directory could be listed first.
# - Deepest entries first, so a directory is handed over after its contents.
# - A symbolic link is never followed: find does not descend through one, and
#   chown -h changes the link itself, never its target. -xdev keeps it off
#   other file systems mounted below a directory.
# - Anything left that is not 1000:1000 is an error: the services, which
#   wait for this to succeed, then do not start on a half-converted volume.
set -eu

RUN_UID=1000
RUN_GID=1000

fail() {
  echo "init-perms: $*" >&2
  exit 1
}

[ "$#" -gt 0 ] || fail "no directories given"
[ "$(id -u)" = 0 ] || fail "must run as root to change owners (runs as uid $(id -u))"

list=$(mktemp) || fail "cannot create a temporary file in /tmp"
trap 'rm -f "$list"' EXIT

for dir in "$@"; do
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    fail "$dir is not a directory"
  fi
  find "$dir" -xdev \( ! -user "$RUN_UID" -o ! -group "$RUN_GID" \) -print0 >"$list" ||
    fail "could not list everything in $dir; nothing in it was changed"
  if [ -s "$list" ]; then
    count=$(tr -cd '\000' <"$list" | wc -c)
    # In reverse order every path comes after the paths below it.
    sort -rz -o "$list" "$list" || fail "could not sort the entries of $dir"
    xargs -0 chown -h "$RUN_UID:$RUN_GID" <"$list" ||
      fail "could not give everything in $dir to $RUN_UID:$RUN_GID"
    echo "init-perms: $dir: gave $count entries to $RUN_UID:$RUN_GID"
  fi
  find "$dir" -xdev \( ! -user "$RUN_UID" -o ! -group "$RUN_GID" \) -print >"$list" ||
    fail "could not check $dir"
  if [ -s "$list" ]; then
    fail "$dir still holds entries not owned by $RUN_UID:$RUN_GID, first: $(head -n 1 "$list")"
  fi
done
echo "init-perms: every directory belongs to $RUN_UID:$RUN_GID"
