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
# - Symbolic links: find never descends through one. Each entry is changed
#   relative to its parent directory, entered with `cd -P` and confirmed with
#   `pwd -P` to be the very directory that was listed, so a path component
#   replaced by a link since the listing stops the run instead of redirecting
#   it; the entry itself is changed with chown -h, which changes a link, never
#   its target. What is not protected: a parent replaced in the instant
#   between that check and the chown that follows it. Even then the change
#   can only give something to 1000:1000, and it can only reach what this
#   container mounts (the volumes it hands to 1000 anyway; its root file
#   system is read-only).
# - -xdev keeps it off other file systems mounted below a directory. An entry
#   may vanish while it runs (a running Caddy deletes lock and temporary
#   files): find skips it (-ignore_readdir_race), the change step skips it,
#   and the final check confirms each entry it reports with its own stat.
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
done=$(mktemp) || fail "cannot create a temporary file in /tmp"
trap 'rm -f "$list" "$done"' EXIT

# Run by xargs over batches of listed paths; $1 is the new owner. Prints a
# line per entry changed.
change='
owner=$1
shift
here=
for p; do
  parent=${p%/*}
  name=${p##*/}
  [ -n "$parent" ] || parent=/
  if [ "$parent" != "$here" ]; then
    if ! cd -P -- "$parent" 2>/dev/null; then
      if [ -e "$parent" ]; then
        echo "init-perms: cannot enter $parent" >&2
        exit 1
      fi
      here=
      continue # removed since the listing
    fi
    if [ "$(pwd -P)" != "$parent" ]; then
      echo "init-perms: $parent changed while it was being handed over (a part of its path is no longer the directory that was listed); stopped, run again" >&2
      exit 1
    fi
    here=$parent
  fi
  [ -e "./$name" ] || [ -L "./$name" ] || continue # removed since the listing
  if ! chown -h "$owner" "./$name" 2>/dev/null; then
    [ -e "./$name" ] || [ -L "./$name" ] || continue # removed in the meantime
    chown -h "$owner" "./$name" || exit 1 # still there: again, to report why
  fi
  echo
done
'

# The re-check, also run by xargs: prints each listed path that still exists
# and is not owned by $1. find cannot tell an entry that vanished after it was
# read from one that is not 1000's (both fail -user), so each is confirmed
# here, and a vanished one is not an error.
still='
want=$1
shift
for p; do
  have=$(stat -c %u:%g -- "$p" 2>/dev/null) || continue # removed since the listing
  [ "$have" = "$want" ] || printf "%s\n" "$p"
done
'

for dir in "$@"; do
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    fail "$dir is not a directory"
  fi
  [ "$(cd -P -- "$dir" && pwd -P)" = "$dir" ] || fail "$dir must be given as its real path"
  find "$dir" -xdev -ignore_readdir_race \( ! -user "$RUN_UID" -o ! -group "$RUN_GID" \) -print0 >"$list" ||
    fail "could not list everything in $dir; nothing in it was changed"
  if [ -s "$list" ]; then
    # In reverse order every path comes after the paths below it.
    sort -rz -o "$list" "$list" || fail "could not sort the entries of $dir"
    xargs -0 sh -c "$change" sh "$RUN_UID:$RUN_GID" <"$list" >"$done" ||
      fail "could not give everything in $dir to $RUN_UID:$RUN_GID"
    count=$(wc -l <"$done")
    [ "$count" -eq 0 ] || echo "init-perms: $dir: gave $count entries to $RUN_UID:$RUN_GID"
  fi
  find "$dir" -xdev -ignore_readdir_race \( ! -user "$RUN_UID" -o ! -group "$RUN_GID" \) -print0 >"$list" ||
    fail "could not check $dir"
  xargs -0 -r sh -c "$still" sh "$RUN_UID:$RUN_GID" <"$list" >"$done" || fail "could not check $dir"
  if [ -s "$done" ]; then
    fail "$dir still holds entries not owned by $RUN_UID:$RUN_GID, first: $(head -n 1 "$done")"
  fi
done
echo "init-perms: every directory belongs to $RUN_UID:$RUN_GID"
