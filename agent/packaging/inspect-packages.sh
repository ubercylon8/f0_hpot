#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Prints the control fields and the file list of an agent package, and
# fails when the package lacks what it must carry or carries what it must
# never carry:
#
#   - no /usr/bin/f0-deception-agent, or one that is not the release binary
#     the package was built from (its sha256 is the second argument);
#   - a file under /etc/f0-deception-agent (the directory itself is the
#     package's; what goes in it is the operator's);
#   - a file named enroll.env, anywhere;
#   - in any unpacked file, maintainer script, the header or the file list:
#     F0_AGENT_ENROLL_TOKEN= or F0_AGENT_SERVER= followed by a value (a
#     placeholder that starts with "<", the format postinstall prints, is
#     not one), or a string shaped like an enrolment token or an API key
#     (f0et_ or f0k_ and 20 or more characters);
#   - in any of those but the release binary, whose usage text names them:
#     an -enroll or -server argument, with one or two dashes, quoted or not,
#     followed by "=" or a space (a token or a server on a command line; the
#     agent's flag parser takes either form). --enroll-file is not one.
#
# Usage: inspect-packages.sh <package.deb|package.rpm> <sha256 of the binary>
#
# A .deb needs dpkg-deb and tar; a .rpm needs rpm and root, since its files
# are unpacked with `rpm --root`. Run it through `in-container.sh inspect`,
# which runs it in the pinned images. A found value is never printed: only
# what was found, and in which file.
set -eu

CONF_DIR=/etc/f0-deception-agent
AGENT=/usr/bin/f0-deception-agent
TOKEN_RE='f0(et|k)_[A-Za-z0-9_-]{20,}'
ARGUMENT_RE="(^|[^A-Za-z0-9_-])-{1,2}(enroll|server)([\"'=[:space:]]|\$)"
# rpm keeps its database under the root it unpacks to; this is where.
RPM_DB=/.inspect-rpmdb

die() {
	echo "inspect-packages: $*" >&2
	exit 2
}

[ $# -eq 2 ] || die "usage: $0 <package.deb|package.rpm> <sha256 of the binary it was built from>"
pkg=$1 want_sha256=$2
name=$(basename "$pkg")
[ -f "$pkg" ] || die "no package at $pkg"
case "$want_sha256" in
*[!0-9a-f]*) die "not a sha256: $want_sha256" ;;
esac
[ "${#want_sha256}" -eq 64 ] || die "not a sha256: $want_sha256"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT TERM
root=$scratch/root
mkdir "$root" "$scratch/control"

problems=0
problem() {
	echo "inspect-packages: $name: $*" >&2
	problems=$((problems + 1))
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "$1 is needed to inspect $name"
}

# report <regex> <where> <what>: one problem per file under <where> (a file
# or a directory, searched whole: every regular file, whatever its name)
# that holds a match. A grep error stops the script.
report() {
	rc=0
	grep -r -D skip -a -l -E -e "$1" "$2" >"$scratch/hits" || rc=$?
	[ "$rc" -le 1 ] || die "cannot search $2"
	while IFS= read -r hit; do
		case "$hit" in
		"$scratch/agent") hit=$AGENT ;;
		"$root"/*) hit=${hit#"$root"} ;;
		"$scratch/control"/*) hit="maintainer file ${hit#"$scratch/control/"}" ;;
		"$scratch"/*) hit="the ${hit#"$scratch/"}" ;;
		esac
		problem "$hit holds $3"
	done <"$scratch/hits"
}

# search <file or directory> [binary]
search() {
	report 'F0_AGENT_ENROLL_TOKEN=[^<[:space:]]' "$1" "F0_AGENT_ENROLL_TOKEN= with a value"
	report 'F0_AGENT_SERVER=[^<[:space:]]' "$1" "F0_AGENT_SERVER= with a value"
	report "$TOKEN_RE" "$1" "a string shaped like an enrolment token or API key (f0et_/f0k_)"
	if [ "${2:-}" != binary ]; then
		report "$ARGUMENT_RE" "$1" "an -enroll or -server argument"
	fi
}

# Each command's output goes to a file first, so a command that fails
# stops the script instead of leaving an empty list that passes.
case "$pkg" in
*.deb)
	need dpkg-deb
	need tar
	dpkg-deb -I "$pkg" >"$scratch/header"
	dpkg-deb -c "$pkg" >"$scratch/contents"
	dpkg-deb --fsys-tarfile "$pkg" >"$scratch/payload.tar"
	# Names as tar lists them ("./etc/x/" -> "/etc/x"; "./" -> "/"), for
	# the name checks; the content search reads the unpacked tree instead.
	tar -tf "$scratch/payload.tar" >"$scratch/names"
	sed -e 's#^\./#/#' -e 's#\(.\)/$#\1#' "$scratch/names" >"$scratch/file list"
	tar -xf "$scratch/payload.tar" -C "$root"
	dpkg-deb -e "$pkg" "$scratch/control"
	;;
*.rpm)
	need rpm
	rpm -qpi "$pkg" >"$scratch/header"
	rpm -qplv "$pkg" >"$scratch/contents"
	# An rpm with no files prints "(contains no files)", which then lacks
	# the agent and fails below.
	rpm -qpl "$pkg" >"$scratch/file list"
	rpm -qp --scripts "$pkg" >"$scratch/control/scripts"
	rpm -i --root "$root" --dbpath "$RPM_DB" --nodeps --noscripts --notriggers \
		--ignorearch --ignoreos "$pkg" >/dev/null
	if grep -q -e "^$RPM_DB\$" -e "^$RPM_DB/" "$scratch/file list"; then
		problem "holds $RPM_DB, where this inspection keeps rpm's database"
	fi
	rm -rf "${root:?}$RPM_DB"
	;;
*) die "$pkg is neither a .deb nor a .rpm" ;;
esac

echo "== $name: control fields"
cat "$scratch/header"
echo "== $name: files"
cat "$scratch/contents"

while IFS= read -r path; do
	case "$path" in
	"$CONF_DIR"/*) problem "holds $path: nothing under $CONF_DIR may be packaged" ;;
	esac
	case "$path" in
	enroll.env | */enroll.env) problem "holds $path: the enrol file is never packaged" ;;
	esac
done <"$scratch/file list"

# The release binary is searched apart, without the argument check; any
# other file at its path is searched like the rest.
grep -q -x -F -e "$AGENT" "$scratch/file list" || problem "does not hold $AGENT"
if [ -f "$root$AGENT" ] && [ ! -L "$root$AGENT" ] && [ -s "$root$AGENT" ]; then
	got_sha256=$(sha256sum "$root$AGENT" | cut -d' ' -f1)
	if [ "$got_sha256" = "$want_sha256" ]; then
		mv "$root$AGENT" "$scratch/agent"
		search "$scratch/agent" binary
	else
		problem "$AGENT is not the binary the package was built from (sha256 $got_sha256)"
	fi
else
	problem "$AGENT did not unpack as a file"
fi
search "$root"
search "$scratch/control"
search "$scratch/file list"
search "$scratch/header"

if [ "$problems" -ne 0 ]; then
	echo "inspect-packages: $name: $problems problem(s)" >&2
	exit 1
fi
echo "inspect-packages: $name holds the release binary; no file under $CONF_DIR, no enroll.env, no enrolment value, token, key or command line"
