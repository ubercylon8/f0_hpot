#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Prints the control fields and the file list of each agent package, and
# fails when a package lacks what it must carry or carries what it must
# never carry:
#
#   - no /usr/bin/f0-deception-agent;
#   - a file under /etc/f0-deception-agent (the directory itself is the
#     package's; what goes in it is the operator's);
#   - a file named enroll.env, anywhere;
#   - in any packaged file, maintainer script, the header or the file list:
#     F0_AGENT_ENROLL_TOKEN= or F0_AGENT_SERVER= followed by a value (a
#     placeholder that starts with "<", the format postinstall prints, is
#     not one), or a string shaped like an enrolment token or an API key
#     (f0et_ or f0k_ and 20 or more characters);
#   - in any of those but the agent binary, whose usage text names them: an
#     --enroll or --server argument (a token or a server on a command line).
#
# Usage: inspect-packages.sh <package.deb|package.rpm>...
#
# A .deb needs dpkg-deb and tar; a .rpm needs rpm and rpm2cpio, and root,
# since its files are unpacked with `rpm --root`. Run it through
# `in-container.sh inspect`, which runs it in the pinned images. A found
# value is never printed: only what was found, and where.
set -eu

CONF_DIR=/etc/f0-deception-agent
AGENT=/usr/bin/f0-deception-agent
KEY_VALUE_RE='F0_AGENT_(ENROLL_TOKEN|SERVER)=[^<[:space:]]'
TOKEN_RE='f0(et|k)_[A-Za-z0-9_-]{20,}'
ARGUMENT_RE='--(enroll|server)[= ]'

die() {
	echo "inspect-packages: $*" >&2
	exit 2
}

[ $# -ge 1 ] || die "usage: $0 <package.deb|package.rpm>..."

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT TERM

problems=0
problem() {
	echo "inspect-packages: $name: $*" >&2
	problems=$((problems + 1))
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "$1 is needed to inspect $name"
}

# matches <regex> <file>: whether the file holds a match. A grep error stops
# the script rather than reading as "no match".
matches() {
	rc=0
	grep -a -q -E -e "$1" "$2" || rc=$?
	[ "$rc" -le 1 ] || die "cannot search $2"
	[ "$rc" -eq 0 ]
}

# search <file> <what it is> [binary]
search() {
	rc=0
	grep -a -o -E -e "$KEY_VALUE_RE" "$1" >"$scratch/found" || rc=$?
	[ "$rc" -le 1 ] || die "cannot search $1"
	cut -d= -f1 "$scratch/found" | sort -u >"$scratch/keys"
	while IFS= read -r key; do
		problem "$2 holds $key= with a value"
	done <"$scratch/keys"
	if matches "$TOKEN_RE" "$1"; then
		problem "$2 holds a string shaped like an enrolment token or API key (f0et_/f0k_)"
	fi
	if [ "${3:-}" != binary ] && matches "$ARGUMENT_RE" "$1"; then
		problem "$2 holds an --enroll or --server argument"
	fi
}

for pkg in "$@"; do
	name=$(basename "$pkg")
	[ -f "$pkg" ] || die "no package at $pkg"
	rm -rf "$scratch/root" "$scratch/control"
	mkdir "$scratch/root" "$scratch/control"
	# Each command's output goes to a file first, so a command that fails
	# stops the script instead of leaving an empty list that passes.
	case "$pkg" in
	*.deb)
		need dpkg-deb
		need tar
		dpkg-deb -I "$pkg" >"$scratch/info"
		dpkg-deb -c "$pkg" >"$scratch/contents"
		dpkg-deb --fsys-tarfile "$pkg" >"$scratch/payload.tar"
		# One name per line, exactly as packed ("./etc/x y/"): a name with a
		# space stays whole. "./etc/x/" -> "/etc/x"; "./" -> "/".
		tar -tf "$scratch/payload.tar" >"$scratch/names"
		sed -e 's#^\./#/#' -e 's#\(.\)/$#\1#' "$scratch/names" >"$scratch/paths"
		tar -xf "$scratch/payload.tar" -C "$scratch/root"
		dpkg-deb -e "$pkg" "$scratch/control"
		;;
	*.rpm)
		need rpm
		need rpm2cpio
		rpm -qpi "$pkg" >"$scratch/info"
		rpm -qplv "$pkg" >"$scratch/contents"
		# An rpm with no files prints "(contains no files)", which then
		# lacks the agent and fails below.
		rpm -qpl "$pkg" >"$scratch/paths"
		rpm -qp --scripts "$pkg" >"$scratch/control/scripts"
		rpm -i --root "$scratch/root" --nodeps --noscripts --notriggers \
			--ignorearch --ignoreos "$pkg" >/dev/null
		;;
	*) die "$pkg is neither a .deb nor a .rpm" ;;
	esac

	echo "== $name: control fields"
	cat "$scratch/info"
	echo "== $name: files"
	cat "$scratch/contents"

	grep -q -x -F -e "$AGENT" "$scratch/paths" || problem "does not hold $AGENT"
	[ -f "$scratch/root$AGENT" ] && [ -s "$scratch/root$AGENT" ] || problem "$AGENT did not unpack as a file"
	while IFS= read -r path; do
		case "$path" in
		"$CONF_DIR"/*) problem "holds $path: nothing under $CONF_DIR may be packaged" ;;
		esac
		case "$path" in
		enroll.env | */enroll.env) problem "holds $path: the enrol file is never packaged" ;;
		esac
		file=$scratch/root$path
		if [ -f "$file" ] && [ ! -L "$file" ]; then
			if [ "$path" = "$AGENT" ]; then
				search "$file" "$path" binary
			else
				search "$file" "$path"
			fi
		fi
	done <"$scratch/paths"
	search "$scratch/paths" "the file list"
	search "$scratch/info" "the header"
	for script in "$scratch/control"/*; do
		[ -f "$script" ] || continue
		search "$script" "maintainer file $(basename "$script")"
	done
done

if [ "$problems" -ne 0 ]; then
	echo "inspect-packages: $problems problem(s) in $# package(s)" >&2
	exit 1
fi
echo "inspect-packages: $# package(s) hold $AGENT; no file under $CONF_DIR, no enroll.env, no enrolment value, token, key or command line"
