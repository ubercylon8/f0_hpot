#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Prints the control fields and the file list of each agent package, and
# fails when a package carries what it must never carry:
#
#   - a file under /etc/f0-deception-agent (the directory itself is the
#     package's; what goes in it is the operator's);
#   - a file named enroll.env, anywhere;
#   - F0_AGENT_ENROLL_TOKEN= or F0_AGENT_SERVER= followed by a value, in any
#     packaged file, maintainer script or header. A placeholder that starts
#     with "<" (the format postinstall prints) is not a value.
#
# Usage: inspect-packages.sh <package.deb|package.rpm>...
#
# A .deb needs dpkg-deb; a .rpm needs rpm and rpm2cpio. CI runs it on the
# runner; locally, run it in the images test-in-container.sh pins (see
# README.md). A found value is never printed, only its key.
set -eu

CONF_DIR=/etc/f0-deception-agent
VALUE_RE='F0_AGENT_(ENROLL_TOKEN|SERVER)=[^<[:space:]]'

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

for pkg in "$@"; do
	name=$(basename "$pkg")
	[ -f "$pkg" ] || die "no package at $pkg"
	# Each command's output goes to a file first, so a command that fails
	# stops the script instead of leaving an empty list that passes.
	case "$pkg" in
	*.deb)
		need dpkg-deb
		dpkg-deb -I "$pkg" >"$scratch/info"
		dpkg-deb -c "$pkg" >"$scratch/contents"
		# "./etc/f0-deception-agent/" -> "/etc/f0-deception-agent"
		awk '{ p = $6; sub(/^\./, "", p); if (p != "/") sub(/\/$/, "", p); print p }' \
			"$scratch/contents" >"$scratch/paths"
		dpkg-deb --fsys-tarfile "$pkg" >"$scratch/payload"
		dpkg-deb --ctrl-tarfile "$pkg" >"$scratch/control"
		;;
	*.rpm)
		need rpm
		need rpm2cpio
		rpm -qpi "$pkg" >"$scratch/info"
		rpm -qplv "$pkg" >"$scratch/contents"
		rpm -qpl "$pkg" >"$scratch/paths"
		rpm2cpio "$pkg" >"$scratch/payload"
		rpm -qp --scripts "$pkg" >"$scratch/control"
		;;
	*) die "$pkg is neither a .deb nor a .rpm" ;;
	esac

	echo "== $name: control fields"
	cat "$scratch/info"
	echo "== $name: files"
	cat "$scratch/contents"

	[ -s "$scratch/paths" ] || problem "lists no file"
	while IFS= read -r path; do
		case "$path" in
		"$CONF_DIR"/*) problem "holds $path: nothing under $CONF_DIR may be packaged" ;;
		esac
		case "$path" in
		enroll.env | */enroll.env) problem "holds $path: the enrol file is never packaged" ;;
		esac
	done <"$scratch/paths"

	for part in info payload control; do
		rc=0
		grep -a -o -E "$VALUE_RE" "$scratch/$part" >"$scratch/found" || rc=$?
		[ "$rc" -le 1 ] || die "cannot search the $part of $name"
		cut -d= -f1 "$scratch/found" | sort -u >"$scratch/keys"
		while IFS= read -r key; do
			problem "its $part holds $key= with a value"
		done <"$scratch/keys"
	done
done

if [ "$problems" -ne 0 ]; then
	echo "inspect-packages: $problems problem(s) in $# package(s)" >&2
	exit 1
fi
echo "inspect-packages: $# package(s): no file under $CONF_DIR, no enroll.env, no enrolment value"
