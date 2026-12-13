#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds and inspects the agent packages in throwaway containers from pinned
# images, with no network and only the files each step needs mounted.
#
#   in-container.sh build <out-dir> <version> <nfpm>
#       Runs nfpm (a static linux/amd64 binary: CGO_ENABLED=0 go install)
#       to make <out-dir>/f0-deception-agent-<version>-linux-<arch>.<deb|rpm>
#       from <out-dir>/f0-deception-agent-linux-<arch>, for amd64 and
#       arm64, as the caller's user. SOURCE_DATE_EPOCH must be set.
#       Mounted: an empty directory made in <out-dir> for the output
#       (read-write); the binary, this directory and nfpm (read-only). nfpm
#       cannot touch the binaries the release signs; only the package it was
#       asked for, a regular file, is moved into <out-dir>.
#       `make packages` runs this.
#
#   in-container.sh inspect <package>...
#       Runs inspect-packages.sh on each package: a deb in the Debian image,
#       a rpm in the Rocky Linux image. The package's agent must be the
#       binary beside it, f0-deception-agent-linux-<arch> (its sha256 is
#       passed in). Mounted: the package and this directory, read-only.
#
# Nothing else is mounted (not the checkout, not the CI runner's temporary
# directory or its environment files) and only the variables named here are
# passed in: nfpm is third-party code, and in the release job it must not
# reach the signing key, the job's tokens or the steps that follow. The
# images are the ones test-in-container.sh pins. The container engine is
# $CONTAINER_ENGINE, default docker.
set -eu

DEBIAN_IMAGE='debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
ROCKY_IMAGE='rockylinux/rockylinux:9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5'
BINARY=f0-deception-agent

die() {
	echo "in-container: $*" >&2
	exit 2
}

engine=${CONTAINER_ENGINE:-docker}
here=$(cd "$(dirname "$0")" && pwd)

# Absolute path of an existing file or directory.
absolute() {
	if [ -d "$1" ]; then
		(cd "$1" && pwd)
	else
		printf '%s/%s\n' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")"
	fi
}

current='' staging=''
cleanup() {
	if [ -n "$current" ]; then
		"$engine" rm -f "$current" >/dev/null 2>&1 || true
	fi
	if [ -n "$staging" ]; then
		rm -rf "$staging"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# run <name> <docker run arguments>...: one throwaway container with no
# network, a read-only root and no privilege gain; returns its status.
run() {
	current=$1
	shift
	rc=0
	"$engine" run --rm --network none --name "$current" \
		--security-opt no-new-privileges --read-only --tmpfs /tmp "$@" || rc=$?
	current=
	return "$rc"
}

build() {
	[ $# -eq 3 ] || die "usage: $0 build <out-dir> <version> <nfpm>"
	[ -d "$1" ] || die "no directory $1"
	out=$(absolute "$1")
	version=$2
	case "$version" in
	'' | *[!0-9.]*) die "the version is the release tag without its v (1.2.3), not '$version'" ;;
	esac
	nfpm=$3
	case "$nfpm" in
	*/*) ;;
	*) nfpm=$(command -v "$nfpm") || die "no nfpm on PATH: see README.md" ;;
	esac
	[ -f "$nfpm" ] || die "no nfpm at $nfpm"
	nfpm=$(absolute "$nfpm")
	[ -n "${SOURCE_DATE_EPOCH:-}" ] || die "SOURCE_DATE_EPOCH is not set"
	user="$(id -u):$(id -g)"
	for arch in amd64 arm64; do
		binary=$out/$BINARY-linux-$arch
		[ -f "$binary" ] || die "no $binary"
		for format in deb rpm; do
			package=$BINARY-$version-linux-$arch.$format
			# Hidden, so no release glob (f0-deception-agent-*) takes it.
			staging=$(mktemp -d "$out/.nfpm-out.XXXXXX")
			run "f0-pkg-build-$$-$arch-$format" --user "$user" --cap-drop ALL \
				-v "$staging:/out" -v "$binary:/in/$BINARY:ro" \
				-v "$here:/work/packaging:ro" -v "$nfpm:/nfpm:ro" -w /work \
				-e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" -e AGENT_PKG_VERSION="$version" \
				-e AGENT_PKG_ARCH="$arch" -e AGENT_PKG_BINARY="/in/$BINARY" \
				"$DEBIAN_IMAGE" /nfpm package --config packaging/nfpm.yaml --packager "$format" \
				--target "/out/$package" ||
				die "nfpm failed for $arch $format (it must be a static linux/amd64 binary: CGO_ENABLED=0 go install, see README.md)"
			[ -f "$staging/$package" ] && [ ! -L "$staging/$package" ] ||
				die "nfpm made no file $package"
			mv -f "$staging/$package" "$out/$package"
			rm -rf "$staging"
			staging=
		done
	done
}

inspect() {
	[ $# -ge 1 ] || die "usage: $0 inspect <package>..."
	status=0 n=0
	for pkg; do
		case "$pkg" in
		*.deb) image=$DEBIAN_IMAGE ;;
		*.rpm) image=$ROCKY_IMAGE ;;
		*) die "$pkg is neither a .deb nor a .rpm" ;;
		esac
		[ -f "$pkg" ] || die "no package at $pkg"
		case "$pkg" in
		*-amd64.deb | *-amd64.rpm) arch=amd64 ;;
		*-arm64.deb | *-arm64.rpm) arch=arm64 ;;
		*) die "$pkg names no architecture (…-amd64 or …-arm64)" ;;
		esac
		binary=$(dirname "$pkg")/$BINARY-linux-$arch
		[ -f "$binary" ] || die "no $binary beside $pkg: the packaged agent is compared with it"
		sha256=$(sha256sum "$binary" | cut -d' ' -f1)
		n=$((n + 1))
		# Root in the container: rpm unpacks with --root.
		run "f0-pkg-inspect-$$-$n" \
			-v "$(absolute "$pkg"):/pkg/$(basename "$pkg"):ro" -v "$here:/packaging:ro" \
			"$image" sh /packaging/inspect-packages.sh "/pkg/$(basename "$pkg")" "$sha256" || status=1
	done
	[ "$status" -eq 0 ] || echo "in-container: a package failed its inspection" >&2
	return "$status"
}

case "${1:-}" in
build)
	shift
	build "$@"
	;;
inspect)
	shift
	inspect "$@"
	;;
*) die "usage: $0 build <out-dir> <version> <nfpm> | inspect <package>..." ;;
esac
