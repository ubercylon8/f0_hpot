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
#   in-container.sh msi <out-dir> <version>
#       Runs wixl to make <out-dir>/f0-deception-agent-<version>-windows-amd64.msi
#       from <out-dir>/f0-deception-agent-windows-amd64.exe and
#       f0-deception-agent.wxs, as the caller's user, in the image
#       wixl.Dockerfile describes (built first, from that file alone: the
#       one step with a network). The MSI's ProductVersion is <version>
#       padded to three numbers (1 -> 1.0.0, 1.2 -> 1.2.0; 0.0.0 stays
#       0.0.0); a fourth number is refused, because Windows Installer
#       ignores it when it orders versions, and so are numbers over its
#       limits (255.255.65535). Any wixl output on stderr fails the build:
#       wixl drops what it does not know and still exits 0. Mounted as for
#       nfpm: an empty output directory, the exe and this directory.
#       `make msi` runs this.
#
#   in-container.sh msi-version <version>
#       Prints the MSI's ProductVersion for <version>, or fails as `msi`
#       would, without a container. release.yml's tag check runs it, so
#       a tag the MSI cannot carry is refused before anything is built.
#
#   in-container.sh inspect <package>...
#       Runs inspect-packages.sh on each package: a deb in the Debian image,
#       a rpm in the Rocky Linux image; inspect-msi.sh on an MSI in the
#       wixl image. The package's agent must be the binary beside it,
#       f0-deception-agent-linux-<arch> or
#       f0-deception-agent-windows-amd64.exe (its sha256 is passed in).
#       Mounted: the package and this directory, read-only.
#
# Nothing else is mounted (not the checkout, not the CI runner's temporary
# directory or its environment files) and only the variables named here are
# passed in: nfpm and wixl are third-party code, and in the release job
# they must not reach the signing key, the job's tokens or the steps that
# follow. The Debian and Rocky images are the ones test-in-container.sh
# pins. The container engine is $CONTAINER_ENGINE, default docker.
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

current='' staging='' errors=''
cleanup() {
	if [ -n "$current" ]; then
		"$engine" rm -f "$current" >/dev/null 2>&1 || true
	fi
	if [ -n "$staging" ]; then
		rm -rf "$staging"
	fi
	if [ -n "$errors" ]; then
		rm -f "$errors"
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

# The MSI's ProductVersion for a version (the release tag without its v):
# three numbers, the missing ones 0, each within Windows Installer's limits.
msi_product_version() {
	printf '%s\n' "$1" | awk -F. '
		NF < 1 || NF > 3 { exit 1 }
		{ for (i = 1; i <= NF; i++) if ($i !~ /^[0-9]+$/) exit 1 }
		{
			major = $1 + 0; minor = (NF >= 2 ? $2 + 0 : 0); build = (NF >= 3 ? $3 + 0 : 0)
			if (major > 255 || minor > 255 || build > 65535) exit 1
			printf "%d.%d.%d\n", major, minor, build
		}'
}

# msi_version <version>: msi_product_version, or the reason it is refused.
msi_version() {
	msi_product_version "$1" ||
		die "an MSI's version is one to three numbers up to 255.255.65535 (Windows Installer orders no more), not '$1'"
}

# wixl_image: the id of the image wixl.Dockerfile describes, built once.
# The build sends no context, only the file.
wixl_image=''
wixl_image() {
	if [ -z "$wixl_image" ]; then
		wixl_image=$("$engine" build -q - <"$here/wixl.Dockerfile") && [ -n "$wixl_image" ] ||
			die "cannot build the wixl image from wixl.Dockerfile"
	fi
}

msi() {
	[ $# -eq 2 ] || die "usage: $0 msi <out-dir> <version>"
	[ -d "$1" ] || die "no directory $1"
	out=$(absolute "$1")
	version=$2
	product_version=$(msi_version "$version")
	exe=$out/$BINARY-windows-amd64.exe
	[ -f "$exe" ] || die "no $exe"
	package=$BINARY-$version-windows-amd64.msi
	wixl_image
	staging=$(mktemp -d "$out/.wixl-out.XXXXXX")
	errors=$(mktemp)
	rc=0
	run "f0-msi-build-$$" --user "$(id -u):$(id -g)" --cap-drop ALL -e HOME=/tmp \
		-v "$staging:/out" -v "$exe:/in/$BINARY.exe:ro" -v "$here:/work/packaging:ro" \
		"$wixl_image" wixl -a x64 -D ProductVersion="$product_version" -D SourceDir=/in \
		-o "/out/$package" /work/packaging/f0-deception-agent.wxs 2>"$errors" || rc=$?
	if [ -s "$errors" ]; then
		cat "$errors" >&2
		die "wixl wrote to stderr (exit $rc): it drops what it does not know, so its MSI is refused"
	fi
	[ "$rc" -eq 0 ] || die "wixl failed (exit $rc)"
	[ -f "$staging/$package" ] && [ ! -L "$staging/$package" ] || die "wixl made no file $package"
	mv -f "$staging/$package" "$out/$package"
	rm -rf "$staging" "$errors"
	staging='' errors=''
	echo "in-container: built $out/$package (ProductVersion $product_version)"
}

inspect() {
	[ $# -ge 1 ] || die "usage: $0 inspect <package>..."
	status=0 n=0
	for pkg; do
		[ -f "$pkg" ] || die "no package at $pkg"
		case "$pkg" in
		*-amd64.deb | *-amd64.rpm) binary=$BINARY-linux-amd64 ;;
		*-arm64.deb | *-arm64.rpm) binary=$BINARY-linux-arm64 ;;
		*-windows-amd64.msi) binary=$BINARY-windows-amd64.exe ;;
		*.deb | *.rpm | *.msi) die "$pkg names no architecture (…-amd64.<deb|rpm>, …-arm64.<deb|rpm> or …-windows-amd64.msi)" ;;
		*) die "$pkg is not a .deb, a .rpm or an .msi" ;;
		esac
		case "$pkg" in
		*.deb) image=$DEBIAN_IMAGE ;;
		*.rpm) image=$ROCKY_IMAGE ;;
		*.msi)
			wixl_image
			image=$wixl_image
			;;
		esac
		binary=$(dirname "$pkg")/$binary
		[ -f "$binary" ] || die "no $binary beside $pkg: the packaged agent is compared with it"
		sha256=$(sha256sum "$binary" | cut -d' ' -f1)
		n=$((n + 1))
		mounts="$(absolute "$pkg"):/pkg/$(basename "$pkg"):ro"
		case "$pkg" in
		*.msi)
			# msiextract needs no privilege.
			run "f0-pkg-inspect-$$-$n" --user "$(id -u):$(id -g)" --cap-drop ALL \
				-v "$mounts" -v "$here:/packaging:ro" \
				"$image" sh /packaging/inspect-msi.sh "/pkg/$(basename "$pkg")" "$sha256" || status=1
			;;
		*)
			# Root in the container: rpm unpacks with --root.
			run "f0-pkg-inspect-$$-$n" \
				-v "$mounts" -v "$here:/packaging:ro" \
				"$image" sh /packaging/inspect-packages.sh "/pkg/$(basename "$pkg")" "$sha256" || status=1
			;;
		esac
	done
	[ "$status" -eq 0 ] || echo "in-container: a package failed its inspection" >&2
	return "$status"
}

case "${1:-}" in
build)
	shift
	build "$@"
	;;
msi)
	shift
	msi "$@"
	;;
msi-version)
	[ $# -eq 2 ] || die "usage: $0 msi-version <version>"
	msi_version "$2"
	;;
inspect)
	shift
	inspect "$@"
	;;
*) die "usage: $0 build <out-dir> <version> <nfpm> | msi <out-dir> <version> | msi-version <version> | inspect <package>..." ;;
esac
