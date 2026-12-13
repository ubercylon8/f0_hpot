#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Installs, upgrades and removes an agent package in throwaway containers
# with no network, and checks what its maintainer scripts do.
#
# Usage: test-in-container.sh <package.deb|package.rpm> [image@sha256:...] [binary]
#
#   image   defaults to the pinned Debian image for a .deb and the pinned
#           Rocky Linux image for a .rpm; it must be pinned by digest.
#   binary  if given, the file /usr/bin/f0-deception-agent must equal byte
#           for byte (the binary `make release` built).
#
# Every case runs twice: once with no systemd, and once with a directory
# /run/systemd/system, which is how the scripts decide systemd is running.
# In both, /usr/bin/systemctl is a stub that records its arguments, so the
# test sees each systemctl call and that none is made without systemd. The
# container engine is $CONTAINER_ENGINE, default docker; $CASES, if set,
# names the cases to run (default: all).
#
# This file also runs inside each container (--inside <case>).
set -eu

DEBIAN_IMAGE='debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
ROCKY_IMAGE='rockylinux/rockylinux:9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5'
CASES=${CASES:-fresh unreachable enrolled upgrade remove remove_beside_installer purge}

die() {
	echo "test-in-container: $*" >&2
	exit 2
}

# ---------------------------------------------------------------- inside --

inside() {
	case_name=$1
	bin=/usr/bin/f0-deception-agent
	unit=/usr/lib/systemd/system/f0-deception-agent.service
	conf=/etc/f0-deception-agent
	enroll=$conf/enroll.env
	state=/root/.f0-deception
	installer_unit=/etc/systemd/system/f0-deception-agent.service
	# Low entropy on purpose: a placeholder, never a credential.
	token=not-a-real-token
	log=/tmp/systemctl.log
	out=/tmp/package-output

	cat >/usr/bin/systemctl <<'EOF'
#!/bin/sh
echo "$*" >>/tmp/systemctl.log
case "$1" in is-enabled | is-active) exit 1 ;; esac
exit 0
EOF
	chmod 0755 /usr/bin/systemctl
	: >"$log"
	if [ "$SYSTEMD" = yes ]; then
		mkdir -p /run/systemd/system
	fi

	"case_$case_name"

	if [ "$SYSTEMD" = no ] && [ -s "$log" ]; then
		fail "systemctl was called with no systemd running: $(tr '\n' ';' <"$log")"
	fi
	ok "systemctl calls: $(tr '\n' ';' <"$log")"
}

ok() { echo "ok   [$FORMAT $case_name systemd=$SYSTEMD] $*"; }

fail() {
	echo "FAIL [$FORMAT $case_name systemd=$SYSTEMD] $*" >&2
	if [ -s "$out" ]; then
		echo "---- last package manager output:" >&2
		cat "$out" >&2
		echo "----" >&2
	fi
	exit 1
}

# pm <install|upgrade|remove|purge>: the package manager's own command, its
# output in $out, its status returned.
pm() {
	case "$FORMAT:$1" in
	deb:install | deb:upgrade) dpkg -i "$PKG" ;;
	deb:remove) dpkg -r f0-deception-agent ;;
	deb:purge) dpkg -P f0-deception-agent ;;
	rpm:install) rpm -i "$PKG" ;;
	rpm:upgrade) rpm -U --replacepkgs "$PKG" ;;
	rpm:remove) rpm -e f0-deception-agent ;;
	*) fail "no $1 for $FORMAT" ;;
	esac >"$out" 2>&1
}

must() {
	pm "$1" || fail "$1 exited non-zero"
	ok "$1 exited 0"
}

said() { grep -qF -- "$1" "$out" || fail "the output does not say: $1"; }
not_said() { if grep -qF -- "$1" "$out"; then fail "the output says: $1"; fi; }

# called <args>: with systemd, systemctl was called with exactly <args>.
# not_called <ERE>: no systemctl call matches it (anchor it: is-enabled
# only asks).
called() {
	if [ "$SYSTEMD" = yes ]; then
		grep -qxF -- "$1" "$log" || fail "systemctl $1 was not called"
	fi
}
not_called() {
	if grep -qE -- "$1" "$log"; then fail "systemctl was called: $(grep -E -- "$1" "$log")"; fi
}

perms() { stat -c '%a %U:%G' "$1"; }

write_enroll_file() {
	mkdir -m 0700 "$conf"
	(
		umask 077
		printf 'F0_AGENT_SERVER=https://console.example.test\nF0_AGENT_ENROLL_TOKEN=%s\n' "$token" >"$enroll"
	)
}

# fake_state: an enrolled agent's state, with a host-write record listing
# two planted files, which exist.
fake_state() {
	mkdir -m 0700 "$state" "$state/keys"
	(
		umask 077
		printf 'server_url: https://console.example.test\nagent_id: agent-placeholder\nagent_key: not-a-real-key\n' >"$state/agent.yaml"
		printf '{"version":1,"entries":[{"path":"/srv/bait/notes.txt","sha256":"%s","created":"2026-01-01T00:00:00Z","origin":"breadcrumb:b1","kind":"created"},{"path":"/opt/bait/key.txt","sha256":"%s","created":"2026-01-01T00:00:00Z","origin":"deployment:d1","kind":"created"}]}' \
			"$(printf '%064d' 0)" "$(printf '%064d' 0)" >"$state/keys/host-writes.json"
	)
	mkdir -p /srv/bait /opt/bait
	echo bait >/srv/bait/notes.txt
	echo bait >/opt/bait/key.txt
	sha256sum "$state/agent.yaml" "$state/keys/host-writes.json" >/tmp/state.sum
}

state_untouched() {
	sha256sum -c --quiet /tmp/state.sum || fail "the agent's state changed"
	ok "the state is untouched"
}

case_fresh() {
	must install
	"$bin" --version >/dev/null || fail "$bin --version failed"
	if [ -n "$WANT_SHA256" ]; then
		echo "$WANT_SHA256  $bin" | sha256sum -c --quiet || fail "$bin is not the binary make release built"
		ok "$bin is the release binary, byte for byte"
	fi
	[ -f "$unit" ] || fail "no $unit"
	grep -qxF 'ExecStart=/usr/bin/f0-deception-agent --package-managed' "$unit" || fail "the unit does not run the agent with --package-managed"
	[ "$(perms "$conf")" = "700 root:root" ] || fail "$conf is $(perms "$conf"), not 700 root:root"
	[ ! -e "$state" ] || fail "something was enrolled: $state exists"
	said "$enroll"
	said "f0-deception-agent --enroll-file $enroll"
	called daemon-reload
	not_called '^(enable|start|restart)'
	ok "installed, not enrolled, service left off, enrolment explained"
}

case_unreachable() {
	write_enroll_file
	must install
	[ -f "$enroll" ] || fail "the enrol file was removed after a failed enrolment"
	[ "$(perms "$enroll")" = "600 root:root" ] || fail "the enrol file is $(perms "$enroll")"
	[ ! -e "$state/agent.yaml" ] || fail "enrolled with no server"
	said "enrollment failed"
	said "f0-deception-agent --enroll-file $enroll"
	not_said "$token"
	called daemon-reload
	not_called '^(enable|start|restart)'
	ok "a failed enrolment keeps the file, names the cause, leaves the service off"
	# The printed retry reads the kept file; with no network it fails on the
	# network alone, and it still never prints the token.
	if HOME=/root "$bin" --enroll-file "$enroll" >"$out" 2>&1; then
		fail "enrolled with no network"
	fi
	said "enrollment failed"
	not_said "enroll file"
	not_said "$token"
	ok "the retry reads the kept file and fails only on the network"
}

case_enrolled() {
	fake_state
	mkdir -p /etc/systemd/system
	printf '[Service]\nExecStart=/opt/placeholder/f0-deception-agent-linux-amd64\n' >"$installer_unit"
	write_enroll_file
	must install
	state_untouched
	[ ! -e "$enroll" ] || fail "the enrol file was kept on an enrolled host"
	said "removed $enroll"
	not_said "enrollment failed"
	said "$installer_unit"
	said "f0-deception-agent --uninstall"
	said "systemctl enable --now f0-deception-agent"
	not_called '^(enable|start|restart|try-restart)'
	ok "an enrolled host is not enrolled again; the installer's unit is explained"
}

case_upgrade() {
	fake_state
	must install
	: >"$log"
	must upgrade
	state_untouched
	"$bin" --version >/dev/null || fail "$bin --version failed after the upgrade"
	called "try-restart f0-deception-agent"
	not_called '^(disable|enable|stop|start|restart)'
	ok "an upgrade keeps the state and restarts only a running service"
}

case_remove() {
	fake_state
	must install
	: >"$log"
	must remove
	[ ! -e "$bin" ] || fail "$bin is left"
	[ ! -e "$unit" ] || fail "$unit is left"
	state_untouched
	called "disable --now f0-deception-agent"
	if [ "$FORMAT" = rpm ]; then
		said "$state is kept"
		said "2 files"
	fi
	ok "remove leaves no binary or unit, stops the service, keeps the state"
}

# The one-line installer's unit overrides the packaged one, so the running
# service is the installer's: removing the package leaves it alone.
case_remove_beside_installer() {
	fake_state
	mkdir -p /etc/systemd/system
	printf '[Service]\nExecStart=/opt/placeholder/f0-deception-agent-linux-amd64\n' >"$installer_unit"
	must install
	: >"$log"
	must remove
	[ ! -e "$bin" ] || fail "$bin is left"
	[ -f "$installer_unit" ] || fail "$installer_unit was removed"
	state_untouched
	not_called '^(disable|stop)'
	said "the one-line installer's service was left as it was"
	ok "remove beside the one-line installer's unit leaves its service alone"
}

case_purge() {
	if [ "$FORMAT" = rpm ]; then
		ok "skipped: rpm has no purge (the remove case checks that the state is kept)"
		return
	fi
	fake_state
	must install
	: >"$log"
	must purge
	[ ! -e "$bin" ] || fail "$bin is left"
	[ ! -e "$state" ] || fail "$state is left"
	[ ! -e "$conf" ] || fail "$conf is left"
	said "2 files"
	said "retire"
	[ -f /srv/bait/notes.txt ] && [ -f /opt/bait/key.txt ] || fail "a file the record lists was deleted"
	called "disable --now f0-deception-agent"
	ok "purge removes the state, counts the listed files, deletes none of them"
}

if [ "${1:-}" = --inside ]; then
	inside "$2"
	exit 0
fi

# ------------------------------------------------------------------ host --

[ $# -ge 1 ] && [ $# -le 3 ] || die "usage: $0 <package.deb|package.rpm> [image@sha256:...] [binary]"
pkg=$1
[ -f "$pkg" ] || die "no package at $pkg"
case "$pkg" in
*.deb) pkg_format=deb image=${2:-$DEBIAN_IMAGE} ;;
*.rpm) pkg_format=rpm image=${2:-$ROCKY_IMAGE} ;;
*) die "$pkg is neither a .deb nor a .rpm" ;;
esac
case "$image" in
*@sha256:*) ;;
*) die "the image must be pinned by digest (name@sha256:...): $image" ;;
esac
want_sha256=
if [ -n "${3:-}" ]; then
	want_sha256=$(sha256sum "$3" | cut -d' ' -f1)
fi
engine=${CONTAINER_ENGINE:-docker}
pkg_abs=$(cd "$(dirname "$pkg")" && pwd)/$(basename "$pkg")
self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")

current=
cleanup() {
	if [ -n "$current" ]; then
		"$engine" rm -f "$current" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

failed=0
for c in $CASES; do
	for with_systemd in no yes; do
		current="f0-pkg-test-$$-$c-$with_systemd"
		if ! "$engine" run --rm --network none --name "$current" \
			-v "$pkg_abs:/pkg/$(basename "$pkg"):ro" \
			-v "$self:/test-in-container.sh:ro" \
			-e FORMAT="$pkg_format" -e SYSTEMD="$with_systemd" \
			-e PKG="/pkg/$(basename "$pkg")" -e WANT_SHA256="$want_sha256" \
			"$image" sh /test-in-container.sh --inside "$c"; then
			failed=$((failed + 1))
		fi
		current=
	done
done

if [ "$failed" -ne 0 ]; then
	echo "test-in-container: $failed of $(($(echo "$CASES" | wc -w) * 2)) runs FAILED for $(basename "$pkg") on $image" >&2
	exit 1
fi
echo "test-in-container: all runs passed for $(basename "$pkg") on $image"
