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
# package manager runs with HOME set to a decoy whose .f0-deception is a
# plain file, so an agent that took the caller's HOME, not /root, fails.
# The enrolment cases run fakeconsole.go (built here with `go build`) on the
# container's loopback address. A case that does not apply to the format
# prints SKIP and is not counted as a pass. The container engine is
# $CONTAINER_ENGINE, default docker; $CASES, if set, names the cases to run
# (default: all). $EXPECT_SKIPPED, if set (even empty), names the cases that
# must skip, in both modes, and no other may: CI sets it empty for a deb and
# to the deb-only cases for a rpm, so a case that skips by mistake fails.
#
# This file also runs inside each container (--inside <case>).
set -eu

DEBIAN_IMAGE='debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
ROCKY_IMAGE='rockylinux/rockylinux:9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5'
ALL_CASES='fresh dir_mode unreachable enrol enrol_beside_installer enrolled abort
upgrade upgrade_beside_installer remove remove_beside_installer purge purge_beside_installer
packaged_unit_copy'
CASES=${CASES:-$ALL_CASES}
SKIPPED=77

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
	caller_home=/tmp/caller-home
	console=http://127.0.0.1:8080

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
	mkdir "$caller_home"
	echo decoy >"$caller_home/.f0-deception"

	"case_$case_name"

	[ "$(cat "$caller_home/.f0-deception")" = decoy ] || fail "the caller's HOME was used"

	if [ "$SYSTEMD" = no ] && [ -s "$log" ]; then
		fail "systemctl was called with no systemd running: $(tr '\n' ';' <"$log")"
	fi
	ok "systemctl calls: $(tr '\n' ';' <"$log")"
}

ok() { echo "ok   [$FORMAT $case_name systemd=$SYSTEMD] $*"; }

skip() {
	echo "SKIP [$FORMAT $case_name systemd=$SYSTEMD] $*"
	exit "$SKIPPED"
}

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
# output in $out, its status returned, run with the decoy HOME.
pm() {
	case "$FORMAT:$1" in
	deb:install | deb:upgrade) HOME=$caller_home dpkg -i "$PKG" ;;
	deb:remove) HOME=$caller_home dpkg -r f0-deception-agent ;;
	deb:purge) HOME=$caller_home dpkg -P f0-deception-agent ;;
	rpm:install) HOME=$caller_home rpm -i "$PKG" ;;
	rpm:upgrade) HOME=$caller_home rpm -U --replacepkgs "$PKG" ;;
	rpm:remove) HOME=$caller_home rpm -e f0-deception-agent ;;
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

# write_enroll_file [server]: the operator's tooling writing enroll.env.
write_enroll_file() {
	[ -d "$conf" ] || mkdir -m 0700 "$conf"
	(
		umask 077
		printf 'F0_AGENT_SERVER=%s\nF0_AGENT_ENROLL_TOKEN=%s\n' "${1:-https://console.example.test}" "$token" >"$enroll"
	)
}

# operator_files: what may sit in /etc/f0-deception-agent at a removal: a
# leftover enroll.env and a file of the operator's own.
operator_files() {
	write_enroll_file
	echo note >"$conf/operator-note"
}

installer_unit_present() {
	mkdir -p /etc/systemd/system
	printf '[Service]\nExecStart=/opt/placeholder/f0-deception-agent-linux-amd64\n' >"$installer_unit"
}

# start_console: fakeconsole on the loopback address, accepting $token.
start_console() {
	[ -x /fakeconsole ] || fail "no /fakeconsole"
	/fakeconsole -listen 127.0.0.1:8080 -token "$token" -ready /tmp/console.ready >/tmp/console.log 2>&1 &
	i=0
	while [ ! -e /tmp/console.ready ]; do
		i=$((i + 1))
		[ "$i" -le 100 ] || fail "the fake console did not start: $(cat /tmp/console.log)"
		sleep 0.1
	done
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
	[ ! -e "$enroll" ] || fail "an enrol file appeared"
	said "$enroll"
	said "f0-deception-agent --enroll-file $enroll"
	called daemon-reload
	not_called '^(enable|start|restart)'
	ok "installed, not enrolled, service left off, enrolment explained"
}

# The operator's tooling made the directory first, loosely.
case_dir_mode() {
	mkdir -m 0755 "$conf"
	chown 1:1 "$conf"
	must install
	[ "$(perms "$conf")" = "700 root:root" ] || fail "$conf is $(perms "$conf"), not 700 root:root"
	ok "a directory made before the install is 0700 root after it"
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

# A successful enrolment: the state lands in /root/.f0-deception whatever
# HOME the package manager had, the file is removed, the service enabled.
case_enrol() {
	start_console
	write_enroll_file "$console"
	must install
	[ -f "$state/agent.yaml" ] || fail "no $state/agent.yaml after a successful enrolment"
	grep -qF agent-placeholder "$state/agent.yaml" || fail "$state/agent.yaml is not the fake console's identity"
	[ ! -e "$enroll" ] || fail "the enrol file was kept after a successful enrolment"
	said "enrolled; removed $enroll"
	not_said "$token"
	called daemon-reload
	called "enable --now f0-deception-agent"
	if [ "$SYSTEMD" = no ]; then
		said "systemd is not running"
	fi
	not_called '^(start|restart|try-restart)'
	ok "a successful enrolment saves the state under /root, removes the file, enables the service"
}

# Beside the one-line installer's unit the enrolment happens, but the
# service of that name is the installer's: the package does not enable it.
case_enrol_beside_installer() {
	installer_unit_present
	start_console
	write_enroll_file "$console"
	must install
	[ -f "$state/agent.yaml" ] || fail "no $state/agent.yaml after a successful enrolment"
	[ ! -e "$enroll" ] || fail "the enrol file was kept after a successful enrolment"
	not_called '^(enable|start|restart|try-restart)'
	said "f0-deception-agent --uninstall"
	said "not started"
	ok "an enrolment beside the installer's unit leaves its service alone and says what to run"
}

case_enrolled() {
	fake_state
	installer_unit_present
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

# dpkg's abort-* arguments to postinst undo a failed step; they must not
# enrol, print or call systemctl. rpm has no such arguments.
case_abort() {
	[ "$FORMAT" = deb ] || skip "rpm passes no abort arguments"
	must install
	write_enroll_file
	: >"$log"
	for a in abort-upgrade abort-remove abort-deconfigure; do
		HOME=$caller_home /var/lib/dpkg/info/f0-deception-agent.postinst "$a" 0.0.0 >"$out" 2>&1 || fail "postinst $a exited non-zero"
		[ ! -s "$out" ] || fail "postinst $a acted"
	done
	[ -f "$enroll" ] || fail "an abort removed the enrol file"
	[ ! -e "$state" ] || fail "an abort enrolled"
	[ ! -s "$log" ] || fail "an abort called systemctl"
	ok "postinst abort-* does nothing"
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

# Beside the one-line installer's unit an upgrade restarts nothing: that
# service is not the package's.
case_upgrade_beside_installer() {
	fake_state
	installer_unit_present
	must install
	: >"$log"
	must upgrade
	state_untouched
	not_called '^(try-restart|restart|start|enable|disable|stop)'
	ok "an upgrade beside the installer's unit leaves its service alone"
}

case_remove() {
	fake_state
	must install
	operator_files
	: >"$log"
	must remove
	[ ! -e "$bin" ] || fail "$bin is left"
	[ ! -e "$unit" ] || fail "$unit is left"
	state_untouched
	called "disable --now f0-deception-agent"
	[ -f "$enroll" ] && [ -f "$conf/operator-note" ] || fail "a removal deleted a file of the operator's in $conf"
	if [ "$FORMAT" = rpm ]; then
		said "$state is kept"
		said "2 files"
		said "$enroll, which holds an enrolment token, is kept too"
	fi
	ok "remove leaves no binary or unit, stops the service, keeps the state and the operator's files"
}

# The one-line installer's unit overrides the packaged one, so the running
# service is the installer's: removing the package leaves it alone.
case_remove_beside_installer() {
	fake_state
	installer_unit_present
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
	[ "$FORMAT" = deb ] || skip "rpm has no purge (the remove case checks that an erase keeps the state)"
	fake_state
	must install
	operator_files
	: >"$log"
	must purge
	[ ! -e "$bin" ] || fail "$bin is left"
	[ ! -e "$state" ] || fail "$state is left"
	[ ! -e "$conf" ] || fail "$conf is left"
	said "2 files"
	said "retire"
	[ -f /srv/bait/notes.txt ] && [ -f /opt/bait/key.txt ] || fail "a file the record lists was deleted"
	called "disable --now f0-deception-agent"
	ok "purge removes the state and $conf with what was in it, counts the listed files, deletes none of them"
}

# Beside the one-line installer's unit the state is that service's: purge
# removes /etc/f0-deception-agent only, and says why the state stays.
case_purge_beside_installer() {
	[ "$FORMAT" = deb ] || skip "rpm has no purge"
	fake_state
	installer_unit_present
	must install
	operator_files
	: >"$log"
	must purge
	[ ! -e "$bin" ] || fail "$bin is left"
	[ ! -e "$conf" ] || fail "$conf is left"
	state_untouched
	said "$state is kept"
	not_called '^(disable|stop)'
	ok "purge beside the installer's unit keeps its state and service"
}

# A copy of the packaged unit in /etc/systemd/system, as `systemctl edit
# --full` writes, runs the agent with --package-managed: it is the
# package's own unit, not the one-line installer's. An upgrade restarts the
# service, a removal stops it, and dpkg's purge (which runs the removal
# first) removes the state; rpm's erase keeps it.
case_packaged_unit_copy() {
	fake_state
	must install
	mkdir -p /etc/systemd/system
	sed 's|^Environment=HOME=/root$|&\nEnvironment=HTTPS_PROXY=http://192.0.2.10:3128|' "$unit" >"$installer_unit"
	grep -qxF 'Environment=HTTPS_PROXY=http://192.0.2.10:3128' "$installer_unit" || fail "the copy was not edited"
	: >"$log"
	must upgrade
	state_untouched
	not_said "one-line installer"
	called "try-restart f0-deception-agent"
	not_called '^(disable|enable|stop|start|restart)'
	ok "an upgrade beside a copy of the packaged unit restarts a running service"
	: >"$log"
	if [ "$FORMAT" = deb ]; then
		must purge
		[ ! -e "$state" ] || fail "$state is left"
		said "purged $conf and $state"
	else
		must remove
		state_untouched
		said "$state is kept"
	fi
	[ ! -e "$bin" ] || fail "$bin is left"
	not_said "one-line installer"
	called "disable --now f0-deception-agent"
	ok "a removal beside a copy of the packaged unit stops the service"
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
here=$(cd "$(dirname "$0")" && pwd)
self=$here/$(basename "$0")

current=
scratch=
cleanup() {
	if [ -n "$current" ]; then
		"$engine" rm -f "$current" >/dev/null 2>&1 || true
	fi
	if [ -n "$scratch" ]; then
		rm -rf "$scratch"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

scratch=$(mktemp -d)
(cd "$here" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$scratch/fakeconsole" fakeconsole.go) || die "cannot build fakeconsole.go (go is needed)"

passed=0 skipped=0 failed=0
skipped_runs='' expected_skips=''
for c in $CASES; do
	for with_systemd in no yes; do
		current="f0-pkg-test-$$-$c-$with_systemd"
		rc=0
		"$engine" run --rm --network none --name "$current" \
			-v "$pkg_abs:/pkg/$(basename "$pkg"):ro" \
			-v "$self:/test-in-container.sh:ro" \
			-v "$scratch/fakeconsole:/fakeconsole:ro" \
			-e FORMAT="$pkg_format" -e SYSTEMD="$with_systemd" \
			-e PKG="/pkg/$(basename "$pkg")" -e WANT_SHA256="$want_sha256" \
			"$image" sh /test-in-container.sh --inside "$c" || rc=$?
		case "$rc" in
		0) passed=$((passed + 1)) ;;
		"$SKIPPED") skipped=$((skipped + 1)) skipped_runs="$skipped_runs $c" ;;
		*) failed=$((failed + 1)) ;;
		esac
		case " ${EXPECT_SKIPPED:-} " in
		*" $c "*) expected_skips="$expected_skips $c" ;;
		esac
		current=
	done
done

if [ -n "${EXPECT_SKIPPED+set}" ] && [ "$skipped_runs" != "$expected_skips" ]; then
	echo "test-in-container: the runs that skipped were [${skipped_runs# }], not the expected [${expected_skips# }]" >&2
	failed=$((failed + 1))
fi
summary="$passed passed, $skipped skipped, $failed FAILED for $(basename "$pkg") on $image"
if [ "$failed" -ne 0 ] || [ "$passed" -eq 0 ]; then
	echo "test-in-container: $summary" >&2
	exit 1
fi
echo "test-in-container: $summary"
