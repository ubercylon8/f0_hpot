#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# After the package is unpacked: dpkg's postinst (configure [<old version>])
# and rpm's %post (1 on an install, 2 or more on an upgrade).
#
# Enrols only from /etc/f0-deception-agent/enroll.env, which the operator's
# tooling writes and the package does not own. The file is data: only the
# agent reads it, with a strict parser; this script never sources it. The
# service is enabled only after an enrolment succeeds, and a failed one
# leaves the package installed (exit 0), the file kept for a retry and the
# service off. No network call is made here but the agent's enrolment.
set -e

unit=f0-deception-agent
bin=/usr/bin/f0-deception-agent
conf_dir=/etc/f0-deception-agent
enroll_file=$conf_dir/enroll.env
state_file=/root/.f0-deception/agent.yaml
installer_unit=/etc/systemd/system/f0-deception-agent.service

upgrade=
case "$1" in
configure) upgrade=${2:+yes} ;;
[0-9]*)
	if [ "$1" -ge 2 ]; then
		upgrade=yes
	fi
	;;
# dpkg's abort-* arguments: nothing to undo. abort-remove comes only when
# prerm fails, which it cannot: its systemctl call is never fatal.
*) exit 0 ;;
esac

say() { echo "f0-deception-agent: $*"; }

# installer_owns_unit: $installer_unit is the one-line installer's
# (f0-deception-agent --install), whose ExecStart never holds
# --package-managed. A unit there whose ExecStart does (a copy of the
# packaged unit, as `systemctl edit --full` writes) is the package's own.
# The file is read as data.
installer_owns_unit() {
	[ -e "$installer_unit" ] && ! grep -q -e '^[[:space:]]*ExecStart=.*--package-managed' "$installer_unit"
}

systemd_running() { [ -d /run/systemd/system ]; }

retry_hint() {
	if [ -n "$installer" ]; then
		say "to enrol, run as root: HOME=/root $bin --enroll-file $enroll_file && rm -f $enroll_file"
	else
		say "to enrol, run as root: HOME=/root $bin --enroll-file $enroll_file && rm -f $enroll_file && systemctl enable --now $unit"
	fi
}

# The operator's tooling may have made the directory before the package
# did; dpkg keeps an existing directory's owner and mode.
if [ -d "$conf_dir" ]; then
	chown 0:0 "$conf_dir"
	chmod 0700 "$conf_dir"
fi

# The unit file is new or changed.
if systemd_running; then
	systemctl daemon-reload || say "systemctl daemon-reload failed"
fi

# The one-line installer's unit (f0-deception-agent --install) is in
# /etc/systemd/system, which takes precedence over the packaged unit. The
# service of that name is then the installer's, and this script never
# starts, restarts or enables it.
installer=
if installer_owns_unit; then
	installer=yes
	say "$installer_unit, written by the one-line installer (--install), overrides the packaged unit: the service runs the binary that file names, not $bin"
	say "to switch to the package, run as root: f0-deception-agent --uninstall, then systemctl enable --now $unit (the agent's state in /root/.f0-deception is kept)"
fi

if [ -e "$state_file" ]; then
	# Enrolled already (by an earlier package or the one-line installer):
	# enrolling again would replace the agent's identity.
	if [ -e "$enroll_file" ]; then
		rm -f "$enroll_file"
		say "the agent is already enrolled; removed $enroll_file without using it"
	fi
	if [ -n "$upgrade" ] && [ -z "$installer" ] && systemd_running; then
		# Restarts the service only if it is running.
		systemctl try-restart "$unit" || say "systemctl try-restart $unit failed"
	fi
	if ! systemd_running; then
		say "systemd is not running: start $bin --package-managed with this host's init system"
	elif [ -z "$installer" ] && ! systemctl is-enabled --quiet "$unit" 2>/dev/null; then
		say "the agent is enrolled; to start it, run as root: systemctl enable --now $unit"
	fi
	exit 0
fi

if [ -e "$enroll_file" ]; then
	say "enrolling with $enroll_file"
	# The agent prints its reason for a failure on stderr, never the token.
	if HOME=/root "$bin" --enroll-file "$enroll_file"; then
		rm -f "$enroll_file"
		say "enrolled; removed $enroll_file"
		if [ -n "$installer" ]; then
			say "the service was not started: $installer_unit is the one-line installer's (see above)"
		elif systemd_running; then
			systemctl enable --now "$unit" || say "systemctl enable --now $unit failed; see systemctl status $unit"
		else
			say "systemd is not running: start $bin --package-managed with this host's init system"
		fi
	else
		say "enrollment did not succeed (the reason is above); $enroll_file is kept and the service is left off"
		retry_hint
	fi
	exit 0
fi

say "not enrolled; the service is left off"
say "to enrol, write $enroll_file (owned by root, mode 0600) with two lines:"
say "  F0_AGENT_SERVER=<console URL>"
say "  F0_AGENT_ENROLL_TOKEN=<one-time enrolment token>"
retry_hint
