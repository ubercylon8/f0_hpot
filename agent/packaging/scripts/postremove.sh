#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# After the package's files are removed: dpkg's postrm (remove, purge,
# upgrade, ...) and rpm's %postun (0 on an erase, 1 or more on an upgrade).
#
# dpkg's purge removes /etc/f0-deception-agent and the agent's state,
# /root/.f0-deception. The state's keys/host-writes.json lists the files the
# agent wrote on this host (breadcrumbs, deployments, planted credentials):
# this script counts them and never deletes them. Beside the one-line
# installer's unit, whose agent uses the same state, purge keeps the state.
# rpm has no purge, so an erase keeps the state.
set -e

conf_dir=/etc/f0-deception-agent
installer_unit=/etc/systemd/system/f0-deception-agent.service
state_dir=/root/.f0-deception
host_writes=$state_dir/keys/host-writes.json

say() { echo "f0-deception-agent: $*"; }

# installer_owns_unit: $installer_unit is the one-line installer's
# (f0-deception-agent --install), whose ExecStart never holds
# --package-managed. A unit there whose ExecStart does (a copy of the
# packaged unit, as `systemctl edit --full` writes) is the package's own.
# The file is read as data.
installer_owns_unit() {
	[ -e "$installer_unit" ] && ! grep -q -e '^[[:space:]]*ExecStart=.*--package-managed' "$installer_unit"
}

# listed: how many files host-writes.json lists. It is one line of JSON in
# which "path": appears once per entry and nowhere else (a quote inside a
# value is escaped, \").
listed() {
	if [ -f "$host_writes" ]; then
		awk '{ n += gsub(/"path":/, "") } END { print n + 0 }' "$host_writes"
	else
		echo 0
	fi
}

daemon_reload() {
	if [ -d /run/systemd/system ]; then
		systemctl daemon-reload || say "systemctl daemon-reload failed"
	fi
}

case "$1" in
remove)
	daemon_reload
	;;
purge)
	daemon_reload
	if installer_owns_unit; then
		# The one-line installer's service, left running by preremove, uses
		# the same state: removing it would cost that agent its identity
		# and its record of the files it wrote.
		rm -rf "$conf_dir"
		say "purged $conf_dir; $state_dir is kept: $installer_unit (the one-line installer's) runs an agent that uses it"
		exit 0
	fi
	n=$(listed)
	if [ "$n" -gt 0 ]; then
		say "WARNING: $host_writes lists $n files the agent wrote on this host; they are not deleted and stay where they are"
		say "retire the agent's breadcrumbs and deployments in the console before purging an agent; remove what remains by hand"
	fi
	rm -rf "$conf_dir" "$state_dir"
	say "purged $conf_dir and $state_dir"
	;;
0)
	daemon_reload
	if [ -d "$state_dir" ]; then
		say "$state_dir is kept (rpm has no purge): it holds the agent's identity, and $host_writes lists $(listed) files the agent wrote on this host"
		say "to forget this agent, retire its breadcrumbs and deployments in the console, then remove $state_dir by hand"
	fi
	if [ -e "$conf_dir/enroll.env" ]; then
		say "$conf_dir/enroll.env, which holds an enrolment token, is kept too; remove it by hand"
	fi
	;;
*) ;;
esac
