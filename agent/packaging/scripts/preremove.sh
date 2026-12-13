#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Before the package's files are removed: dpkg's prerm (remove, or upgrade
# <new version>) and rpm's %preun (0 on an erase, 1 or more on an upgrade).
# Only a removal stops the service, and only the package's own; an upgrade
# leaves it to postinstall's try-restart.
set -e

unit=f0-deception-agent
installer_unit=/etc/systemd/system/f0-deception-agent.service

case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac

say() { echo "f0-deception-agent: $*"; }

# The one-line installer's unit overrides the packaged one, so the service
# by this name is the installer's, running a binary outside the package:
# not the package's to stop.
if [ -e "$installer_unit" ]; then
	say "$installer_unit exists: the one-line installer's service was left as it was"
	exit 0
fi

if [ -d /run/systemd/system ]; then
	systemctl disable --now "$unit" || say "systemctl disable --now $unit failed"
fi
