#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Before the package's files are removed: dpkg's prerm (remove, or upgrade
# <new version>) and rpm's %preun (0 on an erase, 1 or more on an upgrade).
# Only a removal stops the service; an upgrade leaves it to postinstall's
# try-restart.
set -e

unit=f0-deception-agent
installer_unit=/etc/systemd/system/f0-deception-agent.service

case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac

say() { echo "f0-deception-agent: $*"; }

if [ -d /run/systemd/system ]; then
	systemctl disable --now "$unit" || say "systemctl disable --now $unit failed"
	if [ -e "$installer_unit" ]; then
		# That unit overrides the packaged one, so it is the service just
		# stopped. It runs a binary outside the package.
		say "stopped and disabled the service of $installer_unit (the one-line installer's); to run it again: systemctl enable --now $unit"
	fi
fi
