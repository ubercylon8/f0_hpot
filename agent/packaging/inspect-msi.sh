#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Prints the tables of the agent's MSI that matter, and fails when the MSI
# is not the one f0-deception-agent.wxs describes or carries what it must
# never carry:
#
#   - the payload is not exactly f0_hpot/f0-deception-agent.exe, the
#     release binary the MSI was built from (its sha256 is the second
#     argument), or the File table does not name it, at its size;
#   - a stream other than the cabinet and the summary information, or a
#     row in Binary or Icon;
#   - the service (ServiceInstall: LocalSystem, automatic, run with
#     --package-managed), its control (stopped and removed on uninstall;
#     started on install only by the AgentStart component, whose
#     condition is an enrolment by this install or an earlier one), the
#     enrolment custom action (deferred, as SYSTEM, the installed exe with
#     --package-managed --server "[SERVER]" --enroll-file
#     "[ENROLL_TOKEN_FILE]", after
#     InstallFiles, only when SERVER and ENROLL_TOKEN_FILE are given on a
#     first install), the launch conditions and their registry searches,
#     the 64-bit template: any of these not exactly as written below
#     (wixl drops what it does not know and still exits 0);
#   - a default for SERVER or ENROLL_TOKEN_FILE in the Property table;
#   - in any table, the summary information or the stream list:
#     F0_AGENT_ENROLL_TOKEN= or F0_AGENT_SERVER= with a value, a string
#     shaped like an enrolment token or an API key (f0et_ or f0k_ and 20 or
#     more characters), a URL other than the homepage, or an -enroll or
#     -server argument outside the one custom action checked above;
#   - in the exe: a value or a token-shaped string as above (its usage
#     text names the flags, so not the argument check).
#
# Usage: inspect-msi.sh <package.msi> <sha256 of the exe it was built from>
#
# Needs msiinfo and msiextract (msitools). Run it through
# `in-container.sh inspect`, which runs it in the pinned wixl image. A
# found value is never printed: only what was found, and in which table;
# the tables themselves are printed only when nothing was found.
set -eu

HOMEPAGE='https://github.com/ubercylon8/f0_hpot'
EXE=f0_hpot/f0-deception-agent.exe
TOKEN_RE='f0(et|k)_[A-Za-z0-9_-]{20,}'
ARGUMENT_RE="(^|[^A-Za-z0-9_-])-{1,2}(enroll|server)([\"'=[:space:]]|\$)"
URL_RE='[A-Za-z][A-Za-z0-9+.-]*://'

die() {
	echo "inspect-msi: $*" >&2
	exit 2
}

[ $# -eq 2 ] || die "usage: $0 <package.msi> <sha256 of the exe it was built from>"
msi=$1 want_sha256=$2
name=$(basename "$msi")
[ -f "$msi" ] || die "no MSI at $msi"
case "$want_sha256" in
*[!0-9a-f]*) die "not a sha256: $want_sha256" ;;
esac
[ "${#want_sha256}" -eq 64 ] || die "not a sha256: $want_sha256"
for tool in msiinfo msiextract; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool (msitools) is needed to inspect $name"
done

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT TERM
tables=$scratch/tables
mkdir "$tables" "$scratch/payload"

problems=0
problem() {
	echo "inspect-msi: $name: $*" >&2
	problems=$((problems + 1))
}

# Each command's output goes to a file first, so a command that fails
# stops the script instead of leaving an empty table that passes. msiinfo
# ends rows with CRLF.
msiinfo tables "$msi" >"$scratch/names"
[ -s "$scratch/names" ] || die "$name lists no tables"
while IFS= read -r table; do
	case "$table" in
	_SummaryInformation) continue ;;
	'' | *[!A-Za-z0-9_.]*) die "$name has a table whose name is not a plain word" ;;
	esac
	msiinfo export "$msi" "$table" >"$scratch/raw"
	tr -d '\r' <"$scratch/raw" >"$tables/$table"
done <"$scratch/names"
msiinfo suminfo "$msi" >"$scratch/raw"
tr -d '\r' <"$scratch/raw" >"$scratch/summary information"
msiinfo streams "$msi" >"$scratch/raw"
tr -d '\r' <"$scratch/raw" >"$scratch/stream list"
msiextract -C "$scratch/payload" "$msi" >/dev/null

# rows <table>: its rows, without the three header lines; none when the
# MSI has no such table.
rows() {
	if [ -f "$tables/$1" ]; then
		tail -n +4 "$tables/$1"
	fi
}

# expect <table> <row>...: the table holds exactly these rows, in any order.
expect() {
	table=$1
	shift
	if [ $# -eq 0 ]; then
		: >"$scratch/want"
	else
		printf '%s\n' "$@" | LC_ALL=C sort >"$scratch/want"
	fi
	rows "$table" | LC_ALL=C sort >"$scratch/got"
	cmp -s "$scratch/want" "$scratch/got" || problem "its $table table is not the one f0-deception-agent.wxs makes"
}

# has <table> <row>: the table holds this row.
has() {
	rows "$1" | grep -q -x -F -e "$2" || problem "its $1 table lacks the row $(printf '%s' "$2" | cut -f1)"
}

T=$(printf '\t')
GUID_EXE='{3A9E7F10-4B2C-4D8E-A1F5-6C0B9D2E8F73}'
GUID_START='{9B2D4E61-7C3A-4F0E-B8D5-1E6A2C9F4B07}'
ENROLL_CONDITION='SERVER AND ENROLL_TOKEN_FILE AND NOT Installed AND NOT AGENT_ENROLLED AND NOT REMOVE'
START_CONDITION='(SERVER AND ENROLL_TOKEN_FILE) OR AGENT_ENROLLED'
INSTALLER_SERVICE_CONDITION='Installed OR WIX_UPGRADE_DETECTED OR SAME_VERSION_INSTALLED OR NOT EXISTING_SERVICE_IMAGE'
SAME_VERSION_CONDITION='Installed OR NOT SAME_VERSION_INSTALLED'
UPGRADE_CODE='{6F3B1C2E-8D4A-4B7E-9C1F-2A5D0E7B3C41}'

# The payload: one file, the release exe.
find "$scratch/payload" ! -type d | sed "s#^$scratch/payload/##" >"$scratch/payload list"
if [ "$(cat "$scratch/payload list")" != "$EXE" ]; then
	problem "its payload is not exactly $EXE"
fi
size=''
if [ -f "$scratch/payload/$EXE" ] && [ ! -L "$scratch/payload/$EXE" ]; then
	got_sha256=$(sha256sum "$scratch/payload/$EXE" | cut -d' ' -f1)
	size=$(wc -c <"$scratch/payload/$EXE" | tr -d ' ')
	if [ "$got_sha256" = "$want_sha256" ]; then
		mv "$scratch/payload/$EXE" "$scratch/exe"
	else
		problem "$EXE is not the exe the MSI was built from (sha256 $got_sha256)"
	fi
else
	problem "$EXE did not unpack as a file"
fi
expect File "AgentExeFile${T}AgentExe${T}f0-deception-agent.exe${T}${size}${T}${T}${T}512${T}1"
expect Directory \
	"INSTALLDIR${T}ProgramFiles64Folder${T}f0_hpot" \
	"ProgramFiles64Folder${T}TARGETDIR${T}." \
	"TARGETDIR${T}${T}SourceDir"
expect Binary
expect Icon
printf 'agent.cab\n\005SummaryInformation\n' | LC_ALL=C sort >"$scratch/want"
LC_ALL=C sort "$scratch/stream list" >"$scratch/got"
cmp -s "$scratch/want" "$scratch/got" || problem "it holds a stream other than agent.cab and the summary information"

# The service, its control, the enrolment and when the service starts.
expect ServiceInstall "AgentService${T}f0-deception-agent${T}f0_hpot deception agent${T}16${T}2${T}1${T}${T}${T}LocalSystem${T}${T}--package-managed${T}AgentExe${T}f0_hpot deception agent"
expect ServiceControl \
	"AgentServiceControl${T}f0-deception-agent${T}160${T}${T}1${T}AgentExe" \
	"AgentServiceStart${T}f0-deception-agent${T}1${T}${T}0${T}AgentStart"
# The whole table, the ExeCommand to the character: a quote in a property
# can close its quoted argument and append flags. The agent refuses a flag
# given twice (parseFlags in agent/main.go), and under --package-managed
# refuses --install and --uninstall, so every flag it could act on is
# either here already or refused: each must be given here, and once.
expect CustomAction "Enroll${T}3090${T}AgentExeFile${T}--package-managed --server \"[SERVER]\" --enroll-file \"[ENROLL_TOKEN_FILE]\"${T}"
has InstallExecuteSequence "InstallFiles${T}${T}4000"
has InstallExecuteSequence "Enroll${T}${ENROLL_CONDITION}${T}4001"
has InstallExecuteSequence "InstallServices${T}VersionNT${T}5800"
has InstallExecuteSequence "StartServices${T}VersionNT${T}5900"
if rows Component | grep -q -v -x -F \
	-e "AgentExe${T}${GUID_EXE}${T}INSTALLDIR${T}256${T}${T}AgentExeFile" \
	-e "AgentStart${T}${GUID_START}${T}INSTALLDIR${T}260${T}${START_CONDITION}${T}$(rows Registry | grep -F "${T}Enrolled${T}" | cut -f1)"; then
	problem "its Component table is not the one f0-deception-agent.wxs makes"
fi
[ "$(rows Component | wc -l)" -eq 2 ] || problem "its Component table does not hold exactly AgentExe and AgentStart"
# The enrolled marker (written with AgentStart, and by the enrolled agent
# itself, enrolled_marker.go), and its key deleted when AgentExe, always
# installed, is removed: the agent's value goes with the package.
if ! rows Registry | grep -q -x -E "reg[0-9A-F]{32}${T}2${T}Software\\\\f0_hpot\\\\agent${T}Enrolled${T}#1${T}AgentStart" ||
	! rows Registry | grep -q -x -E "reg[0-9A-F]{32}${T}2${T}Software\\\\f0_hpot\\\\agent${T}-${T}${T}AgentExe" ||
	[ "$(rows Registry | wc -l)" -ne 2 ]; then
	problem "its Registry table is not the one f0-deception-agent.wxs makes"
fi
expect LaunchCondition \
	"NOT WIX_DOWNGRADE_DETECTED${T}A newer version of the f0_hpot deception agent is installed." \
	"${SAME_VERSION_CONDITION}${T}Another build of this version of the f0_hpot deception agent is installed: uninstall it first, or install a later version." \
	"${INSTALLER_SERVICE_CONDITION}${T}A service named f0-deception-agent exists that this package did not install. Run f0-deception-agent --uninstall (the agent's state is kept), install this package without SERVER, then run: icacls \"%PROGRAMDATA%\\f0-deception\" /setowner *S-1-5-32-544 /T and sc start f0-deception-agent"
# An earlier version is upgraded; another build of this one (a new
# ProductCode, the same ProductVersion) is detected, and refused by name.
product_version=$(rows Property | sed -n "s/^ProductVersion${T}//p")
expect Upgrade \
	"${UPGRADE_CODE}${T}${T}${product_version}${T}${T}1${T}${T}WIX_UPGRADE_DETECTED" \
	"${UPGRADE_CODE}${T}${product_version}${T}${T}${T}2${T}${T}WIX_DOWNGRADE_DETECTED" \
	"${UPGRADE_CODE}${T}${product_version}${T}${product_version}${T}${T}770${T}${T}SAME_VERSION_INSTALLED"
expect AppSearch \
	"EXISTING_SERVICE_IMAGE${T}ExistingService" \
	"AGENT_ENROLLED${T}Enrolled"
expect RegLocator \
	"ExistingService${T}2${T}SYSTEM\\CurrentControlSet\\Services\\f0-deception-agent${T}ImagePath${T}18" \
	"Enrolled${T}2${T}Software\\f0_hpot\\agent${T}Enrolled${T}18"
grep -q -x -F -e 'Template: x64;1033' "$scratch/summary information" || problem "it is not a 64-bit package (Template x64;1033)"
if rows Property | cut -f1 | grep -q -x -E -e 'SERVER|ENROLL_TOKEN_FILE'; then
	problem "its Property table gives SERVER or ENROLL_TOKEN_FILE a value: they come from the msiexec command line only"
fi

# where <file>: how a problem names the file.
where() {
	case "$1" in
	"$tables"/*) echo "its ${1#"$tables/"} table" ;;
	"$scratch/exe") echo "$EXE" ;;
	"$scratch/payload"/*) echo "${1#"$scratch/payload/"}" ;;
	*) echo "its ${1#"$scratch/"}" ;;
	esac
}

# found <regex> <file>: whether the file holds a match. A grep error stops
# the script.
found() {
	rc=0
	grep -q -a -E -e "$1" "$2" || rc=$?
	[ "$rc" -le 1 ] || die "cannot search $(where "$2")"
	[ "$rc" -eq 0 ]
}

# search <file> [exe]
search() {
	if found 'F0_AGENT_ENROLL_TOKEN=[^<[:space:]]' "$1"; then
		problem "$(where "$1") holds F0_AGENT_ENROLL_TOKEN= with a value"
	fi
	if found 'F0_AGENT_SERVER=[^<[:space:]]' "$1"; then
		problem "$(where "$1") holds F0_AGENT_SERVER= with a value"
	fi
	if found "$TOKEN_RE" "$1"; then
		problem "$(where "$1") holds a string shaped like an enrolment token or API key (f0et_/f0k_)"
	fi
	# The exe's usage text names the flags and its help a URL scheme.
	[ "${2:-}" != exe ] || return 0
	# The homepage, in the Property table, is the one URL allowed.
	rc=0
	grep -a -v -x -F -e "ARPURLINFOABOUT${T}${HOMEPAGE}" "$1" >"$scratch/others" || rc=$?
	[ "$rc" -le 1 ] || die "cannot search $(where "$1")"
	if found "$URL_RE" "$scratch/others"; then
		problem "$(where "$1") holds a URL other than the homepage"
	fi
	# The custom action's one row is checked whole above.
	if [ "$1" != "$tables/CustomAction" ] && found "$ARGUMENT_RE" "$1"; then
		problem "$(where "$1") holds an -enroll or -server argument"
	fi
}

for table in "$tables"/*; do
	search "$table"
done
search "$scratch/summary information"
search "$scratch/stream list"
if [ -f "$scratch/exe" ]; then
	search "$scratch/exe" exe
fi
# Anything else that unpacked (it was a problem above) is searched whole.
find "$scratch/payload" -type f >"$scratch/rest"
while IFS= read -r f; do
	search "$f"
done <"$scratch/rest"

if [ "$problems" -ne 0 ]; then
	echo "inspect-msi: $name: $problems problem(s)" >&2
	exit 1
fi
# Printed only now: a table with a problem may hold a value.
echo "== $name: summary information"
cat "$scratch/summary information"
for table in Property ServiceInstall ServiceControl CustomAction LaunchCondition File; do
	echo "== $name: $table"
	rows "$table"
done
echo "inspect-msi: $name holds the release exe; the service, its control and the enrolment action are as written; no default SERVER or ENROLL_TOKEN_FILE, enrolment value, token, key, URL or command line"
