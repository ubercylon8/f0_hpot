#!/bin/sh
# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# Proves every rule in .semgrep.yml can fail. Run from the repository root.
#   1. each rule (without its `paths:` scope) matches every annotated line of
#      its fixture and no other (semgrep --test);
#   2. for each rule, a violation written into a real directory the rule
#      covers fails the scan, under that rule's id;
#   3. the tree as it stands passes the scan.
# A rule without a fixture fails step 1; a rule without a canary fails step 2.
set -eu

fixtures=scripts/ci/semgrep-fixtures
work=$(mktemp -d)
canaries="apps/gateway/src/__semgrep_canary.ts apps/api/src/__semgrep_canary.ts agent/internal/sensors/__semgrep_canary.go agent/internal/sensors/shell_semgrep_canary.go agent/internal/hostwrite/__semgrep_canary.go agent/internal/deploy/__semgrep_canary.go agent/internal/winevt/__semgrep_canary.go"

cleanup() {
  # shellcheck disable=SC2086
  rm -f $canaries
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

rule_ids() {
  sed -n 's/^  - id: //p' .semgrep.yml
}

# The rules whose id matches the pattern $1, without their `paths:` blocks:
# this semgrep version applies `paths:` to the temporary directory too. Step 2
# is what proves the real `paths:` scope covers the real directories.
rules_matching() {
  awk -v want="$1" '
    BEGIN { print "rules:" }
    /^  - id: / { keep = ($0 ~ ("^  - id: (" want ")$")); inpaths = 0 }
    /^    paths:$/ { inpaths = 1; next }
    inpaths && /^      / { next }
    { inpaths = 0 }
    keep { print }
  ' .semgrep.yml
}

# 1. semgrep --test pairs <name>.yml with every <name>.<ext> beside it.
#    group: fixture name, then the pattern of the rule ids it holds.
covered=""
while read -r name pattern; do
  [ -n "$name" ] || continue
  rules_matching "$pattern" > "$work/$name.yml"
  found=0
  for fixture in "$fixtures/$name".*; do
    [ -f "$fixture" ] || continue
    cp "$fixture" "$work/"
    found=1
  done
  if [ "$found" -ne 1 ]; then
    echo "FAIL: no fixture $fixtures/$name.* for the rules $pattern" >&2
    exit 1
  fi
  covered="$covered $(sed -n 's/^  - id: //p' "$work/$name.yml" | tr '\n' ' ')"
done <<'GROUPS'
gateway gateway-[a-z-]*
api no-string-sql-concat|no-plaintext-http-urls-in-api
sensors sensors-no-[a-z-]*
winevt winevt-[a-z-]*
shell shell-no-[a-z-]*
secrets no-hardcoded-secrets
GROUPS

for id in $(rule_ids); do
  case " $covered " in
    *" $id "*) ;;
    *) echo "FAIL: rule $id has no fixture group in scripts/ci/semgrep-test.sh" >&2; exit 1 ;;
  esac
  for name in gateway api sensors winevt secrets shell; do
    if grep -q "^  - id: $id\$" "$work/$name.yml" && ! grep -q "ruleid: .*$id" "$fixtures/$name".*; then
      echo "FAIL: no fixture line is annotated 'ruleid: $id'" >&2
      exit 1
    fi
  done
done

semgrep --test "$work"
echo "ok: fixture annotations match for every rule"

# 2. One violation per rule, written into a directory the rule covers, must
#    fail the scan of that directory and be reported under that rule.
canary() {
  id=$1 file=$2 dir=$3 body=$4
  printf '%b' "$body" > "$file"
  status=0
  semgrep scan --config .semgrep.yml --error --quiet --json "$dir" > "$work/canary.json" 2>/dev/null || status=$?
  rm -f "$file"
  if [ "$status" -ne 1 ]; then
    echo "FAIL: expected findings (exit 1) for a $id violation in $dir, got exit $status" >&2
    exit 1
  fi
  if ! grep -q "\"check_id\": *\"[^\"]*$id\"" "$work/canary.json"; then
    echo "FAIL: the violation in $dir was not reported as $id" >&2
    exit 1
  fi
  echo "ok: canary for $id in $dir fails the scan"
  seen="$seen $id"
}

seen=""
canary gateway-no-dangerous-import apps/gateway/src/__semgrep_canary.ts apps/gateway/src \
  'import { spawn } from "child_process";\nexport const canary = spawn;\n'
canary gateway-no-eval apps/gateway/src/__semgrep_canary.ts apps/gateway/src \
  'export const canary = (text: string): unknown => eval(text);\n'
canary gateway-no-process-escape apps/gateway/src/__semgrep_canary.ts apps/gateway/src \
  'export const canary = (): unknown => process.binding("fs");\n'
canary sensors-no-exec-in-handler agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "os/exec"\n\nfunc canary() error { return exec.Command("id").Run() }\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net"\n\nfunc canary() { _, _ = net.Dial("tcp", "127.0.0.1:1") }\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net"\n\nfunc canary() { _, _ = net.LookupHost("example.test") }\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net"\n\nvar canary = &net.Resolver{PreferGo: true}\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net/smtp"\n\nvar canary = smtp.SendMail\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net"\n\nfunc canary() { _, _ = net.ListenPacket("udp", "127.0.0.1:0") }\n'
canary sensors-no-outbound-connection agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net"\n\nfunc canary(c *net.UDPConn, a *net.UDPAddr) { _, _ = c.WriteToUDP(nil, a) }\n'
# The host writer and the deployments run nothing and dial nothing either.
canary sensors-no-exec-in-handler agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "os/exec"\n\nfunc canary() error { return exec.Command("id").Run() }\n'
canary sensors-no-outbound-connection agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "net"\n\nfunc canary() { _, _ = net.Dial("tcp", "127.0.0.1:1") }\n'
canary sensors-no-exec-in-handler agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport "os"\n\nfunc canary() { _, _ = os.StartProcess("/bin/true", nil, nil) }\n'
canary sensors-no-outbound-connection agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport "net/http"\n\nfunc canary() { _, _ = http.DefaultClient.Get("https://example.test/") }\n'
canary sensors-no-dot-import agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport . "net"\n\nvar canary = ParseIP\n'
# A dot-import would hide every call from the rules above, and the system
# calls that start a process are refused by name, in the host writer and the
# deployments as in the sensors.
canary sensors-no-dot-import agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport . "os/exec"\n\nfunc canary() error { return Command("id").Run() }\n'
canary sensors-no-dot-import agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport . "os/exec"\n\nfunc canary() error { return Command("id").Run() }\n'
canary sensors-no-exec-in-handler agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "golang.org/x/sys/windows"\n\nfunc canary(n *uint16, si *windows.StartupInfo, pi *windows.ProcessInformation) error {\n\treturn windows.CreateProcess(nil, n, nil, nil, false, 0, nil, nil, si, pi)\n}\n'
canary sensors-no-exec-in-handler agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport "syscall"\n\nfunc canary() { _, _, _ = syscall.StartProcess("/bin/true", nil, nil) }\n'
canary sensors-no-exec-in-handler agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "syscall"\n\nfunc canary() { _, _ = syscall.ForkExec("/bin/true", nil, nil) }\n'
canary sensors-no-exec-in-handler agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport "golang.org/x/sys/unix"\n\nfunc canary() error { return unix.Exec("/bin/true", nil, nil) }\n'
# A Windows function reached by name from a DLL: only the names in use.
canary sensors-no-dynamic-dll agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("kernel32.dll").NewProc("WinExec")\n'
canary sensors-no-dynamic-dll agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "syscall"\n\nvar canary = syscall.NewLazyDLL("ws2_32.dll")\n'
canary sensors-no-dynamic-dll agent/internal/deploy/__semgrep_canary.go agent/internal/deploy \
  'package deploy\n\nimport "golang.org/x/sys/windows"\n\nfunc canary() { _, _ = windows.LoadDLL("shell32.dll") }\n'
canary sensors-no-dynamic-dll agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport (\n\t"syscall"\n\n\t"golang.org/x/sys/windows"\n)\n\nfunc canary() {\n\tf := windows.NewLazySystemDLL("kernel32.dll").NewProc\n\t_, _, _ = syscall.SyscallN(f("WinExec").Addr())\n}\n'
# The event log binding (internal/winevt): no process, no connection, no
# dot-import, as for the sensors; only wevtapi.dll and its six procedures.
# Each list of names stays in its own directories: ReOpenFile is refused in
# the binding, and the binding's procedures in the host writer.
canary sensors-no-exec-in-handler agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "os/exec"\n\nfunc canary() error { return exec.Command("id").Run() }\n'
canary sensors-no-outbound-connection agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "net"\n\nfunc canary() { _, _ = net.Dial("tcp", "127.0.0.1:1") }\n'
canary sensors-no-dot-import agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport . "golang.org/x/sys/windows"\n\nvar canary = NewLazySystemDLL\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("wevtapi.dll").NewProc("WinExec")\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("wevtapi.dll").NewProc("ReOpenFile")\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "syscall"\n\nfunc canary(addr uintptr) { _, _, _ = syscall.SyscallN(addr) }\n'
canary winevt-only-wevtapi agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("kernel32.dll")\n'
# Reaching a procedure by a name no pattern sees: reflection, a linkname,
# a DLL or procedure built as a literal.
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "reflect"\n\nfunc canary(d any) { _ = reflect.ValueOf(d).MethodByName("NewProc") }\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport _ "unsafe"\n\n//go:linkname canary golang.org/x/sys/windows.LoadLibrary\nfunc canary(name string) (uintptr, error)\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "golang.org/x/sys/windows"\n\nvar canary = &windows.LazyDLL{Name: "kernel32.dll", System: true}\n'
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.LazyProc{Name: "WinExec"}\n'
# A DLL's name written through a pointer: no literal, no assignment to it.
canary winevt-no-dynamic-dll agent/internal/winevt/__semgrep_canary.go agent/internal/winevt \
  'package winevt\n\nfunc canary() { n := &wevtapi.Name; *n = "kernel32.dll" }\n'
canary sensors-no-dynamic-dll agent/internal/hostwrite/__semgrep_canary.go agent/internal/hostwrite \
  'package hostwrite\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("wevtapi.dll").NewProc("EvtSubscribe")\n'
canary sensors-no-dynamic-dll agent/internal/sensors/__semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "golang.org/x/sys/windows"\n\nvar canary = windows.NewLazySystemDLL("wevtapi.dll").NewProc("EvtNext")\n'
canary shell-no-host-access agent/internal/sensors/shell_semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "golang.org/x/sys/unix"\n\nvar canary = unix.Getpid\n'
canary shell-no-host-access agent/internal/sensors/shell_semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "net/http"\n\nvar canary = http.StatusOK\n'
canary shell-no-host-access agent/internal/sensors/shell_semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "time"\n\nvar canary = time.Local\n'
canary shell-no-host-access agent/internal/sensors/shell_semgrep_canary.go agent/internal/sensors \
  'package sensors\n\nimport "runtime"\n\nvar canary = runtime.NumCPU()\n'
canary no-string-sql-concat apps/api/src/__semgrep_canary.ts apps/api/src \
  'export const canary = (db: { run(q: string): void }, x: string): void => db.run("DELETE FROM t WHERE id = " + x);\n'
canary no-plaintext-http-urls-in-api apps/api/src/__semgrep_canary.ts apps/api/src \
  'export const canary = "http://api.example.com/v1/lookup";\n'
canary no-hardcoded-secrets apps/api/src/__semgrep_canary.ts apps/api/src \
  'const password = "fixture-value";\nexport const canary = password;\n'

for id in $(rule_ids); do
  case " $seen " in
    *" $id "*) ;;
    *) echo "FAIL: rule $id has no canary in scripts/ci/semgrep-test.sh" >&2; exit 1 ;;
  esac
done

# 3. Without the canaries the tree must be clean.
if ! semgrep scan --config .semgrep.yml --error --quiet --skip-unknown-extensions; then
  echo "FAIL: the tree does not pass the scan" >&2
  exit 1
fi
echo "ok: the tree is clean"
