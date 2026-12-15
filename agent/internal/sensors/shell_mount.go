// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The root file system's story: ext4 found an error and remounted / read
// only (errors=remount-ro), which is why every write where the user could
// write fails with "Read-only file system". mount, /proc/mounts, findmnt
// and root's dmesg tell it alike; sleep waits within the session's budget.

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"mount":   (*shellEnv).mount,
		"findmnt": (*shellEnv).findmnt,
		"dmesg":   (*shellEnv).dmesg,
		"sleep":   (*shellEnv).sleep,
	} {
		shellCommandTable[name] = f
	}
}

// shellMount is one line of /proc/mounts.
type shellMount struct {
	source, target, fstype, options string
}

// mounts are the persona's mounts, in /proc/mounts' order: the kernel's
// own, then filesystems() with / read-only.
func (e *shellEnv) mounts() []shellMount {
	m := e.machine()
	inodes := m.memKB / 4
	out := []shellMount{
		{"sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"},
		{"proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"},
		{"udev", "/dev", "devtmpfs", fmt.Sprintf("rw,nosuid,relatime,size=%dk,nr_inodes=%d,mode=755,inode64", m.memKB/2&^3, inodes/2)},
		{"devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
	}
	for _, f := range e.filesystems() {
		switch {
		case f.mount == "/run":
			out = append(out, shellMount{"tmpfs", "/run", "tmpfs", fmt.Sprintf("rw,nosuid,nodev,noexec,relatime,size=%dk,mode=755,inode64", f.sizeKB)})
		case f.mount == "/":
			out = append(out, shellMount{f.source, "/", "ext4", "ro,relatime,discard,errors=remount-ro,commit=30"},
				shellMount{"securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime"})
		case f.mount == "/dev/shm":
			out = append(out, shellMount{"tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev,inode64"})
		case f.mount == "/run/lock":
			out = append(out, shellMount{"tmpfs", "/run/lock", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"},
				shellMount{"cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"},
				shellMount{"pstore", "/sys/fs/pstore", "pstore", "rw,nosuid,nodev,noexec,relatime"},
				shellMount{"bpf", "/sys/fs/bpf", "bpf", "rw,nosuid,nodev,noexec,relatime,mode=700"},
				shellMount{"systemd-1", "/proc/sys/fs/binfmt_misc", "autofs", fmt.Sprintf("rw,relatime,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=%d", 2000+e.seedN("binfmt-ino", 9000))},
				shellMount{"hugetlbfs", "/dev/hugepages", "hugetlbfs", "rw,nosuid,nodev,relatime,pagesize=2M"},
				shellMount{"mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime"},
				shellMount{"debugfs", "/sys/kernel/debug", "debugfs", "rw,nosuid,nodev,noexec,relatime"},
				shellMount{"tracefs", "/sys/kernel/tracing", "tracefs", "rw,nosuid,nodev,noexec,relatime"},
				shellMount{"fusectl", "/sys/fs/fuse/connections", "fusectl", "rw,nosuid,nodev,noexec,relatime"},
				shellMount{"configfs", "/sys/kernel/config", "configfs", "rw,nosuid,nodev,noexec,relatime"})
		case f.mount == "/boot":
			out = append(out, shellMount{f.source, "/boot", "ext4", "rw,relatime"})
		case f.mount == "/boot/efi":
			out = append(out, shellMount{f.source, "/boot/efi", "vfat", "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro"})
		case strings.HasPrefix(f.mount, "/run/user/"):
			out = append(out, shellMount{"tmpfs", f.mount, "tmpfs", fmt.Sprintf("rw,nosuid,nodev,relatime,size=%dk,nr_inodes=%d,mode=700,uid=%d,gid=%d,inode64", f.sizeKB, inodes/4, e.UID, e.UID)})
		}
	}
	return out
}

// procMounts is /proc/mounts.
func (e *shellEnv) procMounts() []byte {
	var b strings.Builder
	for _, m := range e.mounts() {
		fmt.Fprintf(&b, "%s %s %s %s 0 0\n", m.source, m.target, m.fstype, m.options)
	}
	return []byte(b.String())
}

// mount lists the mounts. Anything else is refused: a user may not mount,
// root cannot remount the root read-write, and no other device is there.
func (e *shellEnv) mount(args []string, x *shellIO) int {
	var operands []string
	remount := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" || a == "-t" || a == "-O":
			if i+1 < len(args) {
				remount = remount || a == "-o" && strings.Contains(args[i+1], "remount")
				i++
			}
		case strings.HasPrefix(a, "-o"):
			remount = remount || strings.Contains(a, "remount")
		case a == "--remount":
			remount = true
		case !strings.HasPrefix(a, "-"):
			operands = append(operands, a)
		}
	}
	if len(operands) == 0 && !remount {
		for _, m := range e.mounts() {
			fmt.Fprintf(x.out, "%s on %s type %s (%s)\n", m.source, m.target, m.fstype, m.options)
		}
		return 0
	}
	target := "/"
	if len(operands) > 0 {
		target = operands[len(operands)-1]
	}
	const more = "       dmesg(1) may have more information after failed mount system call.\n"
	switch {
	case e.UID != 0:
		fmt.Fprintf(x.err, "mount: %s: must be superuser to use mount.\n%s", target, more)
	case remount && e.resolve(target) == "/":
		root := ""
		for _, m := range e.mounts() {
			if m.target == "/" {
				root = m.source
			}
		}
		fmt.Fprintf(x.err, "mount: /: cannot remount %s read-write, is write-protected.\n%s", root, more)
	case len(operands) < 2:
		fmt.Fprintf(x.err, "mount: %s: can't find in /etc/fstab.\n", target)
		return 1
	default:
		fmt.Fprintf(x.err, "mount: %s: special device %s does not exist.\n%s", target, operands[0], more)
	}
	return 32
}

// findmnt shows the mount of a target, or all of them as a tree.
func (e *shellEnv) findmnt(args []string, x *shellIO) int {
	all := e.mounts()
	var rows []shellMount
	var prefix []string
	target := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			target = a
		}
	}
	if target != "" {
		p := e.resolve(target)
		for _, m := range all {
			if m.target == p || m.source == target {
				rows, prefix = append(rows, m), append(prefix, "")
			}
		}
		if len(rows) == 0 {
			return 1
		}
	} else {
		// A tree: each mount under the deepest mount that holds it.
		parent := func(t string) string {
			best := ""
			for _, m := range all {
				if m.target != t && (m.target == "/" || strings.HasPrefix(t, m.target+"/")) && len(m.target) > len(best) {
					best = m.target
				}
			}
			return best
		}
		var walk func(at string, indent string)
		walk = func(at string, indent string) {
			var kids []shellMount
			for _, m := range all {
				if m.target != "/" && parent(m.target) == at {
					kids = append(kids, m)
				}
			}
			for i, k := range kids {
				branch, next := "├─", "│ "
				if i == len(kids)-1 {
					branch, next = "└─", "  "
				}
				rows, prefix = append(rows, k), append(prefix, indent+branch)
				walk(k.target, indent+next)
			}
		}
		for _, m := range all {
			if m.target == "/" {
				rows, prefix = append(rows, m), append(prefix, "")
			}
		}
		walk("/", "")
	}
	w := [3]int{len("TARGET"), len("SOURCE"), len("FSTYPE")}
	for i, m := range rows {
		w[0] = max(w[0], len([]rune(prefix[i]+m.target)))
		w[1] = max(w[1], len(m.source))
		w[2] = max(w[2], len(m.fstype))
	}
	fmt.Fprintf(x.out, "%-*s %-*s %-*s %s\n", w[0], "TARGET", w[1], "SOURCE", w[2], "FSTYPE", "OPTIONS")
	for i, m := range rows {
		t := prefix[i] + m.target
		fmt.Fprintf(x.out, "%s%s %-*s %-*s %s\n", t, strings.Repeat(" ", w[0]-len([]rune(t))), w[1], m.source, w[2], m.fstype, m.options)
	}
	return 0
}

// remounted is when ext4 remounted / read-only: some hours after the boot,
// before the session.
func (e *shellEnv) remounted() time.Time {
	boot := e.boot()
	at := boot.Add(time.Duration(3600+e.seedN("remount-ro", 40*3600)) * time.Second)
	if now := e.now(); !at.Before(now) {
		at = boot.Add(now.Sub(boot) / 2)
	}
	return at
}

// dmesg is refused to a user (kernel.dmesg_restrict, as on Ubuntu); root
// sees the end of the kernel's log: the boot's last lines, then the error
// that made / read-only.
func (e *shellEnv) dmesg(_ []string, x *shellIO) int {
	if e.UID != 0 {
		fmt.Fprint(x.err, "dmesg: read kernel buffer failed: Operation not permitted\n")
		return 1
	}
	root := ""
	for _, f := range e.filesystems() {
		if f.mount == "/" {
			root = strings.TrimPrefix(f.source, "/dev/")
		}
	}
	if strings.HasPrefix(root, "mapper/") {
		root = "dm-0"
	}
	at := func(d time.Duration) string {
		s := d.Seconds()
		return fmt.Sprintf("[%5d.%06d]", int(s), int((s-float64(int(s)))*1e6))
	}
	sec := func(base float64, label string) time.Duration {
		return time.Duration((base + float64(e.seedN(label, 900000))/1e6) * float64(time.Second))
	}
	inode := 131072 + e.seedN("bad-inode", 900000)
	ro := e.remounted().Sub(e.boot()) + time.Duration(e.seedN("remount-us", 1000000))*time.Microsecond
	lines := []string{
		at(sec(2, "dmesg/mount")) + " EXT4-fs (" + root + "): mounted filesystem " + e.fsUUID() + " ro with ordered data mode. Quota mode: none.",
		at(sec(3, "dmesg/remount")) + " EXT4-fs (" + root + "): re-mounted " + e.fsUUID() + " r/w. Quota mode: none.",
		at(sec(4, "dmesg/systemd")) + " systemd[1]: Started systemd-journald.service - Journal Service.",
		at(sec(6, "dmesg/eth")) + " " + e.machine().platform.nic + ": renamed from eth0",
		at(sec(9, "dmesg/audit")) + " audit: type=1400 audit(" + strconv.FormatInt(e.boot().Unix()+9, 10) + ".412:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"lsb_release\" pid=" + strconv.Itoa(400+e.seedN("dmesg/pid", 200)) + " comm=\"apparmor_parser\"",
		at(sec(14, "dmesg/loop")) + " loop0: detected capacity change from 0 to 8",
		at(ro) + fmt.Sprintf(" EXT4-fs error (device %s): ext4_lookup:1855: inode #%d: comm systemd-journal: iget: checksum invalid", root, inode),
		at(ro+time.Millisecond*7) + " Aborting journal on device " + root + "-8.",
		at(ro+time.Millisecond*9) + " EXT4-fs (" + root + "): Remounting filesystem read-only",
		at(ro+time.Millisecond*11) + fmt.Sprintf(" EXT4-fs error (device %s): ext4_journal_check_start:84: comm rs:main Q:Reg: Detected aborted journal", root),
	}
	fmt.Fprintln(x.out, strings.Join(lines, "\n"))
	return 0
}

// fsUUID is the root file system's UUID: a random (version 4) one, as
// mkfs makes, from the seed.
func (e *shellEnv) fsUUID() string {
	h := func(label string, n int) string {
		return fmt.Sprintf("%0*x", n, e.seedN("fs-uuid/"+label, 1<<(4*n)))
	}
	variant := "89ab"[e.seedN("fs-uuid/v", 4)]
	return h("a", 4) + h("b", 4) + "-" + h("c", 4) + "-4" + h("d", 3) + "-" + string(variant) + h("e", 3) + "-" + h("f", 6) + h("g", 6)
}

// sleep waits what it is told, within the session's budget of pauses
// (wait); coreutils' errors otherwise.
func (e *shellEnv) sleep(args []string, x *shellIO) int {
	var total time.Duration
	n := 0
	for _, a := range args {
		if a == "--" {
			continue
		}
		n++
		if a == "infinity" || a == "inf" {
			total = shellDelayBudget
			continue
		}
		unit := time.Second
		num := a
		switch {
		case strings.HasSuffix(a, "s"):
			num = a[:len(a)-1]
		case strings.HasSuffix(a, "m"):
			num, unit = a[:len(a)-1], time.Minute
		case strings.HasSuffix(a, "h"):
			num, unit = a[:len(a)-1], time.Hour
		case strings.HasSuffix(a, "d"):
			num, unit = a[:len(a)-1], 24*time.Hour
		}
		f, err := strconv.ParseFloat(num, 64)
		if err != nil || f < 0 || num == "" || strings.ContainsAny(num, "xXpPnN") {
			fmt.Fprintf(x.err, "sleep: invalid time interval '%s'\nTry 'sleep --help' for more information.\n", a)
			return 1
		}
		total += time.Duration(min(f, float64(shellDelayBudget/unit)+1) * float64(unit))
	}
	if n == 0 {
		fmt.Fprint(x.err, "sleep: missing operand\nTry 'sleep --help' for more information.\n")
		return 1
	}
	e.wait(total)
	return 0
}
