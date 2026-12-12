// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The host's state as its tools show it: the hardware, memory, disks,
// uptime, logins and network of the persona (shellMachine), every number
// from the seed, the install and boot times, and the clock. Nothing is read
// from the host the sensor runs on.

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"nproc":  func(e *shellEnv, _ []string, x *shellIO) int { fmt.Fprintln(x.out, e.machine().cpus); return 0 },
		"free":   (*shellEnv).free,
		"uptime": (*shellEnv).uptime,
		"df":     (*shellEnv).df,
		"who":    (*shellEnv).who,
		"last":   (*shellEnv).last,
		"ip":     (*shellEnv).ip,
		"date":   (*shellEnv).date,
	} {
		shellCommandTable[name] = f
	}
}

// shellMem is /proc/meminfo's chief values, KiB.
type shellMem struct {
	total, free, available, buffers, cached, reclaimable, shared, slab, swapTotal, swapFree int
}

// mem is the memory's use: what the seed says for the boot and the day.
func (e *shellEnv) mem() shellMem {
	m := e.machine()
	day := fmt.Sprintf("%d/%d", e.boot().Unix(), e.now().Unix()/86400)
	pct := func(label string, lo, span int) int {
		return m.memKB / 1000 * (lo + e.seedN(label+day, span))
	}
	mem := shellMem{total: m.memKB}
	mem.free = pct("mem-free/", 200, 250)
	mem.buffers = pct("mem-buffers/", 10, 25)
	mem.cached = pct("mem-cached/", 200, 200)
	mem.slab = pct("mem-slab/", 30, 30)
	mem.reclaimable = mem.slab * 6 / 10
	mem.shared = 1024 + e.seedN("mem-shared/"+day, 20000)
	mem.available = mem.free + (mem.cached+mem.reclaimable)*9/10 + mem.buffers
	if m.platform.lvm {
		mem.swapTotal = 4194300
		mem.swapFree = mem.swapTotal - e.seedN("swap-used/"+day, 2048)
	}
	return mem
}

// shellHuman writes a size in KiB as free -h and df -h do: one decimal
// below ten, whole numbers above, rounded as each tool rounds.
func shellHuman(kb int, ceil bool, suffix string) string {
	if kb == 0 {
		if suffix == "i" {
			return "0B"
		}
		return "0"
	}
	v := float64(kb)
	units := "KMGTPE"
	u := 0
	for v >= 1024 && u < len(units)-1 {
		v /= 1024
		u++
	}
	round := math.Round
	if ceil {
		round = math.Ceil
	}
	if v < 10 {
		v = round(v*10) / 10
		if v < 10 {
			return fmt.Sprintf("%.1f%c%s", v, units[u], suffix)
		}
	}
	v = round(v)
	if v >= 1024 && u < len(units)-1 {
		return fmt.Sprintf("1.0%c%s", units[u+1], suffix)
	}
	return fmt.Sprintf("%d%c%s", int(v), units[u], suffix)
}

// free is procps-ng 4.0.4's.
func (e *shellEnv) free(args []string, x *shellIO) int {
	div, human, total := 1, false, false
	for _, a := range args {
		switch a {
		case "-b", "--bytes":
			div = -1
		case "-k", "--kibi":
			div = 1
		case "-m", "--mebi":
			div = 1024
		case "-g", "--gibi":
			div = 1 << 20
		case "-h", "--human":
			human = true
		case "-t", "--total":
			total = true
		}
	}
	m := e.mem()
	cache := m.buffers + m.cached + m.reclaimable
	used := m.total - m.free - cache
	show := func(kb int) string {
		switch {
		case human:
			return shellHuman(kb, false, "i")
		case div < 0:
			return strconv.Itoa(kb * 1024)
		}
		return strconv.Itoa(kb / div)
	}
	fmt.Fprintln(x.out, "               total        used        free      shared  buff/cache   available")
	fmt.Fprintf(x.out, "%-9s%11s %11s %11s %11s %11s %11s\n", "Mem:", show(m.total), show(used), show(m.free), show(m.shared), show(cache), show(m.available))
	swapUsed := m.swapTotal - m.swapFree
	fmt.Fprintf(x.out, "%-9s%11s %11s %11s\n", "Swap:", show(m.swapTotal), show(swapUsed), show(m.swapFree))
	if total {
		fmt.Fprintf(x.out, "%-9s%11s %11s %11s\n", "Total:", show(m.total+m.swapTotal), show(used+swapUsed), show(m.free+m.swapFree))
	}
	return 0
}

// uptime is procps-ng's: the line w starts with, -p the time up in words,
// -s the boot time.
func (e *shellEnv) uptime(args []string, x *shellIO) int {
	for _, a := range args {
		switch a {
		case "-s", "--since":
			fmt.Fprintln(x.out, e.boot().Format("2006-01-02 15:04:05"))
			return 0
		case "-p", "--pretty":
			mins := int(e.now().Sub(e.boot()) / time.Minute)
			parts := []string{}
			for _, u := range []struct {
				name string
				size int
			}{{"year", 525600}, {"week", 10080}, {"day", 1440}, {"hour", 60}, {"minute", 1}} {
				if n := mins / u.size; n > 0 {
					mins -= n * u.size
					name := u.name
					if n > 1 {
						name += "s"
					}
					parts = append(parts, fmt.Sprintf("%d %s", n, name))
				}
			}
			if len(parts) == 0 {
				parts = []string{"0 minutes"}
			}
			fmt.Fprintf(x.out, "up %s\n", strings.Join(parts, ", "))
			return 0
		}
	}
	fmt.Fprint(x.out, e.uptimeLine())
	return 0
}

// shellFS is a mounted file system as df shows it.
type shellFS struct {
	source, mount           string
	sizeKB, usedKB, availKB int
	journal                 string // its jbd2 thread's name, for ext4
}

// filesystems are the persona's mounts, in /proc/mounts' order: a cloud
// image's partitions, or an installer's LVM volume and /boot.
func (e *shellEnv) filesystems() []shellFS {
	m := e.machine()
	pf := m.platform
	days := max(0, int(e.now().Sub(e.installed())/(24*time.Hour)))
	ext4 := func(source, mount string, sizeKB, usedKB int, journal string) shellFS {
		usedKB = min(usedKB, sizeKB*85/100)
		return shellFS{source: source, mount: mount, sizeKB: sizeKB, usedKB: usedKB, availKB: max(0, sizeKB-usedKB-sizeKB/20), journal: journal}
	}
	tmpfs := func(mount string, sizeKB, usedKB int) shellFS {
		return shellFS{source: "tmpfs", mount: mount, sizeKB: sizeKB, usedKB: usedKB, availKB: sizeKB - usedKB}
	}
	rootUsed := (1900+e.seedN("root-used", 5600))*1024 + days*(1024+e.seedN("root-growth", 3072))
	bootUsed := (60 + e.seedN("boot-used", 90)) * 1024
	run := tmpfs("/run", m.memKB/10&^3, 1000+e.seedN("run-used", 600)&^3)
	out := []shellFS{run}
	if pf.lvm {
		lv := m.diskGiB - 2
		if m.diskGiB >= 40 {
			lv = m.diskGiB / 2
		}
		out = append(out, ext4("/dev/mapper/ubuntu--vg-ubuntu--lv", "/", lv<<20*96/100, rootUsed, "dm-0-8"),
			tmpfs("/dev/shm", m.memKB/2&^3, 0), tmpfs("/run/lock", 5120, 0),
			ext4("/dev/"+pf.part+"2", "/boot", 1992552, bootUsed+40<<10, pf.part+"2-8"))
	} else {
		out = append(out, ext4("/dev/"+pf.part+"1", "/", (m.diskGiB<<20-1<<20)*96/100, rootUsed, pf.part+"1-8"),
			tmpfs("/dev/shm", m.memKB/2&^3, 0), tmpfs("/run/lock", 5120, 0),
			ext4("/dev/"+pf.part+"16", "/boot", 901520, bootUsed, pf.part+"16-8"),
			shellFS{source: "/dev/" + pf.part + "15", mount: "/boot/efi", sizeKB: 106832, usedKB: 6182, availKB: 100650})
	}
	return append(out, tmpfs(fmt.Sprintf("/run/user/%d", e.UID), m.memKB/10&^3, 12))
}

// df is coreutils 9.4's, with -h or in 1K blocks: every file system, or
// the one holding each path given.
func (e *shellEnv) df(args []string, x *shellIO) int {
	human := false
	var paths []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "hH") || a == "--human-readable" {
			human = true
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			paths = append(paths, a)
		}
	}
	fss := e.filesystems()
	status := 0
	if len(paths) > 0 {
		var shown []shellFS
		for _, p := range paths {
			abs := e.resolve(p)
			mounted := slices.ContainsFunc(fss, func(f shellFS) bool { return f.mount == abs })
			if _, isDir, _ := e.dir(abs); !isDir && !mounted && !e.exists(abs) {
				fmt.Fprintf(x.err, "df: %s: No such file or directory\n", p)
				status = 1
				continue
			}
			var holder shellFS
			for _, f := range fss {
				if (abs == f.mount || f.mount == "/" || strings.HasPrefix(abs, f.mount+"/")) && len(f.mount) >= len(holder.mount) {
					holder = f
				}
			}
			shown = append(shown, holder)
		}
		if len(shown) == 0 {
			return status
		}
		fss = shown
	}
	rows := [][]string{{"Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on"}}
	if !human {
		rows[0] = []string{"Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"}
	}
	for _, f := range fss {
		pct := "-"
		if f.usedKB+f.availKB > 0 {
			pct = strconv.Itoa((f.usedKB*100+f.usedKB+f.availKB-1)/(f.usedKB+f.availKB)) + "%"
		}
		size, used, avail := strconv.Itoa(f.sizeKB), strconv.Itoa(f.usedKB), strconv.Itoa(f.availKB)
		if human {
			size, used, avail = shellHuman(f.sizeKB, true, ""), shellHuman(f.usedKB, true, ""), shellHuman(f.availKB, true, "")
		}
		rows = append(rows, []string{f.source, size, used, avail, pct, f.mount})
	}
	widths := []int{14, 5, 5, 5, 4}
	if !human {
		widths = []int{14, 9, 4, 9, 4}
	}
	for _, r := range rows {
		for i := range widths {
			widths[i] = max(widths[i], len(r[i]))
		}
	}
	for _, r := range rows {
		fmt.Fprintf(x.out, "%-*s %*s %*s %*s %*s %s\n", widths[0], r[0], widths[1], r[1], widths[2], r[2], widths[3], r[3], widths[4], r[4], r[5])
	}
	return status
}

// who lists the session's login, if it has a terminal; -b the boot time.
func (e *shellEnv) who(args []string, x *shellIO) int {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'b') || a == "--boot" {
			fmt.Fprintf(x.out, "         system boot  %s\n", e.boot().Format("2006-01-02 15:04"))
			return 0
		}
		if a == "-q" || a == "--count" {
			n, users := 0, ""
			if e.PTY {
				n, users = 1, e.User
			}
			fmt.Fprintf(x.out, "%s\n# users=%d\n", users, n)
			return 0
		}
	}
	if e.PTY {
		fmt.Fprintf(x.out, "%-8s %-12s %s (%s)\n", e.User, "pts/0", e.started.Format("2006-01-02 15:04"), e.RemoteIP)
	}
	return 0
}

// last lists wtmp, which logrotate starts again at each month's start:
// the session's login, the one before it, the logins the seed places, and
// the boot.
func (e *shellEnv) last(_ []string, x *shellIO) int {
	now := e.now()
	begins := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(e.seedN(now.Format("wtmp/2006-01"), 3600)) * time.Second)
	if begins.After(now) {
		prev := now.AddDate(0, -1, 0)
		begins = time.Date(prev.Year(), prev.Month(), 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(e.seedN(prev.Format("wtmp/2006-01"), 3600)) * time.Second)
	}
	if inst := e.installed(); begins.Before(inst) {
		begins = inst
	}
	boot := e.boot()
	line := func(user, tty, host string, at time.Time, rest string) {
		fmt.Fprintf(x.out, "%-8.8s %-12.12s %-16.16s %s %s\n", user, tty, host, at.Format("Mon Jan _2 15:04"), rest)
	}
	// A login that ended before the boot ended; one the boot cut is
	// "down", as last says of a session a shutdown ended.
	ended := func(at time.Time, d time.Duration) string {
		if at.Before(boot) && at.Add(d).After(boot) {
			d = boot.Sub(at)
			return fmt.Sprintf("- down   (%02d:%02d)", int(d.Hours()), int(d.Minutes())%60)
		}
		return fmt.Sprintf("- %s  (%02d:%02d)", at.Add(d).Format("15:04"), int(d.Hours()), int(d.Minutes())%60)
	}
	if e.PTY {
		line(e.User, "pts/0", e.RemoteIP, e.started, "  still logged in")
	}
	type entry struct {
		at   time.Time
		from string
		d    time.Duration
		open bool // the previous session, still logged in
	}
	var logins []entry
	// The login the banner showed: the one recorded, else the last the
	// seed places.
	if !e.LastLogin.IsZero() && e.LastFrom != "" {
		if !e.LastLogin.Before(begins) {
			d := e.LastEnd.Sub(e.LastLogin)
			logins = append(logins, entry{e.LastLogin, e.LastFrom, max(d, 0), e.LastEnd.IsZero()})
		}
	}
	for k := 0; k < 20; k++ {
		at, from, d, ok := e.scheduledLogin(k)
		if !ok || at.Before(begins) {
			break
		}
		if len(logins) > 0 && !at.Before(logins[0].at) {
			continue
		}
		logins = append(logins, entry{at: at, from: from, d: d})
	}
	rebooted := !boot.Before(begins)
	for _, l := range logins {
		if rebooted && l.at.Before(boot) {
			line("reboot", "system boot", e.kernel().release, boot, "  still running")
			rebooted = false
		}
		if l.open {
			line(e.User, "pts/1", l.from, l.at, "  still logged in")
			continue
		}
		line(e.User, "pts/0", l.from, l.at, ended(l.at, l.d))
	}
	if rebooted {
		line("reboot", "system boot", e.kernel().release, boot, "  still running")
	}
	fmt.Fprintf(x.out, "\nwtmp begins %s\n", begins.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

// ip answers ip address and ip route; other objects print nothing.
func (e *shellEnv) ip(args []string, x *shellIO) int {
	obj := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			obj = a
			break
		}
	}
	m := e.machine()
	pf := m.platform
	addr := e.hostAddr()
	net := addr[:strings.LastIndexByte(addr, '.')]
	switch {
	case obj == "":
		fmt.Fprint(x.err, "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\n")
		return 255
	case strings.HasPrefix("address", obj) || obj == "a" || obj == "addr":
		lft := "forever"
		scope := "scope global " + pf.nic
		if pf.dhcp {
			left := 86400 - int(e.now().Unix()%3600)
			lft = fmt.Sprintf("%dsec", left)
			scope = "metric 100 brd " + net + ".255 scope global dynamic " + pf.nic
		} else {
			scope = "brd " + net + ".255 scope global " + pf.nic
		}
		fmt.Fprintf(x.out, "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"+
			"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"+
			"    inet6 ::1/128 scope host noprefixroute \n       valid_lft forever preferred_lft forever\n"+
			"2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu %d qdisc %s state UP group default qlen 1000\n"+
			"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    altname %s\n    inet %s/24 %s\n       valid_lft %s preferred_lft %s\n"+
			"    inet6 %s/64 scope link \n       valid_lft forever preferred_lft forever\n",
			pf.nic, pf.mtu, map[bool]string{true: "mq", false: "fq_codel"}[pf.name == "aws"], m.mac, pf.altname, addr, scope, lft, lft, shellLinkLocal(m.mac))
	case strings.HasPrefix("route", obj) || obj == "r":
		if pf.dhcp {
			fmt.Fprintf(x.out, "default via %s.1 dev %s proto dhcp src %s metric 100 \n%s.0/24 dev %s proto kernel scope link src %s metric 100 \n%s.1 dev %s proto dhcp scope link src %s metric 100 \n",
				net, pf.nic, addr, net, pf.nic, addr, net, pf.nic, addr)
		} else {
			fmt.Fprintf(x.out, "default via %s.1 dev %s proto static \n%s.0/24 dev %s proto kernel scope link src %s \n", net, pf.nic, net, pf.nic, addr)
		}
	case strings.HasPrefix("link", obj) || strings.HasPrefix("neighbour", obj) || strings.HasPrefix("rule", obj):
	default:
		fmt.Fprintf(x.err, "Object \"%s\" is unknown, try \"ip help\".\n", obj)
		return 255
	}
	return 0
}

// shellLinkLocal is the IPv6 link-local address the kernel makes from a
// MAC address.
func shellLinkLocal(mac string) string {
	var b [6]int
	for i, part := range strings.Split(mac, ":") {
		if i < 6 {
			v, _ := strconv.ParseUint(part, 16, 8)
			b[i] = int(v)
		}
	}
	b[0] ^= 2
	group := func(hi, lo int) string { return strconv.FormatInt(int64(hi<<8|lo), 16) }
	return "fe80::" + group(b[0], b[1]) + ":" + group(b[2], 0xff) + ":" + group(0xfe, b[3]) + ":" + group(b[4], b[5])
}

// date prints the time as the en_US locale does, or as +FORMAT asks with
// the common directives.
func (e *shellEnv) date(args []string, x *shellIO) int {
	now := e.now()
	for _, a := range args {
		if strings.HasPrefix(a, "+") {
			fmt.Fprintln(x.out, shellStrftime(truncateUTF8(a[1:], shellMaxLine), now))
			return 0
		}
	}
	fmt.Fprintln(x.out, now.Format("Mon Jan _2 03:04:05 PM MST 2006"))
	return 0
}

func shellStrftime(f string, t time.Time) string {
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		switch f[i] {
		case 'Y':
			b.WriteString(t.Format("2006"))
		case 'y':
			b.WriteString(t.Format("06"))
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'e':
			b.WriteString(t.Format("_2"))
		case 'H':
			b.WriteString(t.Format("15"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'F':
			b.WriteString(t.Format("2006-01-02"))
		case 'T':
			b.WriteString(t.Format("15:04:05"))
		case 'Z':
			b.WriteString(t.Format("MST"))
		case 'z':
			b.WriteString(t.Format("-0700"))
		case 'a':
			b.WriteString(t.Format("Mon"))
		case 'A':
			b.WriteString(t.Format("Monday"))
		case 'b', 'h':
			b.WriteString(t.Format("Jan"))
		case 'B':
			b.WriteString(t.Format("January"))
		case 'j':
			fmt.Fprintf(&b, "%03d", t.YearDay())
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case '%':
			b.WriteByte('%')
		default:
			b.WriteByte('%')
			b.WriteByte(f[i])
		}
	}
	return b.String()
}

// procFile is the text of /proc/name: the hardware, memory, kernel,
// uptime and load the persona shows elsewhere.
func (e *shellEnv) procFile(name string) ([]byte, bool) {
	var b strings.Builder
	switch name {
	case "cpuinfo":
		m := e.machine()
		c := m.cpu
		mhz, _ := strconv.ParseFloat(c.mhz, 64)
		flags, bugs := shellIntelFlags, shellIntelBugs
		if c.vendor == "AuthenticAMD" {
			flags, bugs = shellAMDFlags, shellAMDBugs
		}
		cores := m.cpus / c.threads
		for i := 0; i < m.cpus; i++ {
			fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: %s\ncpu family\t: %d\nmodel\t\t: %d\nmodel name\t: %s\nstepping\t: %d\n"+
				"microcode\t: 0x%x\ncpu MHz\t\t: %s\ncache size\t: %s\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
				"apicid\t\t: %d\ninitial apicid\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: %s\n"+
				"bugs\t\t: %s\nbogomips\t: %.2f\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: %s\npower management:\n\n",
				i, c.vendor, c.family, c.number, c.model, c.step, 1+e.seedN("microcode", 0x5000), c.mhz, c.cache, m.cpus, i/c.threads, cores,
				i, i, flags, bugs, mhz*2, c.address)
		}
	case "meminfo":
		m := e.mem()
		active := (m.total - m.free) * 45 / 100
		for _, kv := range []struct {
			k string
			v int
		}{
			{"MemTotal", m.total}, {"MemFree", m.free}, {"MemAvailable", m.available}, {"Buffers", m.buffers}, {"Cached", m.cached},
			{"SwapCached", 0}, {"Active", active}, {"Inactive", m.cached * 7 / 10}, {"SwapTotal", m.swapTotal}, {"SwapFree", m.swapFree},
			{"Dirty", 12 + e.seedN("dirty"+e.now().Format("15:04"), 300)}, {"Writeback", 0}, {"Shmem", m.shared}, {"Slab", m.slab},
			{"SReclaimable", m.reclaimable}, {"SUnreclaim", m.slab - m.reclaimable}, {"CommitLimit", m.total/2 + m.swapTotal},
			{"VmallocTotal", 34359738367}, {"HugePages_Total", -1},
		} {
			if kv.v < 0 {
				b.WriteString("HugePages_Total:       0\nHugePages_Free:        0\nHugePages_Rsvd:        0\nHugePages_Surp:        0\nHugepagesize:       2048 kB\n")
				continue
			}
			fmt.Fprintf(&b, "%-16s%8d kB\n", kv.k+":", kv.v)
		}
	case "version":
		k := e.kernel()
		fmt.Fprintf(&b, "Linux version %s (buildd@%s) (x86_64-linux-gnu-gcc-13 (Ubuntu %s, GNU ld (GNU Binutils for Ubuntu) 2.42) %s\n", k.release, k.host, k.gcc, k.build)
	case "uptime":
		up := e.now().Sub(e.boot()).Seconds()
		idle := up * float64(e.machine().cpus) * float64(930+e.seedN("idle", 60)) / 1000
		fmt.Fprintf(&b, "%.2f %.2f\n", up, idle)
	case "mounts":
		b.Write(e.procMounts())
	case "loadavg":
		load := e.loadAvg()
		procs, _ := e.hostProcs()
		last := e.lastPID
		if e.PIDs != nil {
			last = max(last, e.PIDs.peek())
		}
		fmt.Fprintf(&b, "%.2f %.2f %.2f 1/%d %d\n", load[0], load[1], load[2], len(procs)+40+e.seedN("threads", 60), last)
	default:
		return nil, false
	}
	return []byte(b.String()), true
}

const (
	shellIntelFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault ssbd ibrs ibpb stibp ibrs_enhanced fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves arat pku ospke avx512_vnni md_clear arch_capabilities"
	shellIntelBugs  = "spectre_v1 spectre_v2 spec_store_bypass swapgs taa mmio_stale_data retbleed gds bhi"
	shellAMDFlags   = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm rep_good nopl cpuid extd_apicid tsc_known_freq pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext perfctr_core ssbd ibrs ibpb stibp vmmcall fsgsbase tsc_adjust bmi1 avx2 smep bmi2 rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves clzero xsaveerptr wbnoinvd arat umip rdpid"
	shellAMDBugs    = "sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass srso"
)
