// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/sha256"
	"fmt"
	"math"
	"strings"
	"time"
)

// The shell's persona: what an Ubuntu 24.04 server holds and runs. What
// every such server shares (the stock dot files, the kernel's threads, the
// base system's services) is written here as it is; what differs between
// servers (the hardware, which optional services run, process ids, sizes,
// load) comes from the seed, and what moves (load, CPU time) from the seed
// and the time.

// The persona the shell answers as. Ubuntu 24.04 ships OpenSSH 9.6, the
// default banner's version.
// The kernel and point release vary between honeypots (shellKernels).
const (
	shellArch    = "x86_64"
	shellPath    = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
	shellDefHost = "ubuntu"
)

// shellMachine is the persona's hardware.
type shellMachine struct {
	cpus     int
	memKB    int // MemTotal, KiB
	platform shellPlatform
	cpu      shellCPU
	diskGiB  int    // the root file system's disk
	mac      string // the network card's
}

// shellPlatform is a kind of virtual server: its disk, its network card,
// how it gets its address and how its disk is laid out.
type shellPlatform struct {
	name         string // "kvm", "aws", "vmware"
	disk, part   string // the disk, and its partitions' prefix
	nic, altname string
	macPrefix    string
	mtu          int
	dhcp, lvm    bool
	addressBits  string
	cpus         []shellCPU
}

// shellCPU is a processor as /proc/cpuinfo shows it.
type shellCPU struct {
	vendor, model        string
	family, number, step int
	mhz                  string
	cache                string
	threads              int // per core
	address              string
}

var (
	shellIntelKVM  = shellCPU{"GenuineIntel", "Intel Xeon Processor (Cascadelake)", 6, 85, 6, "2992.968", "16384 KB", 1, "40 bits physical, 48 bits virtual"}
	shellAMDKVM    = shellCPU{"AuthenticAMD", "AMD EPYC-Rome Processor", 23, 49, 0, "2994.374", "512 KB", 1, "40 bits physical, 48 bits virtual"}
	shellIntelAWS  = shellCPU{"GenuineIntel", "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz", 6, 85, 7, "2499.998", "36608 KB", 2, "46 bits physical, 48 bits virtual"}
	shellAMDAWS    = shellCPU{"AuthenticAMD", "AMD EPYC 7R13 Processor", 25, 1, 1, "2649.998", "512 KB", 2, "48 bits physical, 48 bits virtual"}
	shellIntelVMW  = shellCPU{"GenuineIntel", "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz", 6, 85, 7, "2999.999", "36608 KB", 1, "45 bits physical, 48 bits virtual"}
	shellPlatforms = []shellPlatform{
		{name: "kvm", disk: "vda", part: "vda", nic: "ens3", altname: "enp0s3", macPrefix: "52:54:00", mtu: 1500, dhcp: true, cpus: []shellCPU{shellIntelKVM, shellAMDKVM}},
		{name: "kvm", disk: "vda", part: "vda", nic: "ens3", altname: "enp0s3", macPrefix: "52:54:00", mtu: 1500, dhcp: true, cpus: []shellCPU{shellIntelKVM, shellAMDKVM}},
		{name: "kvm", disk: "vda", part: "vda", nic: "ens3", altname: "enp0s3", macPrefix: "52:54:00", mtu: 1500, dhcp: true, cpus: []shellCPU{shellIntelKVM, shellAMDKVM}},
		{name: "aws", disk: "nvme0n1", part: "nvme0n1p", nic: "ens5", altname: "enp0s5", macPrefix: "02", mtu: 9001, dhcp: true, cpus: []shellCPU{shellIntelAWS, shellAMDAWS}},
		{name: "aws", disk: "nvme0n1", part: "nvme0n1p", nic: "ens5", altname: "enp0s5", macPrefix: "02", mtu: 9001, dhcp: true, cpus: []shellCPU{shellIntelAWS, shellAMDAWS}},
		{name: "vmware", disk: "sda", part: "sda", nic: "ens160", altname: "enp3s0", macPrefix: "00:50:56", mtu: 1500, lvm: true, cpus: []shellCPU{shellIntelVMW}},
	}
)

// machine is the seed's hardware: a small virtual server.
func (e *shellEnv) machine() shellMachine {
	cpus := []int{1, 2, 2, 2, 4, 4, 4, 8}[e.seedN("cpus", 8)]
	gib := cpus * []int{1, 2, 2, 4}[e.seedN("memory-per-cpu", 4)]
	// What the kernel reserves for itself leaves 95 to 97 per cent.
	kb := gib << 20 * (950 + e.seedN("memory-reserved", 25)) / 1000
	pf := shellPlatforms[e.seedN("platform", len(shellPlatforms))]
	cpu := pf.cpus[e.seedN("cpu-model", len(pf.cpus))]
	if cpu.threads == 2 && cpus == 1 {
		cpu.threads = 1
	}
	mac := pf.macPrefix
	for len(mac) < len("00:00:00:00:00:00") {
		b := e.seedN(fmt.Sprintf("mac/%d", len(mac)), 256)
		if pf.name == "vmware" && len(mac) == len("00:50:56") {
			b &= 0x3f
		}
		mac += fmt.Sprintf(":%02x", b)
	}
	return shellMachine{cpus: cpus, memKB: kb &^ 3, platform: pf, cpu: cpu,
		diskGiB: []int{10, 20, 25, 30, 40, 50, 80, 100}[e.seedN("disk", 8)], mac: mac}
}

// hostAddr is the host's own address: a private one, on the admin
// network the earlier logins came from (shellLastFrom).
func (e *shellEnv) hostAddr() string {
	return fmt.Sprintf("10.%d.%d.%d", e.seedN("admin-net-a", 256), e.seedN("admin-net-b", 256), 2+e.seedN("host-addr", 250))
}

// shellKernel is a kernel an Ubuntu 24.04 server boots, and the point
// release its base-files says it is.
type shellKernel struct {
	point   string // "24.04.1"
	release string // uname -r
	build   string // uname -v
	host    string // the buildd that built it, as /proc/version says
	gcc     string // the compiler's Ubuntu version
}

// shellKernels are noble's generic kernels, from the 24.04.1 point release
// on: the default banner's OpenSSH 9.6p1 is noble's, so the persona is
// 24.04 throughout. One is chosen per honeypot (kernelFor).
var shellKernels = []shellKernel{
	{"24.04.1", "6.8.0-45-generic", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024", "lcy02-amd64-115", "13.2.0-23ubuntu4) 13.2.0"},
	{"24.04.1", "6.8.0-48-generic", "#48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024", "lcy02-amd64-040", "13.2.0-23ubuntu4) 13.2.0"},
	{"24.04.1", "6.8.0-49-generic", "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024", "lcy02-amd64-103", "13.2.0-23ubuntu4) 13.2.0"},
	{"24.04.1", "6.8.0-51-generic", "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024", "lcy02-amd64-099", "13.3.0-6ubuntu2~24.04) 13.3.0"},
	{"24.04.1", "6.8.0-52-generic", "#53-Ubuntu SMP PREEMPT_DYNAMIC Sat Jan 11 00:06:25 UTC 2025", "lcy02-amd64-046", "13.3.0-6ubuntu2~24.04) 13.3.0"},
	{"24.04.2", "6.8.0-55-generic", "#57-Ubuntu SMP PREEMPT_DYNAMIC Wed Feb 12 23:42:21 UTC 2025", "lcy02-amd64-112", "13.3.0-6ubuntu2~24.04) 13.3.0"},
	{"24.04.2", "6.8.0-57-generic", "#59-Ubuntu SMP PREEMPT_DYNAMIC Sat Mar 15 17:40:59 UTC 2025", "lcy02-amd64-108", "13.3.0-6ubuntu2~24.04) 13.3.0"},
	{"24.04.2", "6.8.0-60-generic", "#63-Ubuntu SMP PREEMPT_DYNAMIC Tue Apr 15 19:04:15 UTC 2025", "lcy02-amd64-098", "13.3.0-6ubuntu2~24.04) 13.3.0"},
}

// built is when the kernel was built, from uname -v.
func (k shellKernel) built() time.Time {
	i := strings.Index(k.build, "DYNAMIC ")
	t, _ := time.Parse("Mon Jan _2 15:04:05 MST 2006", k.build[i+len("DYNAMIC "):])
	return t
}

// distro is the release's name as the banner and /etc/issue give it.
func (k shellKernel) distro() string { return "Ubuntu " + k.point + " LTS" }

// kernelFor is the kernel a honeypot with seed boots: the seed's choice of
// shellKernels, or, if that was built after boot, the newest one built
// before it (the oldest if none was).
func kernelFor(seed [32]byte, boot time.Time) shellKernel {
	e := shellEnv{Seed: seed}
	k := shellKernels[e.seedN("kernel", len(shellKernels))]
	if !k.built().After(boot) {
		return k
	}
	k = shellKernels[0]
	for _, c := range shellKernels {
		if !c.built().After(boot) {
			k = c
		}
	}
	return k
}

// kernel is the kernel the persona booted.
func (e *shellEnv) kernel() shellKernel { return kernelFor(e.Seed, e.boot()) }

// osRelease is /etc/os-release, base-files 13ubuntu10's.
func (e *shellEnv) osRelease() string {
	return strings.ReplaceAll(shellOSRelease, "24.04.1", e.kernel().point)
}

// shellOSRelease is /etc/os-release for 24.04.1 (osRelease).
const shellOSRelease = `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=noble
LOGO=ubuntu-logo
`

// shellEtcFiles are the files of /etc the shell has.
var shellEtcFiles = []string{"hostname", "hosts", "issue", "lsb-release", "os-release", "passwd", "shadow"}

// shellVarDirs are the entries of /var.
var shellVarDirs = []struct {
	name, mode, group string
	booted            bool
}{
	{"backups", "drwxr-xr-x", "root", false}, {"cache", "drwxr-xr-x", "root", false}, {"crash", "drwxrwxrwt", "root", true},
	{"lib", "drwxr-xr-x", "root", false}, {"local", "drwxrwsr-x", "staff", false}, {"lock", "", "root", false},
	{"log", "drwxrwxr-x", "syslog", true}, {"mail", "drwxrwsr-x", "mail", false}, {"opt", "drwxr-xr-x", "root", false},
	{"run", "", "root", false}, {"spool", "drwxr-xr-x", "root", false}, {"tmp", "drwxrwxrwt", "root", true},
}

// shellTmpHidden are the directories systemd-tmpfiles makes in /tmp.
var shellTmpHidden = []string{".ICE-unix", ".X11-unix", ".XIM-unix", ".font-unix"}

// shellPrivateTmp are the services that run with a private /tmp.
var shellPrivateTmp = map[string]string{
	"ModemManager": "ModemManager", "polkitd": "polkit", "systemd-logind": "systemd-logind",
	"systemd-resolve": "systemd-resolved", "systemd-timesyn": "systemd-timesyncd", "upowerd": "upower",
}

// tmpDirs are /tmp's directories: snapd's, and one for each service with
// a private /tmp, named for the boot.
func (e *shellEnv) tmpDirs() []string {
	procs, _ := e.hostProcs()
	bootID := fmt.Sprintf("%08x%08x%08x%08x", e.seedN("boot-id/0/"+e.boot().String(), 1<<30), e.seedN("boot-id/1/"+e.boot().String(), 1<<30),
		e.seedN("boot-id/2/"+e.boot().String(), 1<<30), e.seedN("boot-id/3/"+e.boot().String(), 1<<30))
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var dirs []string
	for _, p := range procs {
		if p.comm == "snapd" {
			dirs = append(dirs, "snap-private-tmp")
		}
		unit, ok := shellPrivateTmp[p.comm]
		if !ok {
			continue
		}
		suffix := make([]byte, 6)
		for i := range suffix {
			suffix[i] = letters[e.seedN(fmt.Sprintf("tmp/%s/%d/%s", unit, i, e.boot()), len(letters))]
		}
		dirs = append(dirs, "systemd-private-"+bootID+"-"+unit+".service-"+string(suffix))
	}
	return dirs
}

// shellProcNames are /proc's entries that are not processes; "/" ends a
// directory's.
var shellProcNames = []string{"acpi/", "buddyinfo", "bus/", "cgroups", "cmdline", "consoles", "cpuinfo", "crypto",
	"devices", "diskstats", "dma", "driver/", "execdomains", "fb", "filesystems", "fs/", "interrupts", "iomem",
	"ioports", "irq/", "kallsyms", "kcore", "key-users", "keys", "kmsg", "kpagecgroup", "kpagecount", "kpageflags",
	"loadavg", "locks", "mdstat", "meminfo", "misc", "modules", "mounts", "mtrr", "net", "pagetypeinfo", "partitions",
	"pressure/", "schedstat", "scsi/", "self", "slabinfo", "softirqs", "stat", "swaps", "sys/", "sysrq-trigger",
	"sysvipc/", "thread-self", "timer_list", "tty/", "uptime", "version", "vmallocinfo", "vmstat", "zoneinfo"}

// shellCommandDir is where each command the shell answers lives, as which
// and type find it on the PATH.
var shellCommandDir = map[string]string{
	"whoami": "/usr/bin", "id": "/usr/bin", "hostname": "/usr/bin", "uname": "/usr/bin", "ls": "/usr/bin",
	"cat": "/usr/bin", "ps": "/usr/bin", "w": "/usr/bin", "env": "/usr/bin", "sudo": "/usr/bin", "grep": "/usr/bin",
	"egrep": "/usr/bin", "fgrep": "/usr/bin", "wc": "/usr/bin", "head": "/usr/bin", "tail": "/usr/bin", "awk": "/usr/bin",
	"mawk": "/usr/bin", "cut": "/usr/bin", "sort": "/usr/bin", "uniq": "/usr/bin", "tee": "/usr/bin", "wget": "/usr/bin",
	"curl": "/usr/bin", "nc": "/usr/bin", "ssh": "/usr/bin", "scp": "/usr/bin", "python3": "/usr/bin", "perl": "/usr/bin",
	"sh": "/usr/bin", "dash": "/usr/bin", "bash": "/usr/bin", "chmod": "/usr/bin", "chown": "/usr/bin", "rm": "/usr/bin",
	"mkdir": "/usr/bin", "touch": "/usr/bin", "mv": "/usr/bin", "cp": "/usr/bin", "apt": "/usr/bin", "apt-get": "/usr/bin",
	"dpkg": "/usr/bin", "crontab": "/usr/bin", "who": "/usr/bin", "last": "/usr/bin", "uptime": "/usr/bin", "free": "/usr/bin",
	"df": "/usr/bin", "nproc": "/usr/bin", "passwd": "/usr/bin", "su": "/usr/bin", "base64": "/usr/bin", "xargs": "/usr/bin",
	"which": "/usr/bin", "date": "/usr/bin", "sleep": "/usr/bin", "chpasswd": "/usr/sbin", "ip": "/usr/sbin",
	"kill": "/usr/bin", "true": "/usr/bin", "false": "/usr/bin", "echo": "/usr/bin", "printf": "/usr/bin", "pwd": "/usr/bin",
	"test": "/usr/bin", "[": "/usr/bin", "mount": "/usr/bin", "findmnt": "/usr/bin", "dmesg": "/usr/bin",
}

// sessionID is the login's number since boot, as logind gives it.
func (e *shellEnv) sessionID() int {
	n := 1 + e.seedN("session-id", 3)
	for k := 0; k < 64; k++ {
		at, _, _, ok := e.scheduledLogin(k)
		if !ok || at.Before(e.boot()) {
			break
		}
		n++
	}
	return n
}

// motd is what Ubuntu's update-motd shows at login, as on a server with
// no landscape-common: the help text, Ubuntu Pro's ESM notice and the
// updates waiting, how many from the seed and the week.
func (e *shellEnv) motd() string {
	var b strings.Builder
	b.WriteString(" * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n")
	b.WriteString("Expanded Security Maintenance for Applications is not enabled.\n\n")
	week := int(e.now().Sub(e.installed()) / (7 * 24 * time.Hour))
	n := e.seedN(fmt.Sprintf("updates/%d", week), 40)
	security := 0
	if n > 0 {
		security = e.seedN(fmt.Sprintf("security/%d", week), n+1)
	}
	switch n {
	case 1:
		b.WriteString("1 update can be applied immediately.\n")
	default:
		fmt.Fprintf(&b, "%d updates can be applied immediately.\n", n)
	}
	switch {
	case security == 1:
		b.WriteString("1 of these updates is a standard security update.\n")
	case security > 1:
		fmt.Fprintf(&b, "%d of these updates are standard security updates.\n", security)
	}
	if n > 0 {
		b.WriteString("To see these additional updates run: apt list --upgradable\n")
	}
	b.WriteString("\nEnable ESM Apps to receive additional future security updates.\nSee https://ubuntu.com/esm or run: sudo pro status\n\n")
	return b.String()
}

// shellRootDirs are the directories of / that are not links.
var shellRootDirs = []struct {
	name, mode string
	links      int
	size       int
	booted     bool // its time is the boot's
}{
	{"boot", "drwxr-xr-x", 4, 4096, false},
	{"dev", "drwxr-xr-x", 19, 4040, true},
	{"etc", "drwxr-xr-x", 96, 4096, false},
	{"home", "drwxr-xr-x", 3, 4096, false},
	{"media", "drwxr-xr-x", 2, 4096, false},
	{"mnt", "drwxr-xr-x", 2, 4096, false},
	{"opt", "drwxr-xr-x", 2, 4096, false},
	{"proc", "dr-xr-xr-x", 95, 0, true},
	{"root", "drwx------", 5, 4096, false},
	{"run", "drwxr-xr-x", 28, 880, true},
	{"srv", "drwxr-xr-x", 2, 4096, false},
	{"sys", "dr-xr-xr-x", 13, 0, true},
	{"tmp", "drwxrwxrwt", 12, 4096, true},
	{"usr", "drwxr-xr-x", 12, 4096, false},
	{"var", "drwxr-xr-x", 13, 4096, false},
}

// shellAccount is one line of /etc/passwd.
type shellAccount struct {
	name     string
	uid, gid int
	gecos    string
	home     string
	shell    string
}

func (e *shellEnv) accounts() []shellAccount {
	accounts := []shellAccount{
		{"root", 0, 0, "root", "/root", "/bin/bash"},
		{"daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"},
		{"bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"},
		{"sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"},
		{"sync", 4, 65534, "sync", "/bin", "/bin/sync"},
		{"www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"},
		{"nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"},
		{"systemd-network", 998, 998, "systemd Network Management", "/", "/usr/sbin/nologin"},
		{"systemd-resolve", 991, 991, "systemd Resolver", "/", "/usr/sbin/nologin"},
		{"syslog", 102, 102, "", "/nonexistent", "/usr/sbin/nologin"},
		{"sshd", 105, 65534, "", "/run/sshd", "/usr/sbin/nologin"},
	}
	if e.UID != 0 {
		accounts = append(accounts, shellAccount{e.User, 1000, 1000, ",,,", e.Home, "/bin/bash"})
	}
	return accounts
}

func groupName(a shellAccount) string {
	if a.gid == 65534 {
		return "nogroup"
	}
	return a.name
}

// etcFile is the content of /etc/name.
func (e *shellEnv) etcFile(name string) ([]byte, bool) {
	var b strings.Builder
	switch name {
	case "hostname":
		b.WriteString(e.Host + "\n")
	case "hosts":
		fmt.Fprintf(&b, "127.0.0.1 localhost\n127.0.1.1 %s\n\n# The following lines are desirable for IPv6 capable hosts\n"+
			"::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n", e.Host)
	case "os-release":
		b.WriteString(e.osRelease())
	case "issue":
		b.WriteString(e.kernel().distro() + " \\n \\l\n\n")
	case "lsb-release":
		b.WriteString("DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\nDISTRIB_CODENAME=noble\nDISTRIB_DESCRIPTION=\"" + e.kernel().distro() + "\"\n")
	case "passwd":
		for _, a := range e.accounts() {
			fmt.Fprintf(&b, "%s:x:%d:%d:%s:%s:%s\n", a.name, a.uid, a.gid, a.gecos, a.home, a.shell)
		}
	case "shadow":
		day := int(e.installed().Unix() / 86400)
		for _, a := range e.accounts() {
			field := "*"
			if a.name == "root" {
				field = e.rootHash()
			}
			fmt.Fprintf(&b, "%s:%s:%d:0:99999:7:::\n", a.name, field, day)
		}
	default:
		return nil, false
	}
	return []byte(b.String()), true
}

// rootHash is root's /etc/shadow field: a yescrypt string of this
// honeypot's own, which no password produces.
func (e *shellEnv) rootHash() string {
	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var raw []byte
	for i := 0; len(raw) < 65; i++ {
		sum := sha256.Sum256(append(append([]byte(nil), e.Seed[:]...), fmt.Sprintf("shadow-%d", i)...))
		raw = append(raw, sum[:]...)
	}
	out := make([]byte, 65)
	for i := range out {
		out[i] = alphabet[raw[i]%64]
	}
	return "$y$j9T$" + string(out[:22]) + "$" + string(out[22:])
}

// shellDotFile is a file Ubuntu puts in a new home directory.
type shellDotFile struct{ name, text string }

// dotFiles are the home directory's dot files, in name order: /etc/skel's
// (bash 5.2.21-2ubuntu4) for a user, base-files' (13ubuntu10) for root.
func (e *shellEnv) dotFiles() []shellDotFile {
	if e.UID == 0 {
		return []shellDotFile{{".bashrc", shellRootBashrc}, {".profile", shellRootProfile}}
	}
	return []shellDotFile{{".bash_logout", shellSkelBashLogout}, {".bashrc", shellSkelBashrc}, {".profile", shellSkelProfile}}
}

// dotFile answers the text of the home directory's dot file name; a
// configured file of that name takes its place.
func (e *shellEnv) dotFile(name string) (string, bool) {
	if f, configured := e.FS.Lookup(name); configured && f.Name == name {
		return "", false
	}
	for _, f := range e.dotFiles() {
		if f.name == name {
			return f.text, true
		}
	}
	return "", false
}

// shellService is a process the base system starts at boot.
type shellService struct {
	user, comm, args string
	vsz, rss         int // KiB
	stat, tty        string
	after            int    // seconds after boot it started
	perDay           int    // CPU seconds it uses a day
	optional         bool   // the seed decides whether it runs
	platform         string // it runs on this platform only ("": every one)
}

// shellServices are an Ubuntu 24.04 server's processes in the order they
// start.
var shellServices = []shellService{
	{"root", "systemd-journal", "/usr/lib/systemd/systemd-journald", 50392, 15232, "S<s", "?", 2, 40, false, ""},
	{"root", "multipathd", "/sbin/multipathd -d -s", 288968, 27008, "SLsl", "?", 3, 60, true, ""},
	{"root", "systemd-udevd", "/usr/lib/systemd/systemd-udevd", 29408, 7552, "Ss", "?", 3, 15, false, ""},
	{"systemd-network", "systemd-network", "/usr/lib/systemd/systemd-networkd", 19004, 9472, "Ss", "?", 5, 4, false, ""},
	{"systemd-resolve", "systemd-resolve", "/usr/lib/systemd/systemd-resolved", 21452, 12928, "Ss", "?", 5, 6, false, ""},
	{"systemd-timesync", "systemd-timesyn", "/usr/lib/systemd/systemd-timesyncd", 91024, 7808, "Ssl", "?", 5, 3, false, ""},
	{"root", "cron", "/usr/sbin/cron -f -P", 7200, 2816, "Ss", "?", 7, 6, false, ""},
	{"messagebus", "dbus-daemon", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", 9988, 5376, "Ss", "?", 7, 5, false, ""},
	{"root", "irqbalance", "/usr/sbin/irqbalance", 82792, 3840, "Ssl", "?", 7, 30, true, ""},
	{"root", "networkd-dispat", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", 30168, 19328, "Ss", "?", 7, 1, false, ""},
	{"polkitd", "polkitd", "/usr/lib/polkit-1/polkitd --no-debug", 308168, 7936, "Ssl", "?", 7, 2, false, ""},
	{"root", "systemd-logind", "/usr/lib/systemd/systemd-logind", 17996, 8064, "Ss", "?", 7, 2, false, ""},
	{"root", "udisksd", "/usr/libexec/udisks2/udisksd", 468868, 13184, "Ssl", "?", 7, 3, true, ""},
	{"syslog", "rsyslogd", "/usr/sbin/rsyslogd -n -iNONE", 222508, 6016, "Ssl", "?", 7, 3, false, ""},
	{"root", "ModemManager", "/usr/sbin/ModemManager", 392148, 12160, "Ssl", "?", 8, 1, true, ""},
	{"root", "qemu-ga", "/usr/sbin/qemu-ga", 85228, 3712, "Ssl", "?", 8, 4, true, "kvm"},
	{"root", "VGAuthService", "/usr/bin/VGAuthService", 15908, 9984, "Ss", "?", 8, 1, false, "vmware"},
	{"root", "vmtoolsd", "/usr/bin/vmtoolsd", 243532, 8832, "Ssl", "?", 8, 30, false, "vmware"},
	{"root", "snapd", "/usr/lib/snapd/snapd", 1544736, 31616, "Ssl", "?", 8, 40, true, ""},
	{"root", "agetty", `/sbin/agetty -o -p -- \u --keep-baud 115200,57600,38400,9600 - vt220`, 6148, 2048, "Ss+", "ttyS0", 9, 0, true, ""},
	{"root", "agetty", `/sbin/agetty -o -p -- \u --noclear - linux`, 6104, 1920, "Ss+", "tty1", 9, 0, false, ""},
	{"root", "unattended-upgr", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", 107016, 22784, "Ssl", "?", 9, 0, false, ""},
	{"root", "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 12020, 7936, "Ss", "?", 9, 1, false, ""},
}

// shellKernelThreads are a 6.8 kernel's threads: those before the ones of
// each CPU, those of each CPU but the first (%d), and those after.
var (
	shellKernelEarly = []string{"pool_workqueue_release", "kworker/R-rcu_g", "kworker/R-rcu_p", "kworker/R-slub_",
		"kworker/R-netns", "kworker/0:0H-events_highpri", "kworker/R-mm_pe", "rcu_tasks_kthread", "rcu_tasks_rude_kthread",
		"rcu_tasks_trace_kthread", "ksoftirqd/0", "rcu_preempt", "migration/0", "idle_inject/0", "cpuhp/0"}
	shellKernelPerCPU = []string{"cpuhp/%d", "idle_inject/%d", "migration/%d", "ksoftirqd/%d", "kworker/%d:0H-events_highpri"}
	shellKernelLate   = []string{"kdevtmpfs", "kworker/R-inet_", "kauditd", "khungtaskd", "oom_reaper", "kworker/R-write",
		"kcompactd0", "ksmd", "khugepaged", "kworker/R-kinte", "kworker/R-kbloc", "kworker/R-blkcg", "irq/9-acpi",
		"kworker/R-tpm_d", "kworker/R-ata_s", "kworker/R-md", "kworker/R-md_bi", "kworker/R-edac-", "kworker/R-devfr",
		"watchdogd", "kswapd0", "ecryptfs-kthread", "kworker/R-kthro", "kworker/R-acpi_", "scsi_eh_0", "kworker/R-scsi_",
		"kworker/R-mld", "kworker/R-ipv6_", "kworker/R-kstrp", "kworker/u5:0", "kworker/R-charg", "jbd2/%s", "kworker/R-ext4-"}
)

// hostProcs are the host's own processes, in pid order, and the pid the
// host's own activity had reached when the last of them started.
func (e *shellEnv) hostProcs() ([]shellProc, int) {
	boot := e.boot()
	now := e.now()
	m := e.machine()
	at := func(sec int) time.Time { return boot.Add(time.Duration(sec) * time.Second) }
	// cpu is the CPU time of a process that uses perDay seconds a day,
	// give or take half, at whole minutes.
	cpu := func(name string, start time.Time, perDay int) int {
		minutes := int(now.Sub(start) / time.Minute)
		rate := perDay * (50 + e.seedN("cpu/"+name, 100))
		return max(0, minutes) * rate / (1440 * 100)
	}
	size := func(name string, base int) int {
		if base == 0 {
			return 0
		}
		return (base * (90 + e.seedN("size/"+name, 21)) / 100) &^ 3
	}
	kernel := func(pid int, name string) shellProc {
		// The rescuers and high-priority workers idle (I<); the rest
		// sleep.
		stat := "S"
		if strings.HasPrefix(name, "kworker/R-") || strings.HasSuffix(name, "H-events_highpri") {
			stat = "I<"
		}
		return shellProc{user: "root", pid: pid, ppid: 2, tty: "?", stat: stat, start: at(0), comm: name, args: "[" + name + "]"}
	}

	procs := []shellProc{
		{user: "root", pid: 1, tty: "?", stat: "Ss", vsz: 22432, rss: size("init", 13312), start: at(0),
			cpuSeconds: cpu("init", at(0), 12), comm: "systemd", args: "/sbin/init"},
		{user: "root", pid: 2, tty: "?", stat: "S", start: at(0), comm: "kthreadd", args: "[kthreadd]"},
	}
	pid := 2
	next := func(label string) int {
		pid += 1 + e.seedN("kgap/"+label, 4)/3 // a gap now and then
		return pid
	}
	for _, name := range shellKernelEarly {
		procs = append(procs, kernel(next(name), name))
	}
	for c := 1; c < m.cpus; c++ {
		for _, f := range shellKernelPerCPU {
			name := fmt.Sprintf(f, c)
			procs = append(procs, kernel(next(name), name))
		}
	}
	for _, name := range shellKernelLate {
		if strings.Contains(name, "%s") {
			for _, fs := range e.filesystems() {
				if fs.journal != "" {
					procs = append(procs, kernel(next(fs.journal), fmt.Sprintf(name, fs.journal)))
				}
			}
			continue
		}
		procs = append(procs, kernel(next(name), name))
	}

	pid += 150 + e.seedN("services-start", 150)
	for _, s := range shellServices {
		if s.optional && e.seedN("runs/"+s.args, 3) == 0 || s.platform != "" && s.platform != m.platform.name {
			continue
		}
		start := at(s.after)
		procs = append(procs, shellProc{user: s.user, pid: pid, ppid: 1, tty: s.tty, stat: s.stat,
			vsz: s.vsz, rss: size(s.args, s.rss), start: start, cpuSeconds: cpu(s.args, start, s.perDay), comm: s.comm, args: s.args})
		pid += 1 + e.seedN("pgap/"+s.args, 60)
	}
	for i := range procs {
		p := &procs[i]
		if p.rss > 0 {
			p.mem = fmt.Sprintf("%.1f", float64(p.rss)*100/float64(m.memKB))
		} else {
			p.mem = "0.0"
		}
		p.cpu = shellCPUShare(p.cpuSeconds, now.Sub(p.start))
	}
	return procs, pid
}

// shellCPUShare is ps's %CPU: the CPU time over the time since the start.
func shellCPUShare(cpuSeconds int, since time.Duration) string {
	if since < time.Second {
		return "0.0"
	}
	return fmt.Sprintf("%.1f", math.Floor(float64(cpuSeconds)*1000/since.Seconds())/10)
}

// pidFloor is the pid the host's own activity has reached by now: a few
// processes a minute since boot (cron, timers), above its services.
func (e *shellEnv) pidFloor() int {
	if e.hostMax == 0 {
		_, e.hostMax = e.hostProcs()
	}
	minutes := int(e.now().Sub(e.boot()) / time.Minute)
	return e.hostMax + 100 + max(0, minutes)*(1+e.seedN("pids-per-minute", 3))/2
}

// loadAvg is the load average: low, as on an idle server, its level from
// the seed, its movement from the seed and the time, in steps of ten
// minutes (one), half an hour (five) and an hour (fifteen).
func (e *shellEnv) loadAvg() [3]float64 {
	now := e.now().Unix()
	base := float64(e.seedN("load-base", 100)) / 1000
	r := func(label string, step int64) float64 {
		return float64(e.seedN(fmt.Sprintf("load/%s/%d", label, now/step), 1000)) / 1000
	}
	l1 := base + math.Pow(r("1", 600), 3)*0.4
	l5 := base*0.8 + math.Pow(r("5", 1800), 2)*0.15
	l15 := base*0.6 + r("15", 3600)*0.06
	return [3]float64{math.Round(l1*100) / 100, math.Round(l5*100) / 100, math.Round(l15*100) / 100}
}

// The dot files, as the packages ship them.

const shellSkelBashrc = `# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
# See bash(1) for more options
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# If set, the pattern "**" used in a pathname expansion context will
# match all files and zero or more directories and subdirectories.
#shopt -s globstar

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
	# We have color support; assume it's compliant with Ecma-48
	# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
	# a case would tend to support setf rather than setaf.)
	color_prompt=yes
    else
	color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
`

const shellSkelProfile = `# ~/.profile: executed by the command interpreter for login shells.
# This file is not read by bash(1), if ~/.bash_profile or ~/.bash_login
# exists.
# see /usr/share/doc/bash/examples/startup-files for examples.
# the files are located in the bash-doc package.

# the default umask is set in /etc/profile; for setting the umask
# for ssh logins, install and configure the libpam-umask package.
#umask 022

# if running bash
if [ -n "$BASH_VERSION" ]; then
    # include .bashrc if it exists
    if [ -f "$HOME/.bashrc" ]; then
	. "$HOME/.bashrc"
    fi
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/bin" ] ; then
    PATH="$HOME/bin:$PATH"
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/.local/bin" ] ; then
    PATH="$HOME/.local/bin:$PATH"
fi
`

const shellSkelBashLogout = `# ~/.bash_logout: executed by bash(1) when login shell exits.

# when leaving the console clear the screen to increase privacy

if [ "$SHLVL" = 1 ]; then
    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q
fi
`

const shellRootBashrc = `# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
[ -z "$PS1" ] && return

# don't put duplicate lines in the history. See bash(1) for more options
# ... or force ignoredups and ignorespace
HISTCONTROL=ignoredups:ignorespace

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "$debian_chroot" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
	# We have color support; assume it's compliant with Ecma-48
	# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
	# a case would tend to support setf rather than setaf.)
	color_prompt=yes
    else
	color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
#if [ -f /etc/bash_completion ] && ! shopt -oq posix; then
#    . /etc/bash_completion
#fi
`

const shellRootProfile = `# ~/.profile: executed by Bourne-compatible login shells.

if [ "$BASH" ]; then
  if [ -f ~/.bashrc ]; then
    . ~/.bashrc
  fi
fi

mesg n 2> /dev/null || true
`

// shellLinks are the links of the tree: /bin, /lib, /lib64 and /sbin into
// /usr, as on Ubuntu since 20.04, and /var/run and /var/lock into /run.
var shellLinks = map[string]string{
	"/bin": "/usr/bin", "/lib": "/usr/lib", "/lib64": "/usr/lib64", "/sbin": "/usr/sbin",
	"/var/run": "/run", "/var/lock": "/run/lock",
}

// shellRootLinks are the links of /.
var shellRootLinks = []string{"bin", "lib", "lib64", "sbin"}

// shellToolSizes are the VSZ and RSS (KiB) of the tools a pipeline runs.
var shellToolSizes = map[string][2]int{
	"grep": {6480, 2304}, "wc": {5512, 1792}, "head": {5600, 1792}, "tail": {5600, 1792}, "awk": {5632, 1920},
	"sort": {5832, 1920}, "cut": {5580, 1792}, "uniq": {5580, 1792}, "sh": {2800, 1536}, "bash": {7760, 3584},
	"cat": {5580, 1792}, "tee": {5580, 1792}, "base64": {5580, 1792}, "xargs": {5612, 1792}, "sudo": {11240, 5360},
}
