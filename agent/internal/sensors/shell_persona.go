// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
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

// shellMachine is the persona's hardware.
type shellMachine struct {
	cpus  int
	memKB int // MemTotal, KiB
}

// machine is the seed's hardware: a small virtual server.
func (e *shellEnv) machine() shellMachine {
	cpus := []int{1, 2, 2, 2, 4, 4, 4, 8}[e.seedN("cpus", 8)]
	gib := cpus * []int{1, 2, 2, 4}[e.seedN("memory-per-cpu", 4)]
	// What the kernel reserves for itself leaves 95 to 97 per cent.
	kb := gib << 20 * (950 + e.seedN("memory-reserved", 25)) / 1000
	return shellMachine{cpus: cpus, memKB: kb &^ 3}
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
	after            int  // seconds after boot it started
	perDay           int  // CPU seconds it uses a day
	optional         bool // the seed decides whether it runs
}

// shellServices are an Ubuntu 24.04 server's processes in the order they
// start.
var shellServices = []shellService{
	{"root", "systemd-journal", "/usr/lib/systemd/systemd-journald", 50392, 15232, "S<s", "?", 2, 40, false},
	{"root", "multipathd", "/sbin/multipathd -d -s", 288968, 27008, "SLsl", "?", 3, 60, true},
	{"root", "systemd-udevd", "/usr/lib/systemd/systemd-udevd", 29408, 7552, "Ss", "?", 3, 15, false},
	{"systemd-network", "systemd-network", "/usr/lib/systemd/systemd-networkd", 19004, 9472, "Ss", "?", 5, 4, false},
	{"systemd-resolve", "systemd-resolve", "/usr/lib/systemd/systemd-resolved", 21452, 12928, "Ss", "?", 5, 6, false},
	{"systemd-timesync", "systemd-timesyn", "/usr/lib/systemd/systemd-timesyncd", 91024, 7808, "Ssl", "?", 5, 3, false},
	{"root", "cron", "/usr/sbin/cron -f -P", 7200, 2816, "Ss", "?", 7, 6, false},
	{"messagebus", "dbus-daemon", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", 9988, 5376, "Ss", "?", 7, 5, false},
	{"root", "irqbalance", "/usr/sbin/irqbalance", 82792, 3840, "Ssl", "?", 7, 30, true},
	{"root", "networkd-dispat", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", 30168, 19328, "Ss", "?", 7, 1, false},
	{"polkitd", "polkitd", "/usr/lib/polkit-1/polkitd --no-debug", 308168, 7936, "Ssl", "?", 7, 2, false},
	{"root", "systemd-logind", "/usr/lib/systemd/systemd-logind", 17996, 8064, "Ss", "?", 7, 2, false},
	{"root", "udisksd", "/usr/libexec/udisks2/udisksd", 468868, 13184, "Ssl", "?", 7, 3, true},
	{"syslog", "rsyslogd", "/usr/sbin/rsyslogd -n -iNONE", 222508, 6016, "Ssl", "?", 7, 3, false},
	{"root", "ModemManager", "/usr/sbin/ModemManager", 392148, 12160, "Ssl", "?", 8, 1, true},
	{"root", "qemu-ga", "/usr/sbin/qemu-ga", 85228, 3712, "Ssl", "?", 8, 4, true},
	{"root", "snapd", "/usr/lib/snapd/snapd", 1544736, 31616, "Ssl", "?", 8, 40, true},
	{"root", "agetty", `/sbin/agetty -o -p -- \u --keep-baud 115200,57600,38400,9600 - vt220`, 6148, 2048, "Ss+", "ttyS0", 9, 0, true},
	{"root", "agetty", `/sbin/agetty -o -p -- \u --noclear - linux`, 6104, 1920, "Ss+", "tty1", 9, 0, false},
	{"root", "unattended-upgr", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", 107016, 22784, "Ssl", "?", 9, 0, false},
	{"root", "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 12020, 7936, "Ss", "?", 9, 1, false},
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
		"kworker/R-mld", "kworker/R-ipv6_", "kworker/R-kstrp", "kworker/u5:0", "kworker/R-charg", "jbd2/sda1-8", "kworker/R-ext4-"}
)

// hostProcs are the host's own processes, in pid order, and the pid the
// host's own activity had reached when the last of them started.
func (e *shellEnv) hostProcs() ([]shellProc, int) {
	boot := e.boot()
	now := e.Now().UTC()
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
		procs = append(procs, kernel(next(name), name))
	}

	pid += 150 + e.seedN("services-start", 150)
	for _, s := range shellServices {
		if s.optional && e.seedN("runs/"+s.args, 3) == 0 {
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
	minutes := int(e.Now().Sub(e.boot()) / time.Minute)
	return e.hostMax + 100 + max(0, minutes)*(1+e.seedN("pids-per-minute", 3))/2
}

// loadAvg is the load average: low, as on an idle server, its level from
// the seed, its movement from the seed and the time, in steps of ten
// minutes (one), half an hour (five) and an hour (fifteen).
func (e *shellEnv) loadAvg() [3]float64 {
	now := e.Now().Unix()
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
