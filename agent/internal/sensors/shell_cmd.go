// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The shell's commands and the tree they read. Paths are resolved as
// strings (package path, which touches no file system) against the tree
// below, which lives in memory.

// shellCommandTable is the commands the shell answers, by name; init
// functions fill it.
var shellCommandTable = map[string]func(*shellEnv, []string, *shellIO) int{}

// --- the tree ---

// shellNode is one entry of the tree, as ls -l shows it.
type shellNode struct {
	name   string
	mode   string // "drwxr-xr-x", "-rw-r--r--", "lrwxrwxrwx"
	links  int
	owner  string
	group  string
	size   int
	mod    time.Time
	target string // a link's
}

func (n shellNode) isDir() bool { return strings.HasPrefix(n.mode, "d") }

// stamp is a time near base this honeypot always gives name.
func (e *shellEnv) stamp(name string, base time.Time) time.Time {
	return base.Add(time.Duration(e.seedN("stamp/"+name, 6*3600)) * time.Second)
}

// shellCleanPath is p cleaned as a path string.
func shellCleanPath(p string) string { return path.Clean(p) }

// resolve answers the absolute, clean form of p from the working
// directory, with the tree's links followed.
func (e *shellEnv) resolve(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = e.Cwd + "/" + p
	}
	p = path.Clean(p)
	for link, to := range shellLinks {
		if p == link || strings.HasPrefix(p, link+"/") {
			return to + p[len(link):]
		}
	}
	return p
}

// dir answers the entries of the directory at p (resolved), whether it is
// one, and whether the user may read it. Names starting with a dot are
// dotNodes'.
func (e *shellEnv) dir(p string) (entries []shellNode, isDir, allowed bool) {
	boot, inst := e.boot(), e.installed()
	node := func(name, mode string, links, size int, owner, group string, mod time.Time) shellNode {
		return shellNode{name: name, mode: mode, links: links, owner: owner, group: group, size: size, mod: mod}
	}
	switch p {
	case "/":
		for _, l := range shellRootLinks {
			entries = append(entries, shellNode{name: l, mode: "lrwxrwxrwx", links: 1, owner: "root", group: "root",
				size: len("usr/" + l), mod: e.stamp(l, inst), target: "usr/" + l})
		}
		for _, d := range shellRootDirs {
			base := inst
			if d.booted {
				base = boot
			}
			links := d.links
			if d.name == "tmp" {
				links = 2 + len(e.tmpDirs()) + len(shellTmpHidden)
			}
			entries = append(entries, node(d.name, d.mode, links, d.size, "root", "root", e.stamp(d.name, base)))
		}
		return entries, true, true
	case "/etc":
		for _, name := range shellEtcFiles {
			data, _ := e.etcFile(name)
			n := node(name, "-rw-r--r--", 1, len(data), "root", "root", e.stamp(name, inst))
			if name == "shadow" {
				n.mode, n.group = "-rw-r-----", "shadow"
			}
			if name == "hostname" || name == "hosts" {
				n.mod = e.stamp(name, inst.Add(30*time.Minute))
			}
			entries = append(entries, n)
		}
		return entries, true, true
	case "/home":
		if e.UID != 0 {
			entries = append(entries, e.homeNode(e.User))
		}
		return entries, true, true
	case "/usr":
		for _, name := range shellRootLinks {
			entries = append(entries, node(name, "drwxr-xr-x", 2, 4096, "root", "root", e.stamp("usr/"+name, inst)))
		}
		return entries, true, true
	case "/var":
		for _, d := range shellVarDirs {
			n := node(d.name, d.mode, 2, 4096, "root", d.group, e.stamp("var/"+d.name, inst))
			if d.booted {
				n.mod = e.stamp("var/"+d.name, boot)
			}
			if target, ok := shellLinks["/var/"+d.name]; ok {
				n.mode, n.links, n.size, n.target = "lrwxrwxrwx", 1, len(target), target
			}
			entries = append(entries, n)
		}
		return entries, true, true
	case e.Home:
		for _, f := range e.FS.Files() {
			entries = append(entries, node(f.Name, "-rw-r--r--", 1, len(f.Data), e.User, e.User, f.Modified))
		}
		return entries, true, true
	case "/root":
		return nil, true, false
	case "/tmp", "/var/tmp":
		for _, name := range e.tmpDirs() {
			entries = append(entries, node(name, "drwx------", 3, 4096, "root", "root", e.stamp(p+name, boot)))
		}
		return entries, true, true
	case "/proc":
		procs := e.procs("")
		for _, pr := range procs {
			entries = append(entries, node(fmt.Sprint(pr.pid), "dr-xr-xr-x", 9, 0, pr.user, pr.user, boot))
		}
		for _, name := range shellProcNames {
			mode, links := "-r--r--r--", 1
			if strings.HasSuffix(name, "/") {
				name, mode, links = strings.TrimSuffix(name, "/"), "dr-xr-xr-x", 2
			}
			entries = append(entries, node(name, mode, links, 0, "root", "root", boot))
		}
		return entries, true, true
	case "/run":
		entries = append(entries, node("lock", "drwxrwxrwt", 2, 60, "root", "root", e.stamp("run/lock", boot)),
			node("user", "drwxr-xr-x", 3, 60, "root", "root", e.stamp("run/user", boot)))
		return entries, true, true
	case "/run/user":
		uid := fmt.Sprint(e.UID)
		return []shellNode{node(uid, "drwx------", 3, 80, e.User, e.User, e.started)}, true, true
	case "/var/log", "/usr/bin", "/usr/lib", "/usr/lib64", "/usr/sbin", "/run/lock", "/dev/shm":
		return nil, true, true
	}
	if parent, name := path.Split(p); parent == "/" {
		for _, d := range shellRootDirs {
			if d.name == name {
				return nil, true, true
			}
		}
	} else if parent == "/var/" {
		for _, d := range shellVarDirs {
			if d.name == name {
				return nil, true, true
			}
		}
	} else if parent == "/tmp/" || parent == "/var/tmp/" {
		for _, d := range e.tmpDirs() {
			if d == name {
				return nil, true, e.UID == 0
			}
		}
		for _, d := range shellTmpHidden {
			if d == name {
				return nil, true, true
			}
		}
	} else if parent == "/run/user/" && name == fmt.Sprint(e.UID) {
		return nil, true, true
	}
	return nil, false, false
}

// homeNode is a user's home directory as its parent lists it.
func (e *shellEnv) homeNode(name string) shellNode {
	return shellNode{name: name, mode: "drwxr-x---", links: 2, owner: e.User, group: e.User, size: 4096, mod: e.stamp("home", e.installed())}
}

// dotNodes are what ls -a adds to a directory: . and .., the files Ubuntu
// puts in a home directory, and /tmp's hidden directories.
func (e *shellEnv) dotNodes(p string) []shellNode {
	inst := e.installed()
	self := shellNode{name: ".", mode: "drwxr-xr-x", links: 2, owner: "root", group: "root", size: 4096, mod: e.stamp(p, inst)}
	parent := shellNode{name: "..", mode: "drwxr-xr-x", links: 19, owner: "root", group: "root", size: 4096, mod: e.stamp("/", inst)}
	if dir, name := path.Split(p); dir == "/" {
		for _, n := range func() []shellNode { n, _, _ := e.dir("/"); return n }() {
			if n.name == name {
				self = n
				self.name = "."
			}
		}
	}
	if p == "/home" {
		self.links = 3
	}
	if path.Dir(p) == "/home" {
		parent.links = 3
		parent.mod = e.stamp("/home", inst)
	}
	if p == "/tmp" || p == "/var/tmp" {
		nodes := []shellNode{self, parent}
		if p == "/var/tmp" {
			nodes[0].mode = "drwxrwxrwt"
			return nodes
		}
		for _, name := range shellTmpHidden {
			nodes = append(nodes, shellNode{name: name, mode: "drwxrwxrwt", links: 2, owner: "root", group: "root", size: 4096, mod: e.stamp("tmp/"+name, e.boot())})
		}
		return nodes
	}
	if p != e.Home {
		return []shellNode{self, parent}
	}
	self = e.homeNode(".")
	if e.UID == 0 {
		self.mode, self.links = "drwx------", 5
	}
	nodes := []shellNode{self, parent}
	for _, f := range e.dotFiles() {
		if _, ok := e.dotFile(f.name); ok {
			nodes = append(nodes, shellNode{name: f.name, mode: "-rw-r--r--", links: 1, owner: e.User, group: e.User, size: len(f.text), mod: e.stamp("home", inst)})
		}
	}
	return nodes
}

// file answers the file at p (resolved): a configured file in the home
// directory, by its exact name, a dot file there, or one of /etc's or
// /proc's. denied is set for a file the user may not read.
func (e *shellEnv) file(p string) (data []byte, decoy DecoyFile, isDecoy, found, denied bool) {
	dir, name := path.Split(p)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "/"
	}
	switch {
	case dir == e.Home:
		if f, ok := e.FS.Lookup(name); ok && f.Name == name {
			return f.Data, f, true, true, false
		}
		if text, ok := e.dotFile(name); ok {
			return []byte(text), DecoyFile{}, false, true, false
		}
	case dir == "/etc":
		if name == "shadow" && e.UID != 0 {
			return nil, DecoyFile{}, false, true, true
		}
		if data, ok := e.etcFile(name); ok {
			return data, DecoyFile{}, false, true, false
		}
	case dir == "/proc":
		if data, ok := e.procFile(name); ok {
			return data, DecoyFile{}, false, true, false
		}
	case dir == "/root" && e.UID != 0:
		return nil, DecoyFile{}, false, false, true
	}
	return nil, DecoyFile{}, false, false, false
}

// --- the commands ---

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"whoami":   func(e *shellEnv, _ []string, x *shellIO) int { fmt.Fprintln(x.out, e.User); return 0 },
		"id":       (*shellEnv).id,
		"hostname": (*shellEnv).hostname,
		"uname":    (*shellEnv).uname,
		"ls":       (*shellEnv).ls,
		"cat":      (*shellEnv).cat,
		"ps":       (*shellEnv).ps,
		"w":        (*shellEnv).w,
		"env":      (*shellEnv).env,
		"sudo":     (*shellEnv).sudo,
	} {
		shellCommandTable[name] = f
	}
}

func (e *shellEnv) id(args []string, x *shellIO) int {
	var flags string
	var names []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags += a[1:]
		} else {
			names = append(names, a)
		}
	}
	accounts := e.accounts()
	who := accounts[len(accounts)-1]
	if e.UID == 0 {
		who = accounts[0]
	}
	if len(names) > 0 {
		found := false
		for _, a := range accounts {
			if a.name == names[0] {
				who, found = a, true
			}
		}
		if !found {
			fmt.Fprintf(x.err, "id: ‘%s’: no such user\n", names[0])
			return 1
		}
	}
	type group struct {
		id   int
		name string
	}
	groups := []group{{who.gid, groupName(who)}}
	if who.uid == 1000 {
		groups = append(groups, group{27, "sudo"})
	}
	byName := strings.ContainsRune(flags, 'n')
	show := func(id int, name string) string {
		if byName {
			return name
		}
		return strconv.Itoa(id)
	}
	switch {
	case strings.ContainsRune(flags, 'u'):
		fmt.Fprintln(x.out, show(who.uid, who.name))
	case strings.ContainsRune(flags, 'G'):
		var parts []string
		for _, g := range groups {
			parts = append(parts, show(g.id, g.name))
		}
		fmt.Fprintln(x.out, strings.Join(parts, " "))
	case strings.ContainsRune(flags, 'g'):
		fmt.Fprintln(x.out, show(who.gid, groupName(who)))
	default:
		var parts []string
		for _, g := range groups {
			parts = append(parts, fmt.Sprintf("%d(%s)", g.id, g.name))
		}
		fmt.Fprintf(x.out, "uid=%d(%s) gid=%d(%s) groups=%s\n", who.uid, who.name, who.gid, groupName(who), strings.Join(parts, ","))
	}
	return 0
}

// hostname answers the host's name, -I its address (a private one); it
// may not be changed.
func (e *shellEnv) hostname(args []string, x *shellIO) int {
	for _, a := range args {
		switch {
		case a == "-I" || a == "--all-ip-addresses" || a == "-i" || a == "--ip-address":
			fmt.Fprintf(x.out, "%s \n", e.hostAddr())
			return 0
		case strings.HasPrefix(a, "-"):
		default:
			if e.UID == 0 {
				return 0
			}
			fmt.Fprint(x.err, "hostname: you must be root to change the host name\n")
			return 1
		}
	}
	fmt.Fprintln(x.out, e.Host)
	return 0
}

func (e *shellEnv) uname(args []string, x *shellIO) int {
	// GNU uname's fields, in its order.
	fields := []struct {
		flag  byte
		value string
	}{
		{'s', "Linux"}, {'n', e.Host}, {'r', e.kernel().release}, {'v', e.kernel().build},
		{'m', shellArch}, {'p', shellArch}, {'i', shellArch}, {'o', "GNU/Linux"},
	}
	want := map[byte]bool{}
	for _, a := range args {
		if a == "--all" {
			a = "-a"
		}
		if !strings.HasPrefix(a, "-") || len(a) < 2 || strings.HasPrefix(a, "--") {
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(x.err, "uname: unrecognized option '%s'\nTry 'uname --help' for more information.\n", a)
			} else {
				fmt.Fprintf(x.err, "uname: extra operand ‘%s’\nTry 'uname --help' for more information.\n", a)
			}
			return 1
		}
		for i := 1; i < len(a); i++ {
			c := a[i]
			if c == 'a' {
				for _, f := range fields {
					want[f.flag] = true
				}
				continue
			}
			if strings.IndexByte("snrvmpio", c) < 0 {
				fmt.Fprintf(x.err, "uname: invalid option -- '%c'\nTry 'uname --help' for more information.\n", c)
				return 1
			}
			want[c] = true
		}
	}
	if len(want) == 0 {
		want['s'] = true
	}
	var parts []string
	for _, f := range fields {
		if want[f.flag] {
			parts = append(parts, f.value)
		}
	}
	fmt.Fprintln(x.out, strings.Join(parts, " "))
	return 0
}

// shellCollate is the order ls sorts names in under en_US.UTF-8: letters
// and digits only, case ignored, then the bytes.
func shellCollate(a, b string) bool {
	// The keys are compared as they are read, with no copy made: sort
	// calls this for every pair it compares.
	i, j := 0, 0
	for {
		ca, oka := shellCollateNext(a, &i)
		cb, okb := shellCollateNext(b, &j)
		switch {
		case !oka && !okb:
			return a < b
		case !oka || !okb:
			return !oka
		case ca != cb:
			return ca < cb
		}
	}
}

// shellCollateNext answers the next byte of s's key from *i on, and moves
// *i past it: letters lowered, digits and bytes from 0x80 as they are,
// anything else skipped. false: the key has ended.
func shellCollateNext(s string, i *int) (byte, bool) {
	for *i < len(s) {
		c := s[*i]
		*i++
		switch {
		case c >= 'A' && c <= 'Z':
			return c + 'a' - 'A', true
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80:
			return c, true
		}
	}
	return 0, false
}

// shellLsFlags are the ls options the shell reads.
type shellLsFlags struct {
	long, all, almost, one, columns, self, classify bool
	quote                                           bool // names are quoted as GNU ls quotes them on a terminal
}

// onTerminal reports whether out is the session's terminal: a command
// writing there with a PTY writes to a terminal, not a pipe or a file.
func (e *shellEnv) onTerminal(out io.Writer) bool {
	if !e.PTY {
		return false
	}
	return e.sess == nil || out == io.Writer(e.sess.out)
}

// shellLsQuote quotes name as GNU ls does on a terminal (its default
// quoting style there, shell-escape): as it is when the shell would read
// it as it is, otherwise in single quotes, or double quotes when it holds
// a single quote and nothing double quotes would change; a single quote
// in single quotes is written '\”. A control character is shown as "?".
func shellLsQuote(name string) string {
	need, single, special := false, false, false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c < 0x20 || c == 0x7f:
			need = true
		case c == '\'':
			need, single = true, true
		case strings.IndexByte(" !\"$&()*;<=>?[\\^`|", c) >= 0:
			need = true
			special = special || strings.IndexByte("\"$\\`!", c) >= 0
		case (c == '#' || c == '~') && i == 0:
			need = true
		case (c == '{' || c == '}') && len(name) == 1:
			need = true
		}
	}
	if !need {
		return name
	}
	shown := []byte(name)
	for i, c := range shown {
		if c < 0x20 || c == 0x7f {
			shown[i] = '?'
		}
	}
	if single && !special {
		return "\"" + string(shown) + "\""
	}
	return "'" + strings.ReplaceAll(string(shown), "'", `'\''`) + "'"
}

func (e *shellEnv) ls(args []string, x *shellIO) int {
	term := e.onTerminal(x.out)
	f := shellLsFlags{one: !term, quote: term}
	var operands []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 && !strings.HasPrefix(a, "--") {
			for _, c := range a[1:] {
				switch c {
				case 'l':
					f.long = true
				case 'a':
					f.all = true
				case 'A':
					f.almost = true
				case '1':
					f.one = true
				case 'C':
					f.columns, f.one = true, false
				case 'd':
					f.self = true
				case 'F':
					f.classify = true
				}
			}
			continue
		}
		if a == "--classify" {
			f.classify = true
		}
		if strings.HasPrefix(a, "--") {
			continue
		}
		operands = append(operands, a)
	}
	if len(operands) == 0 {
		operands = []string{"."}
	}
	status := 0
	var files []shellNode
	type listing struct {
		name    string
		entries []shellNode
	}
	var dirs []listing
	for _, op := range operands {
		p := e.resolve(op)
		entries, isDir, allowed := e.dir(p)
		if isDir && f.self {
			n := e.dotNodes(p)[0]
			n.name = op
			files = append(files, n)
			continue
		}
		if isDir && !allowed {
			fmt.Fprintf(x.err, "ls: cannot open directory '%s': Permission denied\n", op)
			status = 2
			continue
		}
		if isDir {
			if f.all {
				entries = append(e.dotNodes(p), entries...)
			} else if f.almost {
				entries = append(e.dotNodes(p)[2:], entries...)
			}
			dirs = append(dirs, listing{op, entries})
			continue
		}
		data, _, _, found, denied := e.file(p)
		if found && !denied {
			n := shellNode{name: op, mode: "-rw-r--r--", links: 1, owner: "root", group: "root", size: len(data), mod: e.stamp(path.Base(p), e.installed())}
			if dir, _ := path.Split(p); dir == e.Home+"/" {
				n.owner, n.group = e.User, e.User
				if cf, ok := e.FS.Lookup(path.Base(p)); ok && cf.Name == path.Base(p) {
					n.mod = cf.Modified
				}
			} else if dir == "/proc/" {
				n.mode, n.size, n.mod = "-r--r--r--", 0, e.boot()
			}
			files = append(files, n)
			continue
		}
		if found && denied {
			// /etc/shadow exists; ls shows it even when cat may not read it.
			for _, n := range func() []shellNode { n, _, _ := e.dir("/etc"); return n }() {
				if n.name == path.Base(p) {
					n.name = op
					files = append(files, n)
				}
			}
			continue
		}
		fmt.Fprintf(x.err, "ls: cannot access '%s': No such file or directory\n", op)
		status = 2
	}
	sort.SliceStable(files, func(i, j int) bool { return shellCollate(files[i].name, files[j].name) })
	sort.SliceStable(dirs, func(i, j int) bool { return shellCollate(dirs[i].name, dirs[j].name) })
	if len(files) > 0 {
		e.lsWrite(x.out, files, f, false)
	}
	headers := len(dirs)+len(files) > 1 || status != 0 && len(dirs) > 0
	for i, d := range dirs {
		if headers {
			if i > 0 || len(files) > 0 {
				fmt.Fprintln(x.out)
			}
			fmt.Fprintf(x.out, "%s:\n", d.name)
		}
		sort.SliceStable(d.entries, func(i, j int) bool { return shellCollate(d.entries[i].name, d.entries[j].name) })
		e.lsWrite(x.out, d.entries, f, true)
	}
	return status
}

// lsWrite writes nodes as ls does: long lines (with the total for a
// directory), a name a line, or columns as wide as the terminal.
func (e *shellEnv) lsWrite(out io.Writer, nodes []shellNode, f shellLsFlags, total bool) {
	suffix := func(n shellNode) string {
		switch {
		case !f.classify:
			return ""
		case n.isDir():
			return "/"
		case n.mode[0] == 'l' && !f.long:
			return "@"
		}
		return ""
	}
	quote := func(name string) string {
		if f.quote {
			return shellLsQuote(name)
		}
		return name
	}
	// When a name is quoted the others are shown a space in, so the
	// names line up past the quote (not one a line).
	indent := ""
	for _, n := range nodes {
		if q := quote(n.name); q != n.name && (q[0] == '\'' || q[0] == '"') && (f.long || !f.one) {
			indent = " "
			break
		}
	}
	show := func(n shellNode) string {
		if q := quote(n.name); q != n.name {
			return q
		}
		return indent + n.name
	}
	if f.long {
		var blocks, wLinks, wOwner, wGroup, wSize int
		for _, n := range nodes {
			if n.mode[0] != 'l' {
				blocks += (n.size + 4095) / 4096 * 4
			}
			wLinks = max(wLinks, len(strconv.Itoa(n.links)))
			wOwner = max(wOwner, len(n.owner))
			wGroup = max(wGroup, len(n.group))
			wSize = max(wSize, len(strconv.Itoa(n.size)))
		}
		if total {
			fmt.Fprintf(out, "total %d\n", blocks)
		}
		now := e.now()
		for _, n := range nodes {
			when := n.mod.UTC().Format("Jan _2 15:04")
			if age := now.Sub(n.mod); age > 182*24*time.Hour || age < -time.Hour {
				when = n.mod.UTC().Format("Jan _2  2006")
			}
			name := show(n) + suffix(n)
			if n.target != "" {
				name += " -> " + quote(n.target)
			}
			fmt.Fprintf(out, "%s %*d %-*s %-*s %*d %s %s\n", n.mode, wLinks, n.links, wOwner, n.owner, wGroup, n.group, wSize, n.size, when, name)
		}
		return
	}
	names := make([]string, len(nodes))
	for i, n := range nodes {
		names[i] = show(n) + suffix(n)
	}
	if f.one {
		for _, n := range names {
			fmt.Fprintln(out, n)
		}
		return
	}
	for _, row := range shellColumns(names, e.Width) {
		fmt.Fprintln(out, row)
	}
}

// shellColumns lays names out as GNU ls does on a terminal: down the
// columns, as few rows as fit in width, two spaces between columns.
func shellColumns(names []string, width int) []string {
	n := len(names)
	if n == 0 {
		return nil
	}
	for rows := 1; rows <= n; rows++ {
		cols := (n + rows - 1) / rows
		widths := make([]int, cols)
		for i, name := range names {
			widths[i/rows] = max(widths[i/rows], len(name))
		}
		line := 0
		for c, w := range widths {
			line += w
			if c < cols-1 {
				line += 2
			}
		}
		if line >= width && rows < n {
			continue
		}
		out := make([]string, rows)
		for r := 0; r < rows; r++ {
			var b strings.Builder
			for c := 0; c < cols; c++ {
				i := c*rows + r
				if i >= n {
					break
				}
				if c > 0 {
					b.WriteString(strings.Repeat(" ", widths[c-1]+2-len(names[(c-1)*rows+r])))
				}
				b.WriteString(names[i])
			}
			out[r] = b.String()
		}
		return out
	}
	return names
}

// cat prints its files, or its input when it has none (or "-"). The first
// configured file it prints is reported with the command.
func (e *shellEnv) cat(args []string, x *shellIO) int {
	status, any, stdinRead := 0, false, false
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			continue
		}
		any = true
		if a == "-" {
			// The input is read once: a second "-" finds its end.
			if !stdinRead {
				_, _ = x.out.Write(x.stdin)
				stdinRead = true
			}
			continue
		}
		p := e.resolve(a)
		if _, isDir, _ := e.dir(p); isDir {
			fmt.Fprintf(x.err, "cat: %s: Is a directory\n", a)
			status = 1
			continue
		}
		data, decoy, isDecoy, found, denied := e.file(p)
		switch {
		case denied:
			fmt.Fprintf(x.err, "cat: %s: Permission denied\n", a)
			status = 1
		case !found:
			fmt.Fprintf(x.err, "cat: %s: No such file or directory\n", a)
			status = 1
		default:
			// Reported before it is shown: a read past the session's
			// reports ends the session, and the file is not shown.
			if isDecoy {
				e.readDecoy(decoy, len(data))
				if e.gone() {
					return 1
				}
			}
			_, _ = x.out.Write(data)
		}
	}
	if !any {
		_, _ = x.out.Write(x.stdin)
	}
	return status
}

// shellProc is one row of ps.
type shellProc struct {
	user       string
	pid, ppid  int
	cpu, mem   string
	vsz, rss   int
	tty, stat  string
	start      time.Time
	cpuSeconds int
	comm, args string
}

// procs are the host's processes and the session's: sshd's privileged
// child (not for root), the user's systemd, sshd's child, bash (in an exec,
// when the script runs more than one command), the pipeline's other
// commands, and ps itself.
func (e *shellEnv) procs(psArgs string) []shellProc {
	procs, _ := e.hostProcs()
	listener := 0
	for _, p := range procs {
		if p.comm == "sshd" {
			listener = p.pid
		}
	}
	m := e.machine()
	add := func(p shellProc) {
		p.rss = p.rss * (95 + e.seedN("session-size/"+p.args, 11)) / 100 &^ 3
		p.mem = fmt.Sprintf("%.1f", float64(p.rss)*100/float64(m.memKB))
		p.cpu = "0.0"
		procs = append(procs, p)
	}
	tty, link := "pts/0", e.User+"@pts/0"
	if !e.PTY {
		tty, link = "?", e.User+"@notty"
	}
	parent := listener
	if e.UID != 0 {
		add(shellProc{user: "root", pid: e.pid.priv, ppid: listener, vsz: 14876, rss: 9216, tty: "?", stat: "Ss", start: e.started, comm: "sshd", args: "sshd: " + e.User + " [priv]"})
		parent = e.pid.priv
	}
	add(shellProc{user: e.User, pid: e.pid.manager, ppid: 1, vsz: 20112, rss: 11264, tty: "?", stat: "Ss", start: e.started, comm: "systemd", args: "/usr/lib/systemd/systemd --user"})
	add(shellProc{user: e.User, pid: e.pid.sdpam, ppid: e.pid.manager, vsz: 21148, rss: 3516, tty: "?", stat: "S", start: e.started, comm: "(sd-pam)", args: "(sd-pam)"})
	childStat := "S"
	if e.UID == 0 {
		childStat = "Ss"
	}
	add(shellProc{user: e.User, pid: e.pid.child, ppid: parent, vsz: 15024, rss: 6904, tty: "?", stat: childStat, start: e.started, comm: "sshd", args: "sshd: " + link})
	shell := e.pid.child
	switch {
	case !e.Exec:
		add(shellProc{user: e.User, pid: e.pid.bash, ppid: e.pid.child, vsz: 8648, rss: 5376, tty: tty, stat: "Ss", start: e.started, comm: "bash", args: "-bash"})
		shell = e.pid.bash
	case e.execMany:
		add(shellProc{user: e.User, pid: e.pid.bash, ppid: e.pid.child, vsz: 7760, rss: 3584, tty: tty, stat: "Ss", start: e.started, comm: "bash", args: "bash -c " + e.script})
		shell = e.pid.bash
	}
	fg := ""
	if e.PTY {
		fg = "+"
	}
	for _, p := range e.pipeline {
		if p.pid == e.curPID || p.pid == 0 {
			continue
		}
		name, _, _ := strings.Cut(p.args, " ")
		size, ok := shellToolSizes[name]
		if !ok {
			size = [2]int{5600, 1792}
		}
		add(shellProc{user: e.User, pid: p.pid, ppid: shell, vsz: size[0], rss: size[1], tty: tty, stat: "S" + fg, start: e.now(), comm: name, args: p.args})
	}
	self := e.curPID
	if self == 0 {
		self = e.lastPID
	}
	add(shellProc{user: e.User, pid: self, ppid: shell, vsz: 11320, rss: 4608, tty: tty, stat: "R" + fg, start: e.now(), comm: "ps", args: strings.TrimSpace("ps " + psArgs)})
	sort.SliceStable(procs, func(i, j int) bool { return procs[i].pid < procs[j].pid })
	return procs
}

func (e *shellEnv) ps(args []string, x *shellIO) int {
	joined := strings.Join(args, " ")
	format, every := "short", false
	for _, a := range args {
		switch {
		case !strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'u'):
			format, every = "aux", true
		case !strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'x'):
			every = true
		case strings.HasPrefix(a, "-") && strings.ContainsAny(a, "eA"):
			every = true
			if strings.ContainsAny(a, "fF") {
				format = "full"
			}
		case strings.HasPrefix(a, "-") && strings.ContainsAny(a, "fF"):
			format = "full"
		}
	}
	all := e.procs(joined)
	var rows []shellProc
	for _, p := range all {
		// ps alone: the user's processes on the invoker's terminal (none
		// in an exec, whose processes have none either).
		mine := p.user == e.User && (p.tty == "pts/0") == e.PTY
		if every || mine {
			rows = append(rows, p)
		}
	}
	now := e.now()
	startCol := func(t time.Time) string {
		switch {
		case now.Sub(t) < 24*time.Hour:
			return t.UTC().Format("15:04")
		case t.Year() != now.Year():
			return t.UTC().Format("2006")
		}
		return t.UTC().Format("Jan02")
	}
	user := func(u string) string {
		if len(u) > 8 {
			return u[:7] + "+"
		}
		return u
	}
	out := x.out
	switch format {
	case "aux":
		fmt.Fprintln(out, "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
		for _, p := range rows {
			fmt.Fprintf(out, "%-8s %7d %4s %4s %6d %5d %-8s %-4s %5s %3d:%02d %s\n", user(p.user), p.pid, p.cpu, p.mem, p.vsz, p.rss,
				p.tty, p.stat, startCol(p.start), p.cpuSeconds/60, p.cpuSeconds%60, p.args)
		}
	case "full":
		fmt.Fprintln(out, "UID          PID    PPID  C STIME TTY          TIME CMD")
		for _, p := range rows {
			fmt.Fprintf(out, "%-8s %7d %7d %2d %5s %-8s %02d:%02d:%02d %s\n", user(p.user), p.pid, p.ppid, 0, startCol(p.start),
				p.tty, p.cpuSeconds/3600, p.cpuSeconds/60%60, p.cpuSeconds%60, p.args)
		}
	default:
		fmt.Fprintln(out, "    PID TTY          TIME CMD")
		for _, p := range rows {
			fmt.Fprintf(out, "%7d %-8s %02d:%02d:%02d %s\n", p.pid, p.tty, p.cpuSeconds/3600, p.cpuSeconds/60%60, p.cpuSeconds%60, p.comm)
		}
	}
	return 0
}

// upFor is how long the machine has been up, as w and uptime write it.
func (e *shellEnv) upFor() string {
	up := e.now().Sub(e.boot())
	days, hours, mins := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
	s := ""
	switch {
	case days == 1:
		s = "1 day, "
	case days > 1:
		s = fmt.Sprintf("%d days, ", days)
	}
	if hours > 0 {
		return s + fmt.Sprintf("%2d:%02d", hours, mins)
	}
	return s + fmt.Sprintf("%d min", mins)
}

// uptimeLine is w's and uptime's first line.
func (e *shellEnv) uptimeLine() string {
	users := 0
	if e.PTY {
		users = 1
	}
	plural := "s"
	if users == 1 {
		plural = ""
	}
	load := e.loadAvg()
	return fmt.Sprintf(" %s up %s,  %d user%s,  load average: %.2f, %.2f, %.2f\n", e.now().Format("15:04:05"), e.upFor(), users, plural, load[0], load[1], load[2])
}

func (e *shellEnv) w(_ []string, x *shellIO) int {
	fmt.Fprint(x.out, e.uptimeLine())
	fmt.Fprintln(x.out, "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT")
	if e.PTY {
		from := e.RemoteIP
		if len(from) > 16 {
			from = from[:16]
		}
		user := e.User
		if len(user) > 8 {
			user = user[:8]
		}
		fmt.Fprintf(x.out, "%-8s %-8s %-16s %s    0.00s  0.02s  0.00s w\n", user, "pts/0", from, e.started.Format("15:04"))
	}
	return 0
}

// environ is the session's environment: what sshd, PAM and the login give
// it, as the session changed it.
func (e *shellEnv) environ() []string {
	uid := strconv.Itoa(e.UID)
	base := []struct{ name, value string }{
		{"SHELL", "/bin/bash"}, {"PWD", e.Cwd}, {"LOGNAME", e.User}, {"XDG_SESSION_TYPE", "tty"}, {"MOTD_SHOWN", "pam"},
		{"HOME", e.Home}, {"LANG", "en_US.UTF-8"}, {"SSH_CONNECTION", e.sshConnection()}, {"XDG_SESSION_CLASS", "user"},
	}
	if e.PTY {
		base = append(base, struct{ name, value string }{"TERM", e.Term})
	}
	if e.interactive() {
		base = append(base, struct{ name, value string }{"LESSOPEN", "| /usr/bin/lesspipe %s"})
	}
	base = append(base, []struct{ name, value string }{
		{"USER", e.User}, {"SHLVL", "1"}, {"XDG_SESSION_ID", strconv.Itoa(e.sessionID())}, {"XDG_RUNTIME_DIR", "/run/user/" + uid},
		{"SSH_CLIENT", e.sshClient()}, {"XDG_DATA_DIRS", "/usr/local/share:/usr/share:/var/lib/snapd/desktop"}, {"PATH", shellPath},
		{"DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/" + uid + "/bus"},
	}...)
	if e.PTY {
		base = append(base, struct{ name, value string }{"SSH_TTY", "/dev/pts/0"})
	}
	if e.interactive() {
		base = append(base, struct{ name, value string }{"LESSCLOSE", "/usr/bin/lesspipe %s %s"})
	}
	var out []string
	seen := map[string]bool{}
	for _, b := range base {
		seen[b.name] = true
		value := b.value
		if v, ok := e.vars[b.name]; ok {
			if !v.set {
				continue
			}
			value = v.value
		}
		out = append(out, b.name+"="+value)
	}
	for _, name := range e.varNames {
		if v := e.vars[name]; v.set && v.exported && !seen[name] {
			out = append(out, name+"="+v.value)
		}
	}
	return out
}

func (e *shellEnv) env(args []string, x *shellIO) int {
	extra := 0
	for _, a := range args {
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "-") {
			extra++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			// env NAME=value command: the command, with no more said.
			return e.runArgv(args[extra:], x)
		}
	}
	for _, kv := range e.environ() {
		fmt.Fprintln(x.out, kv)
	}
	for _, a := range args[:extra] {
		fmt.Fprintln(x.out, a)
	}
	fmt.Fprintln(x.out, "_=/usr/bin/env")
	return 0
}

// sudo as root runs the rest of the line through the table; for anyone
// else it asks for a password, with a PTY or with -S (from the pipe or the
// session's input), and refuses each one.
func (e *shellEnv) sudo(args []string, x *shellIO) int {
	list, shell, stdin, nonInteractive := false, false, false, false
	i := 0
options:
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		a := args[i]
		switch {
		case a == "--":
			i++
			break options
		case a == "--list":
			list = true
		case a == "--stdin":
			stdin = true
		case a == "--non-interactive":
			nonInteractive = true
		case a == "--login" || a == "--shell":
			shell = true
		case strings.HasPrefix(a, "--"):
		default:
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'l':
					list = true
				case 'S':
					stdin = true
				case 'n':
					nonInteractive = true
				case 'i', 's':
					shell = true
				case 'u', 'g', 'C', 'D', 'h', 'p', 'U', 'r', 't', 'T', 'R':
					// An option with a value: the rest of the word, or
					// the next one.
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					continue options
				}
			}
		}
	}
	command := args[min(i, len(args)):]
	if e.UID == 0 {
		switch {
		case list:
			fmt.Fprintf(x.out, "User root may run the following commands on %s:\n    (ALL : ALL) ALL\n", e.Host)
			return 0
		case len(command) > 0:
			if shellBuiltin[command[0]] {
				fmt.Fprintf(x.err, "sudo: %s: command not found\n", command[0])
				return 1
			}
			return e.runArgv(command, x)
		case shell:
			return 0
		}
		fmt.Fprint(x.err, "usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n"+
			"usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user]\n            [-u user] [command [arg ...]]\n"+
			"usage: sudo [-ABbEHkNnPS] [-C num] [-D directory] [-g group] [-h host] [-p\n            prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i | -s]\n            [command [arg ...]]\n"+
			"usage: sudo -e [-ABkNnS] [-C num] [-D directory] [-g group] [-h host] [-p\n            prompt] [-R directory] [-T timeout] [-u user] file ...\n")
		return 1
	}
	prompt := "[sudo] password for " + e.User + ": "
	switch {
	case nonInteractive:
		fmt.Fprint(x.err, "sudo: a password is required\n")
		return 1
	case stdin:
		return e.askSudo(x.lines(), x, prompt, stdin && x.piped)
	}
	if !e.PTY {
		fmt.Fprint(x.err, "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n")
		return 1
	}
	return e.askSudo(x.in, x, prompt, false)
}

// askSudo asks for sudo's password up to three times and refuses each, as
// pam_unix does after a pause. The lines read are passwords, reported as
// sudo_password and never as commands; with a PTY they are not echoed.
// Ctrl-C or the input's end stops it. The prompts go to standard error,
// or with a PTY to the terminal.
func (e *shellEnv) askSudo(in shellLineSource, x *shellIO, prompt string, piped bool) int {
	w := x.err
	for try := 0; try < shellMaxSudoTries; try++ {
		fmt.Fprint(w, prompt)
		pw, err := in.ReadLine("", true)
		if errors.Is(err, errShellInterrupt) {
			return 1
		}
		if err != nil {
			if e.PTY && !piped {
				fmt.Fprint(w, "\n")
			}
			fmt.Fprint(w, "sudo: no password was provided\n")
			switch try {
			case 0:
				fmt.Fprint(w, "sudo: a password is required\n")
			case 1:
				fmt.Fprint(w, "sudo: 1 incorrect password attempt\n")
			default:
				fmt.Fprintf(w, "sudo: %d incorrect password attempts\n", try)
			}
			return 1
		}
		e.reportSecret(x, pw, piped)
		e.wait(shellSudoDelay)
		if try < shellMaxSudoTries-1 {
			fmt.Fprint(w, "Sorry, try again.\n")
		}
	}
	fmt.Fprintf(w, "sudo: %d incorrect password attempts\n", shellMaxSudoTries)
	return 1
}

// reportPassword reports a password typed or piped to sudo, su, passwd or
// chpasswd. One that came through a pipe, a here-string or a
// here-document is on the command line: the line is masked when reported.
func (e *shellEnv) reportPassword(x *shellIO, pw string) { e.reportSecret(x, pw, x.piped) }

// reportSecret reports pw, read from the command line (onLine) or at a
// prompt.
func (e *shellEnv) reportSecret(x *shellIO, pw string, onLine bool) {
	x.emit(shellEvent{Event: "sudo_password", Detail: map[string]interface{}{
		"password": truncateUTF8(pw, shellMaxPassword),
	}, raw: e.command, onLine: onLine, secret: pw})
}
