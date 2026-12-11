// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The shell's commands. A command line is split and its words read as a
// shell reads them, without any expansion but a leading ~; the first stage
// of a pipeline is answered and the rest ignored; a redirect only silences
// the answer. Paths are resolved as strings (package path, which touches no
// file system) against the tree below, which lives in memory.

// splitCommands splits a line at ';', '&&', '||' and newlines outside
// quotes, trims each command, drops empty ones and keeps at most
// shellMaxPerLine.
func splitCommands(line string) []string {
	var out []string
	start := 0
	add := func(end int) {
		if c := strings.TrimSpace(line[start:end]); c != "" {
			out = append(out, c)
		}
	}
	var quote byte
	for i := 0; i < len(line) && len(out) < shellMaxPerLine; i++ {
		c := line[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			if c == '\\' {
				i++
			} else if c == '"' {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == ';' || c == '\n':
			add(i)
			start = i + 1
		case (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c:
			add(i)
			start = i + 2
			i++
		}
	}
	if len(out) < shellMaxPerLine && start < len(line) {
		add(len(line))
	}
	return out
}

// shellArgv reads the words of cmd: '…' and "…" group (an unterminated
// quote takes the rest), a backslash escapes, a leading ~ or ~/ becomes
// home, and reading stops at the first unquoted '|', '>', '<', '&' or a
// word starting with '#'. A file descriptor number written against a
// redirect ("2>") is not a word. Nothing else is expanded: $, `, * and {}
// stay as typed.
func shellArgv(cmd, home string) []string {
	var argv []string
	var word []byte
	inWord, tilde, quoted := false, false, false
	flush := func() {
		if !inWord {
			return
		}
		w := string(word)
		if tilde && (w == "~" || strings.HasPrefix(w, "~/")) {
			w = home + w[1:]
		}
		argv = append(argv, w)
		word, inWord, tilde, quoted = word[:0], false, false, false
	}
	literal := func(c byte) {
		if !inWord && c == '~' {
			tilde = true
		}
		word = append(word, c)
		inWord = true
	}
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch quote {
		case '\'':
			if c == '\'' {
				quote = 0
			} else {
				word = append(word, c)
			}
			continue
		case '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(cmd) && strings.IndexByte("$`\"\\\n", cmd[i+1]) >= 0:
				i++
				word = append(word, cmd[i])
			default:
				word = append(word, c)
			}
			continue
		}
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		case c == '\'' || c == '"':
			quote, inWord, quoted = c, true, true
		case c == '\\':
			if i+1 < len(cmd) {
				i++
				word = append(word, cmd[i])
			} else {
				word = append(word, c)
			}
			inWord, quoted = true, true
		case c == '|' || c == '&':
			flush()
			return argv
		case c == '>' || c == '<':
			if inWord && !quoted && allDigits(word) {
				inWord = false
			}
			flush()
			return argv
		case c == '#' && !inWord:
			return argv
		default:
			literal(c)
		}
	}
	flush()
	return argv
}

func allDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(b) > 0
}

// shellRedirectsOutput reports whether cmd sends its standard output
// somewhere other than the terminal: an unquoted '>' with no descriptor
// number or with 1, or '&>'. The answer is then not shown; nothing is
// written anywhere.
func shellRedirectsOutput(cmd string) bool {
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			if c == '\\' {
				i++
			} else if c == '"' {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == '>':
			if i > 0 && cmd[i-1] == '>' {
				continue
			}
			j := i
			for j > 0 && cmd[j-1] >= '0' && cmd[j-1] <= '9' {
				j--
			}
			fd := cmd[j:i]
			if fd != "" && j > 0 && cmd[j-1] != ' ' && cmd[j-1] != '\t' {
				fd = "" // digits inside a word: "a1>b" redirects stdout
			}
			if fd == "" || fd == "1" {
				return true
			}
		case c == '&' && i+1 < len(cmd) && cmd[i+1] == '>':
			return true
		}
	}
	return false
}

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

// shellRootLinks are /bin, /lib, /lib64 and /sbin, links into /usr as on
// Ubuntu since 20.04.
var shellRootLinks = []string{"bin", "lib", "lib64", "sbin"}

// stamp is a time near base this honeypot always gives name.
func (e *shellEnv) stamp(name string, base time.Time) time.Time {
	return base.Add(time.Duration(e.seedN("stamp/"+name, 6*3600)) * time.Second)
}

// resolve answers the absolute, clean form of p from the working
// directory, with the links of / followed.
func (e *shellEnv) resolve(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = e.Cwd + "/" + p
	}
	p = path.Clean(p)
	for _, l := range shellRootLinks {
		if p == "/"+l || strings.HasPrefix(p, "/"+l+"/") {
			return "/usr" + p
		}
	}
	return p
}

// dir answers the entries of the directory at p (resolved), whether it is
// one, and whether the user may read it.
func (e *shellEnv) dir(p string) (entries []shellNode, isDir, allowed bool) {
	boot, inst := e.boot(), e.installed()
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
			entries = append(entries, shellNode{name: d.name, mode: d.mode, links: d.links, owner: "root", group: "root",
				size: d.size, mod: e.stamp(d.name, base)})
		}
		return entries, true, true
	case "/etc":
		for _, name := range []string{"hostname", "hosts", "os-release", "passwd", "shadow"} {
			data, _ := e.etcFile(name)
			n := shellNode{name: name, mode: "-rw-r--r--", links: 1, owner: "root", group: "root", size: len(data), mod: e.stamp(name, inst)}
			if name == "shadow" {
				n.mode, n.group = "-rw-r-----", "shadow"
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
			entries = append(entries, shellNode{name: name, mode: "drwxr-xr-x", links: 2, owner: "root", group: "root", size: 4096, mod: e.stamp("usr/"+name, inst)})
		}
		return entries, true, true
	case "/var":
		return []shellNode{{name: "log", mode: "drwxrwxr-x", links: 2, owner: "root", group: "syslog", size: 4096, mod: e.stamp("log", boot)}}, true, true
	case e.Home:
		for _, f := range e.FS.Files() {
			entries = append(entries, shellNode{name: f.Name, mode: "-rw-r--r--", links: 1, owner: e.User, group: e.User, size: len(f.Data), mod: f.Modified})
		}
		return entries, true, true
	case "/root":
		return nil, true, false
	case "/var/log", "/usr/bin", "/usr/lib", "/usr/lib64", "/usr/sbin":
		return nil, true, true
	}
	if parent, name := path.Split(p); parent == "/" {
		for _, d := range shellRootDirs {
			if d.name == name {
				return nil, true, true
			}
		}
	}
	return nil, false, false
}

// homeNode is a user's home directory as its parent lists it.
func (e *shellEnv) homeNode(name string) shellNode {
	return shellNode{name: name, mode: "drwxr-x---", links: 2, owner: e.User, group: e.User, size: 4096, mod: e.stamp("home", e.installed())}
}

// dotNodes are what ls -a adds to a directory: . and .., and in the home
// directory the files Ubuntu puts there.
func (e *shellEnv) dotNodes(p string) []shellNode {
	inst := e.installed()
	self := shellNode{name: ".", mode: "drwxr-xr-x", links: 2, owner: "root", group: "root", size: 4096, mod: e.stamp(p, inst)}
	parent := shellNode{name: "..", mode: "drwxr-xr-x", links: 19, owner: "root", group: "root", size: 4096, mod: e.stamp("/", inst)}
	if p == "/home" {
		self.links = 3
	}
	if path.Dir(p) == "/home" {
		parent.links = 3
		parent.mod = e.stamp("/home", inst)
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
// directory, by its exact name, or one of /etc's. denied is set for a file
// the user may not read.
func (e *shellEnv) file(p string) (data []byte, decoy DecoyFile, isDecoy, found, denied bool) {
	dir, name := path.Split(p)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "/"
	}
	if dir == e.Home {
		if f, ok := e.FS.Lookup(name); ok && f.Name == name {
			return f.Data, f, true, true, false
		}
		if text, ok := e.dotFile(name); ok {
			return []byte(text), DecoyFile{}, false, true, false
		}
		return nil, DecoyFile{}, false, false, false
	}
	if dir == "/etc" {
		if name == "shadow" && e.UID != 0 {
			return nil, DecoyFile{}, false, true, true
		}
		if data, ok := e.etcFile(name); ok {
			return data, DecoyFile{}, false, true, false
		}
	}
	if dir == "/root" && e.UID != 0 {
		return nil, DecoyFile{}, false, false, true
	}
	return nil, DecoyFile{}, false, false, false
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
		b.WriteString("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n" +
			"VERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n")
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

// --- the commands ---

// run answers one command, written to out. It answers its status, whether
// the session ends, and the configured file cat read, if any.
func (e *shellEnv) run(argv []string, in *lineReader, out io.Writer, emit func(shellEvent)) (status int, exit bool, file DecoyFile, hasFile bool) {
	if len(argv) == 0 {
		return 0, false, DecoyFile{}, false
	}
	args := argv[1:]
	if !shellBuiltins[argv[0]] {
		e.fork()
	}
	switch argv[0] {
	case "whoami":
		fmt.Fprintln(out, e.User)
	case "id":
		return e.id(args, out), false, DecoyFile{}, false
	case "hostname":
		fmt.Fprintln(out, e.Host)
	case "uname":
		return e.uname(args, out), false, DecoyFile{}, false
	case "pwd":
		fmt.Fprintln(out, e.Cwd)
	case "cd":
		return e.cd(args, out), false, DecoyFile{}, false
	case "ls":
		return e.ls(args, out), false, DecoyFile{}, false
	case "cat":
		return e.cat(args, out)
	case "ps":
		e.ps(args, out)
	case "w":
		e.w(out)
	case "env":
		e.env(out)
	case "history":
		for i, line := range e.History {
			fmt.Fprintf(out, "%5d  %s\n", e.historyBase+i+1, line)
		}
	case "exit", "logout":
		return 0, true, DecoyFile{}, false
	case "sudo":
		return e.sudo(args, in, out, emit)
	default:
		fmt.Fprintf(out, "%s%s: command not found\n", e.errPrefix(), argv[0])
		return 127, false, DecoyFile{}, false
	}
	return 0, false, DecoyFile{}, false
}

// shellBuiltins are the commands bash runs itself, in no process of their
// own.
var shellBuiltins = map[string]bool{"cd": true, "pwd": true, "history": true, "exit": true, "logout": true}

func (e *shellEnv) id(args []string, out io.Writer) int {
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
			fmt.Fprintf(out, "id: ‘%s’: no such user\n", names[0])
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
		fmt.Fprintln(out, show(who.uid, who.name))
	case strings.ContainsRune(flags, 'G'):
		var parts []string
		for _, g := range groups {
			parts = append(parts, show(g.id, g.name))
		}
		fmt.Fprintln(out, strings.Join(parts, " "))
	case strings.ContainsRune(flags, 'g'):
		fmt.Fprintln(out, show(who.gid, groupName(who)))
	default:
		var parts []string
		for _, g := range groups {
			parts = append(parts, fmt.Sprintf("%d(%s)", g.id, g.name))
		}
		fmt.Fprintf(out, "uid=%d(%s) gid=%d(%s) groups=%s\n", who.uid, who.name, who.gid, groupName(who), strings.Join(parts, ","))
	}
	return 0
}

func (e *shellEnv) uname(args []string, out io.Writer) int {
	// GNU uname's fields, in its order.
	fields := []struct {
		flag  byte
		value string
	}{
		{'s', "Linux"}, {'n', e.Host}, {'r', shellKernel}, {'v', shellBuild},
		{'m', shellArch}, {'p', shellArch}, {'i', shellArch}, {'o', "GNU/Linux"},
	}
	want := map[byte]bool{}
	for _, a := range args {
		if a == "--all" {
			a = "-a"
		}
		if !strings.HasPrefix(a, "-") || len(a) < 2 || strings.HasPrefix(a, "--") {
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(out, "uname: unrecognized option '%s'\nTry 'uname --help' for more information.\n", a)
			} else {
				fmt.Fprintf(out, "uname: extra operand ‘%s’\nTry 'uname --help' for more information.\n", a)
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
				fmt.Fprintf(out, "uname: invalid option -- '%c'\nTry 'uname --help' for more information.\n", c)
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
	fmt.Fprintln(out, strings.Join(parts, " "))
	return 0
}

func (e *shellEnv) cd(args []string, out io.Writer) int {
	target := e.Home
	if len(args) > 1 {
		fmt.Fprintf(out, "%scd: too many arguments\n", e.errPrefix())
		return 1
	}
	if len(args) == 1 {
		target = args[0]
	}
	p := e.resolve(target)
	_, isDir, allowed := e.dir(p)
	switch {
	case isDir && !allowed:
		fmt.Fprintf(out, "%scd: %s: Permission denied\n", e.errPrefix(), target)
		return 1
	case isDir:
		e.Cwd = p
		return 0
	}
	if _, _, _, found, denied := e.file(p); found || denied {
		reason := "Not a directory"
		if denied && !found {
			reason = "Permission denied"
		}
		fmt.Fprintf(out, "%scd: %s: %s\n", e.errPrefix(), target, reason)
		return 1
	}
	fmt.Fprintf(out, "%scd: %s: No such file or directory\n", e.errPrefix(), target)
	return 1
}

// shellCollate is the order ls sorts names in under en_US.UTF-8: letters
// and digits only, case ignored, then the bytes.
func shellCollate(a, b string) bool {
	key := func(s string) string {
		var k []byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c >= 'A' && c <= 'Z':
				k = append(k, c+'a'-'A')
			case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80:
				k = append(k, c)
			}
		}
		return string(k)
	}
	if ka, kb := key(a), key(b); ka != kb {
		return ka < kb
	}
	return a < b
}

func (e *shellEnv) ls(args []string, out io.Writer) int {
	long, all, almost, one := false, false, false, !e.PTY
	var operands []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 && !strings.HasPrefix(a, "--") {
			for _, c := range a[1:] {
				switch c {
				case 'l':
					long = true
				case 'a':
					all = true
				case 'A':
					almost = true
				case '1':
					one = true
				}
			}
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
		if isDir && !allowed {
			fmt.Fprintf(out, "ls: cannot open directory '%s': Permission denied\n", op)
			status = 2
			continue
		}
		if isDir {
			if all {
				entries = append(e.dotNodes(p), entries...)
			} else if almost {
				entries = append(e.dotNodes(p)[2:], entries...)
			}
			dirs = append(dirs, listing{op, entries})
			continue
		}
		data, _, _, found, denied := e.file(p)
		if found && !denied {
			n := shellNode{name: op, mode: "-rw-r--r--", links: 1, owner: "root", group: "root", size: len(data), mod: e.stamp(path.Base(p), e.installed())}
			if dir, _ := path.Split(p); dir == e.Home+"/" {
				if f, ok := e.FS.Lookup(path.Base(p)); ok {
					n.owner, n.group, n.mod = e.User, e.User, f.Modified
				}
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
		fmt.Fprintf(out, "ls: cannot access '%s': No such file or directory\n", op)
		status = 2
	}
	sort.SliceStable(files, func(i, j int) bool { return shellCollate(files[i].name, files[j].name) })
	sort.SliceStable(dirs, func(i, j int) bool { return shellCollate(dirs[i].name, dirs[j].name) })
	if len(files) > 0 {
		e.lsWrite(out, files, long, one, false)
	}
	headers := len(dirs)+len(files) > 1 || status != 0 && len(dirs) > 0
	for i, d := range dirs {
		if headers {
			if i > 0 || len(files) > 0 {
				fmt.Fprintln(out)
			}
			fmt.Fprintf(out, "%s:\n", d.name)
		}
		sort.SliceStable(d.entries, func(i, j int) bool { return shellCollate(d.entries[i].name, d.entries[j].name) })
		e.lsWrite(out, d.entries, long, one, true)
	}
	return status
}

// lsWrite writes nodes as ls does: long lines (with the total for a
// directory), a name a line, or columns as wide as the terminal.
func (e *shellEnv) lsWrite(out io.Writer, nodes []shellNode, long, one, total bool) {
	if long {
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
		now := e.Now().UTC()
		for _, n := range nodes {
			when := n.mod.UTC().Format("Jan _2 15:04")
			if age := now.Sub(n.mod); age > 182*24*time.Hour || age < -time.Hour {
				when = n.mod.UTC().Format("Jan _2  2006")
			}
			name := n.name
			if n.target != "" {
				name += " -> " + n.target
			}
			fmt.Fprintf(out, "%s %*d %-*s %-*s %*d %s %s\n", n.mode, wLinks, n.links, wOwner, n.owner, wGroup, n.group, wSize, n.size, when, name)
		}
		return
	}
	names := make([]string, len(nodes))
	for i, n := range nodes {
		names[i] = n.name
	}
	if one {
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

func (e *shellEnv) cat(args []string, out io.Writer) (status int, exit bool, file DecoyFile, hasFile bool) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			continue
		}
		p := e.resolve(a)
		if _, isDir, _ := e.dir(p); isDir {
			fmt.Fprintf(out, "cat: %s: Is a directory\n", a)
			status = 1
			continue
		}
		data, decoy, isDecoy, found, denied := e.file(p)
		switch {
		case denied:
			fmt.Fprintf(out, "cat: %s: Permission denied\n", a)
			status = 1
		case !found:
			fmt.Fprintf(out, "cat: %s: No such file or directory\n", a)
			status = 1
		default:
			_, _ = out.Write(data)
			if isDecoy && !hasFile {
				file, hasFile = decoy, true
			}
		}
	}
	return status, false, file, hasFile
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
// when the script runs more than one command) and ps itself.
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
	psParent := e.pid.child
	switch {
	case !e.Exec:
		add(shellProc{user: e.User, pid: e.pid.bash, ppid: e.pid.child, vsz: 8648, rss: 5376, tty: tty, stat: "Ss", start: e.started, comm: "bash", args: "-bash"})
		psParent = e.pid.bash
	case e.execMany:
		add(shellProc{user: e.User, pid: e.pid.bash, ppid: e.pid.child, vsz: 7760, rss: 3584, tty: tty, stat: "Ss", start: e.started, comm: "bash", args: "bash -c " + e.script})
		psParent = e.pid.bash
	}
	stat := "R+"
	if !e.PTY {
		stat = "R"
	}
	add(shellProc{user: e.User, pid: e.lastPID, ppid: psParent, vsz: 11320, rss: 4608, tty: tty, stat: stat, start: e.Now().UTC(), comm: "ps", args: strings.TrimSpace("ps " + psArgs)})
	return procs
}

func (e *shellEnv) ps(args []string, out io.Writer) {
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
	now := e.Now().UTC()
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
}

func (e *shellEnv) w(out io.Writer) {
	now := e.Now().UTC()
	up := now.Sub(e.boot())
	days, hours, mins := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
	uptime := fmt.Sprintf("%d days, ", days)
	if hours > 0 {
		uptime += fmt.Sprintf("%2d:%02d", hours, mins)
	} else {
		uptime += fmt.Sprintf("%d min", mins)
	}
	users := 0
	if e.PTY {
		users = 1
	}
	plural := "s"
	if users == 1 {
		plural = ""
	}
	load := e.loadAvg()
	fmt.Fprintf(out, " %s up %s,  %d user%s,  load average: %.2f, %.2f, %.2f\n", now.Format("15:04:05"), uptime, users, plural, load[0], load[1], load[2])
	fmt.Fprintln(out, "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT")
	if e.PTY {
		from := e.RemoteIP
		if len(from) > 16 {
			from = from[:16]
		}
		user := e.User
		if len(user) > 8 {
			user = user[:8]
		}
		fmt.Fprintf(out, "%-8s %-8s %-16s %s    0.00s  0.02s  0.00s w\n", user, "pts/0", from, e.started.Format("15:04"))
	}
}

func (e *shellEnv) env(out io.Writer) {
	fmt.Fprintf(out, "SHELL=/bin/bash\nPWD=%s\nLOGNAME=%s\nHOME=%s\nLANG=en_US.UTF-8\n", e.Cwd, e.User, e.Home)
	if e.PTY {
		fmt.Fprintf(out, "TERM=%s\n", e.Term)
	}
	fmt.Fprintf(out, "USER=%s\nSHLVL=1\nPATH=%s\n_=/usr/bin/env\n", e.User, shellPath)
}

// sudo as root runs the rest of the line through the table; for anyone
// else it asks for a password, with a PTY or with -S (from the session's
// input), and refuses each one.
func (e *shellEnv) sudo(args []string, in *lineReader, out io.Writer, emit func(shellEvent)) (status int, exit bool, file DecoyFile, hasFile bool) {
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
			fmt.Fprintf(out, "User root may run the following commands on %s:\n    (ALL : ALL) ALL\n", e.Host)
			return 0, false, DecoyFile{}, false
		case len(command) > 0:
			if command[0] == "exit" || command[0] == "logout" {
				fmt.Fprintf(out, "sudo: %s: command not found\n", command[0])
				return 1, false, DecoyFile{}, false
			}
			return e.run(command, in, out, emit)
		case shell:
			return 0, false, DecoyFile{}, false
		}
		fmt.Fprint(out, "usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n"+
			"usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user]\n            [-u user] [command [arg ...]]\n"+
			"usage: sudo [-ABbEHkNnPS] [-C num] [-D directory] [-g group] [-h host] [-p\n            prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i | -s]\n            [command [arg ...]]\n"+
			"usage: sudo -e [-ABkNnS] [-C num] [-D directory] [-g group] [-h host] [-p\n            prompt] [-R directory] [-T timeout] [-u user] file ...\n")
		return 1, false, DecoyFile{}, false
	}
	switch {
	case nonInteractive:
		fmt.Fprint(out, "sudo: a password is required\n")
		return 1, false, DecoyFile{}, false
	case stdin:
		return e.askPasswords(in, out, emit, "[sudo] password for "+e.User+": "), false, DecoyFile{}, false
	}
	if !e.PTY {
		fmt.Fprint(out, "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n")
		return 1, false, DecoyFile{}, false
	}
	return e.askPasswords(in, out, emit, "[sudo] password for "+e.User+": "), false, DecoyFile{}, false
}

// askPasswords asks for sudo's password up to three times and refuses
// each, as pam_unix does after a pause. The lines read are passwords,
// reported as sudo_password and never as commands; with a PTY they are not
// echoed. Ctrl-C or the input's end stops it.
func (e *shellEnv) askPasswords(in *lineReader, out io.Writer, emit func(shellEvent), prompt string) int {
	for try := 0; try < shellMaxSudoTries; try++ {
		fmt.Fprint(out, prompt)
		pw, err := in.ReadLine("", true)
		if errors.Is(err, errShellInterrupt) {
			return 1
		}
		if err != nil {
			if e.PTY {
				fmt.Fprint(out, "\n")
			}
			fmt.Fprint(out, "sudo: no password was provided\n")
			switch try {
			case 0:
				fmt.Fprint(out, "sudo: a password is required\n")
			case 1:
				fmt.Fprint(out, "sudo: 1 incorrect password attempt\n")
			default:
				fmt.Fprintf(out, "sudo: %d incorrect password attempts\n", try)
			}
			return 1
		}
		emit(shellEvent{Event: "sudo_password", Detail: map[string]interface{}{
			"password": truncateUTF8(pw, shellMaxPassword),
			"command":  e.command,
		}})
		if shellSudoDelay > 0 {
			time.Sleep(shellSudoDelay)
		}
		if try < shellMaxSudoTries-1 {
			fmt.Fprint(out, "Sorry, try again.\n")
		}
	}
	fmt.Fprintf(out, "sudo: %d incorrect password attempts\n", shellMaxSudoTries)
	return 1
}
