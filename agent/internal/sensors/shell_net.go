// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"fmt"
	"strconv"
	"strings"
)

// The network tools: nothing resolves, nothing connects.

// shellIsIP reports whether host is an address, not a name: four dotted
// numbers, or an IPv6 address.
func shellIsIP(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || len(p) > 3 {
			return false
		}
	}
	return true
}

// shellURL reads a URL as wget and curl do: the scheme (http when none),
// the host, the port, and the URL as wget writes it back.
func shellURL(raw string) (host string, port int, full string) {
	scheme, rest, found := strings.Cut(raw, "://")
	if !found {
		scheme, rest = "http", raw
	}
	scheme = strings.ToLower(scheme)
	hostport, pathPart, hasPath := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(hostport, '@'); i >= 0 {
		hostport = hostport[i+1:]
	}
	port = map[string]int{"https": 443, "ftp": 21}[scheme]
	if port == 0 {
		port = 80
	}
	host = hostport
	if strings.HasPrefix(hostport, "[") {
		if end := strings.IndexByte(hostport, ']'); end > 0 {
			host = hostport[1:end]
			if p, err := strconv.Atoi(strings.TrimPrefix(hostport[end+1:], ":")); err == nil {
				port = p
			}
		}
	} else if h, p, ok := strings.Cut(hostport, ":"); ok {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	full = scheme + "://" + hostport + "/"
	if hasPath {
		full += pathPart
	}
	return strings.ToLower(host), port, full
}

// netTarget records that a network command connected to t (a URL, a
// host and port, a destination), as the shell expanded it, naming host
// and port: the command's event carries it in targets and the host in
// target_hosts, whatever its text shows. It answers false past the
// command's shellMaxTargets targets: then the command does not act on t.
func (e *shellEnv) netTarget(t, host, port string) bool {
	if e.sess != nil {
		return e.sess.target(t, host, port)
	}
	return true
}

func (e *shellEnv) wget(args []string, x *shellIO) int {
	quiet, output := false, ""
	var urls []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-q" || a == "--quiet" || a == "-nv" || a == "--no-verbose":
			quiet = quiet || a == "-q" || a == "--quiet"
		case strings.HasPrefix(a, "--output-document="):
			output = strings.TrimPrefix(a, "--output-document=")
		case strings.HasPrefix(a, "--"):
			if !strings.Contains(a, "=") && shellWgetTakes[a] && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				if c == 'q' {
					quiet = true
				}
				if strings.IndexByte("OoPUteaTwlYQAR", c) >= 0 {
					v := a[j+1:]
					if v == "" && i+1 < len(args) {
						i++
						v = args[i]
					}
					if c == 'O' {
						output = v
					}
					break
				}
			}
		default:
			urls = append(urls, a)
		}
	}
	if output != "" && output != "-" {
		if msg := e.cannotWrite(e.resolve(output), true); msg != "" {
			fmt.Fprintf(x.err, "%s: %s\n", output, msg)
			return 1
		}
	}
	if len(urls) == 0 {
		fmt.Fprint(x.err, "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
		return 1
	}
	for _, u := range urls {
		host, port, full := shellURL(u)
		if !e.netTarget(u, host, strconv.Itoa(port)) {
			continue
		}
		if !quiet {
			fmt.Fprintf(x.err, "--%s--  %s\n", e.now().Format("2006-01-02 15:04:05"), full)
		}
		if shellIsIP(host) {
			e.wait(shellNetDelay / 20)
			if !quiet {
				fmt.Fprintf(x.err, "Connecting to %s:%d... failed: Connection refused.\n", host, port)
			}
			continue
		}
		e.wait(shellNetDelay)
		if !quiet {
			fmt.Fprintf(x.err, "Resolving %s (%s)... failed: Temporary failure in name resolution.\n", host, host)
		}
		fmt.Fprintf(x.err, "wget: unable to resolve host address ‘%s’\n", host)
	}
	return 4
}

// shellWgetTakes are wget's long options that take the next word.
var shellWgetTakes = map[string]bool{"--user-agent": true, "--header": true, "--tries": true, "--timeout": true,
	"--directory-prefix": true, "--output-file": true, "--post-data": true, "--user": true, "--password": true}

func (e *shellEnv) curl(args []string, x *shellIO) int {
	silent, showErr := false, false
	var urls []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--silent":
			silent = true
		case a == "--show-error":
			showErr = true
		case strings.HasPrefix(a, "--"):
			if !strings.Contains(a, "=") && shellCurlTakes[a] && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				switch {
				case c == 's':
					silent = true
				case c == 'S':
					showErr = true
				case strings.IndexByte("oXHdAuemxTFbcKwyYzEr", c) >= 0:
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					j = len(a)
				}
			}
		default:
			urls = append(urls, a)
		}
	}
	if len(urls) == 0 {
		fmt.Fprint(x.err, "curl: try 'curl --help' or 'curl --manual' for more information\n")
		return 2
	}
	say := !silent || showErr
	status := 0
	for _, u := range urls {
		host, port, _ := shellURL(u)
		if !e.netTarget(u, host, strconv.Itoa(port)) {
			continue
		}
		if shellIsIP(host) {
			e.wait(shellNetDelay / 20)
			if say {
				fmt.Fprintf(x.err, "curl: (7) Failed to connect to %s port %d after %d ms: Couldn't connect to server\n", host, port, (shellNetDelay / 20).Milliseconds())
			}
			status = 7
			continue
		}
		e.wait(shellNetDelay)
		if say {
			fmt.Fprintf(x.err, "curl: (6) Could not resolve host: %s\n", host)
		}
		status = 6
	}
	return status
}

// shellCurlTakes are curl's long options that take the next word.
var shellCurlTakes = map[string]bool{"--output": true, "--request": true, "--header": true, "--data": true,
	"--data-binary": true, "--data-raw": true, "--user-agent": true, "--user": true, "--max-time": true,
	"--connect-timeout": true, "--proxy": true, "--upload-file": true, "--form": true, "--cookie": true,
	"--retry": true, "--resolve": true, "--interface": true, "--write-out": true}

// nc is OpenBSD netcat's, which says why a connection failed with -v.
func (e *shellEnv) nc(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "IiMmOPpqsTVWwXx")
	if _, bad := flags['e']; bad {
		fmt.Fprint(x.err, "nc: invalid option -- 'e'\n"+shellNcUsage)
		return 1
	}
	if _, listen := flags['l']; listen {
		return 0
	}
	if len(operands) < 2 {
		fmt.Fprint(x.err, shellNcUsage)
		return 1
	}
	host, port := operands[0], operands[1]
	if !e.netTarget(host+" "+port, strings.ToLower(host), port) {
		return 1
	}
	_, verbose := flags['v']
	if shellIsIP(host) {
		e.wait(shellNetDelay / 20)
		if verbose {
			proto := "tcp"
			if _, udp := flags['u']; udp {
				proto = "udp"
			}
			fmt.Fprintf(x.err, "nc: connect to %s port %s (%s) failed: Connection refused\n", host, port, proto)
		}
		return 1
	}
	e.wait(shellNetDelay)
	fmt.Fprintf(x.err, "nc: getaddrinfo for host \"%s\" port %s: Temporary failure in name resolution\n", host, port)
	return 1
}

const shellNcUsage = "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n\t  [destination] [port]\n"

// sshTo is what ssh says of a connection to host on port.
func (e *shellEnv) sshTo(host string, port int) string {
	if shellIsIP(host) {
		e.wait(shellNetDelay / 20)
		return fmt.Sprintf("ssh: connect to host %s port %d: Connection refused\n", host, port)
	}
	e.wait(shellNetDelay)
	return fmt.Sprintf("ssh: Could not resolve hostname %s: Temporary failure in name resolution\n", host)
}

// shellSSHVersion is what the persona's ssh -V says: Ubuntu 24.04's
// OpenSSH package, the version the default banner names.
const shellSSHVersion = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024"

func (e *shellEnv) ssh(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "BbcDEeFIiJLlmOoPpQRSWw")
	if _, version := flags['V']; version {
		fmt.Fprintln(x.err, shellSSHVersion)
		return 0
	}
	if len(operands) == 0 {
		fmt.Fprint(x.err, "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n           destination [command [argument ...]]\n       ssh [-Q query_option]\n")
		return 255
	}
	host := operands[0]
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	port := 22
	if p, err := strconv.Atoi(flags['p']); err == nil {
		port = p
	}
	if !e.netTarget(operands[0], strings.ToLower(host), strconv.Itoa(port)) {
		return 255
	}
	fmt.Fprint(x.err, e.sshTo(strings.ToLower(host), port))
	return 255
}

func (e *shellEnv) scp(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "cFiJloPSX")
	if len(operands) < 2 {
		fmt.Fprint(x.err, "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           [-P port] [-S program] [-X sftp_option] source ... target\n")
		return 1
	}
	for _, op := range operands {
		at, _, remote := strings.Cut(op, ":")
		if !remote || strings.Contains(at, "/") {
			continue
		}
		if i := strings.LastIndexByte(at, '@'); i >= 0 {
			at = at[i+1:]
		}
		port := 22
		if p, err := strconv.Atoi(flags['P']); err == nil {
			port = p
		}
		if !e.netTarget(op, strings.ToLower(at), strconv.Itoa(port)) {
			return 255
		}
		fmt.Fprint(x.err, e.sshTo(strings.ToLower(at), port)+"scp: Connection closed\n")
		return 255
	}
	return e.cp(operands, x)
}
