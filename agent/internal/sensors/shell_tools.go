// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

// The tools a session reaches for. The text tools (grep, wc, head, tail,
// awk, cut, sort, uniq, tee, base64) work on what the pipe or the tree
// holds, in memory. The rest are refused as a host with no way out and a
// read-only disk refuses them, after looking nothing up and dialling
// nothing: the network tools fail to connect or to resolve, the write
// tools find the file system read-only, the interpreters and shells run
// nothing, and the package tools cannot take their lock.

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"grep": (*shellEnv).grep, "egrep": func(e *shellEnv, a []string, x *shellIO) int { return e.grep(append([]string{"-E"}, a...), x) },
		"fgrep": func(e *shellEnv, a []string, x *shellIO) int { return e.grep(append([]string{"-F"}, a...), x) },
		"wc":    (*shellEnv).wc, "head": (*shellEnv).head, "tail": (*shellEnv).tail, "awk": (*shellEnv).awk, "mawk": (*shellEnv).awk,
		"cut": (*shellEnv).cut, "sort": (*shellEnv).sort, "uniq": (*shellEnv).uniq, "tee": (*shellEnv).tee,
		"base64": (*shellEnv).base64, "xargs": silentBuiltin,
		"wget": (*shellEnv).wget, "curl": (*shellEnv).curl, "nc": (*shellEnv).nc, "ssh": (*shellEnv).ssh, "scp": (*shellEnv).scp,
		"python3": (*shellEnv).python, "perl": (*shellEnv).perl, "sh": func(e *shellEnv, a []string, x *shellIO) int { return e.sh("sh", a, x) },
		"dash":  func(e *shellEnv, a []string, x *shellIO) int { return e.sh("dash", a, x) },
		"bash":  func(e *shellEnv, a []string, x *shellIO) int { return e.sh("bash", a, x) },
		"chmod": func(e *shellEnv, a []string, x *shellIO) int { return e.chmod("chmod", "permissions", a, x) },
		"chown": func(e *shellEnv, a []string, x *shellIO) int { return e.chmod("chown", "ownership", a, x) },
		"rm":    (*shellEnv).rm, "mkdir": (*shellEnv).mkdir, "touch": (*shellEnv).touch, "mv": (*shellEnv).mv, "cp": (*shellEnv).cp,
		"apt":     func(e *shellEnv, a []string, x *shellIO) int { return e.apt("apt", a, x) },
		"apt-get": func(e *shellEnv, a []string, x *shellIO) int { return e.apt("apt-get", a, x) },
		"dpkg":    (*shellEnv).dpkg, "crontab": (*shellEnv).crontab,
		"passwd": (*shellEnv).passwd, "su": (*shellEnv).su, "chpasswd": (*shellEnv).chpasswd,
	} {
		shellCommandTable[name] = f
	}
}
