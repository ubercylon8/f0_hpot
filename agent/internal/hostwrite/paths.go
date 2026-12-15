// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// Package hostwrite decides which host paths the console may cause the agent
// to write. CheckPath is the same rule as checkHostPath in
// packages/shared/src/host-path.ts; both are held to the deny lists and
// vectors in packages/shared/test-vectors/host-paths.json, so a change on one
// side without the other fails a test.
//
// The rule is lexical: it sees the text of the path, never the host. A link
// in a parent directory (a symbolic link, a junction, a mount) is resolved and
// checked again by the writer before it creates anything. The path is
// attacker-shaped, so it is walked rune by rune and component by component (no
// regular expression), and no refusal's detail repeats any of its text: the
// detail goes to the agent's log and back to the console.
package hostwrite

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxPathChars is the longest path accepted, in Unicode code points
// (utf8.RuneCountInString; an invalid byte counts as one).
const MaxPathChars = 400

// Refusal says why a path was refused. Reason is one of the names in
// hostPathRefusalSchema (packages/shared/src/host-path.ts).
type Refusal struct{ Reason, Detail string }

func (r *Refusal) Error() string { return "path refused (" + r.Reason + "): " + r.Detail }

// DenyList is one platform's denied locations. A prefix matches whole
// components from the root, a final `*` the rest of its last component; a
// sequence matches the same components consecutively anywhere. Sequences are
// written with `/` and match either separator on Windows.
type DenyList struct{ Prefixes, Sequences []string }

var unixPrefixes = []string{
	"/etc", "/bin", "/sbin", "/usr", "/boot", "/lib*", "/proc", "/sys", "/dev", "/run", "/var/run",
	"/var/spool/cron", "/var/spool/anacron", "/var/spool/at", "/opt/f0-deception", "/var/lib/polkit-1",
}

var unixSequences = []string{
	".f0-deception",
	".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/config", ".ssh/rc", ".ssh/environment",
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile",
	".zlogin", ".zlogout", ".cshrc", ".tcshrc", ".login", ".logout", ".xinitrc", ".xsession", ".xsessionrc",
	".xprofile", ".pam_environment", ".forward",
	".config/autostart", ".config/systemd", ".config/environment.d", ".local/share/systemd",
	".bash_aliases", ".bashrc.d", ".bash_completion", ".local/share/bash-completion", ".kshrc", ".config/fish",
	".config/plasma-workspace", ".gitconfig", ".config/git", ".aws/config", ".aws/cli", ".azure/cliextensions", ".azure/config", ".local/lib", ".local/bin", "bin",
	".Xclients", ".config/autostart-scripts", ".config/i3", ".i3", ".config/sway", ".config/hypr", ".config/awesome",
	".config/openbox", ".config/bspwm", ".config/qtile", ".xmonad", ".config/xmonad", ".config/river", ".config/labwc",
	".config/niri", ".fluxbox", ".config/herbstluftwm",
}

func concat(a []string, b ...string) []string {
	return append(append([]string(nil), a...), b...)
}

// Deny holds each platform's deny list. Darwin repeats every unix entry:
// nothing is inherited.
//
// The lists are a best-effort floor: system directories, the agent's own, and
// every start-up location known to run a file a user did not run (shell
// start-up files, autostart, systemd and launchd, polkit's local authority,
// window managers' configurations, git's configuration, the AWS config file
// (a credential_process line in it names a command the CLI and SDKs run) and
// the AWS CLI's directory (a `!` alias runs a shell command; plugins load
// code), the Azure CLI's extensions (Python it loads) and its config file
// (`[extension] dev_sources` names more directories it loads them from),
// Python's .pth files,
// bin directories at any depth on every platform, PowerShell profiles and
// Office start-up folders wherever they are). The directories on a host's
// PATH are not in them (the console cannot know them): the writer refuses
// those at run time, with the agent's own directories. Every comparison folds both sides (fold), on every platform: APFS and
// NTFS ignore case, and so does an ext4 casefold directory. Windows' sequences also
// carry the legacy link names every install has (`All Users` is
// C:\ProgramData, a profile's `Start Menu` its AppData\…\Start Menu): the
// rule cannot see where a link leads, so the name is refused.
var Deny = map[string]DenyList{
	"unix": {Prefixes: concat(unixPrefixes), Sequences: concat(unixSequences)},
	"darwin": {
		Prefixes:  concat(unixPrefixes, "/System", "/Library", "/private/etc", "/private/var/run", "/private/var/at"),
		Sequences: concat(unixSequences, "Library/LaunchAgents", "Library/LaunchDaemons"),
	},
	"windows": {
		Prefixes: []string{
			`C:\Windows`,
			`C:\Program Files*`,
			`C:\ProgramData\f0-deception`,
			`C:\ProgramData\ssh`,
			`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`,
		},
		Sequences: []string{
			"AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
			"WindowsPowerShell",
			"PowerShell",
			".ssh/authorized_keys",
			".ssh/config",
			"AppData/Local/Microsoft/WindowsApps",
			".gitconfig",
			".config/git",
			".aws/config",
			".aws/cli",
			".azure/cliextensions",
			".azure/config",
			"Documents and Settings",
			"All Users",
			"Default User",
			"Application Data",
			"Local Settings",
			"My Documents",
			"Start Menu",
			".f0-deception",
			"Word/STARTUP",
			"Excel/XLSTART",
			"Microsoft/Templates",
			"bin",
		},
	},
}

// windowsDevices are the reserved device names: the stem before the first
// dot, trailing spaces dropped, folded. COM0, LPT0 and the superscript digits
// ¹ ² ³ are reserved on current Windows too.
var windowsDevices = func() map[string]bool {
	m := map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true, "clock$": true}
	for _, d := range []string{"com", "lpt"} {
		for _, n := range "0123456789\u00b9\u00b2\u00b3" {
			m[d+string(n)] = true
		}
	}
	return m
}()

// On a Mac /etc, /var and /tmp are links to /private/etc, /private/var and
// /private/tmp: a path is matched in both spellings.
var darwinPrivate = []string{"etc", "var", "tmp"}

const windowsBadCharacters = `<>"|?*`

func badRune(r rune) bool {
	return r <= 0x1f ||
		(r >= 0x7f && r <= 0x9f) || // DEL and the C1 controls
		(r >= 0xd800 && r <= 0xdfff) || // a surrogate (cannot be decoded from valid UTF-8; kept for parity)
		(r >= 0x200b && r <= 0x200f) || // zero-width characters and direction marks
		(r >= 0x2028 && r <= 0x202e) || // line and paragraph separators, direction embeddings and overrides
		(r >= 0x2060 && r <= 0x206f) || // invisible operators, direction isolates
		r == 0xfeff || // zero-width no-break space
		r == 0xfffd // what a decoder makes of bytes that are not text (encoding/json's reading of a lone surrogate)
}

// Folds is what a name folds to beyond ASCII case: every code point that full
// case folding (APFS, an ext4 casefold directory), the NTFS upcase table or
// NFC turns into ASCII. Deny entries and device names are ASCII (but for the
// superscript digits, which nothing folds onto), so this is the whole of NFC
// and case folding as far as a match can tell: NFC never drops a character
// and no composition yields ASCII. One rune may fold to several. The same
// table is HOST_PATH_FOLDS in packages/shared/src/host-path.ts.
var Folds = map[string]string{
	"\u00df": "ss", // LATIN SMALL LETTER SHARP S
	"\u1e9e": "ss", // LATIN CAPITAL LETTER SHARP S
	"\ufb00": "ff", // the Latin ligatures
	"\ufb01": "fi",
	"\ufb02": "fl",
	"\ufb03": "ffi",
	"\ufb04": "ffl",
	"\ufb05": "st",
	"\ufb06": "st",
	"\u212a": "k", // KELVIN SIGN
	"\u017f": "s", // LATIN SMALL LETTER LONG S
	"\u0130": "i", // LATIN CAPITAL LETTER I WITH DOT ABOVE
	"\u0131": "i", // LATIN SMALL LETTER DOTLESS I
	"\u037e": ";", // GREEK QUESTION MARK (NFC)
	"\u1fef": "`", // GREEK VARIA (NFC)
}

// fold folds a name for comparison with a deny entry or a device name: ASCII
// letters to lower case, Folds, everything else as it is.
func fold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		case r >= utf8.RuneSelf:
			if to, ok := Folds[string(r)]; ok {
				b.WriteString(to)
			} else {
				b.WriteRune(r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// components splits on the platform's separators; empty components
// (repeated separators) are dropped.
func components(s string, windows bool) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '/' || (windows && r == '\\') })
}

// entryComponents is a deny entry's components below the root (a Windows
// prefix's drive is dropped: any drive matches).
func entryComponents(entry string, windows bool) []string {
	parts := components(entry, windows)
	if windows && len(parts) > 0 && len(parts[0]) == 2 && parts[0][1] == ':' {
		return parts[1:]
	}
	return parts
}

func matchesPrefix(path, prefix []string, key func(string) string) bool {
	if len(prefix) == 0 || len(path) < len(prefix) {
		return false
	}
	for i, q := range prefix {
		want, have := key(q), key(path[i])
		if i == len(prefix)-1 && strings.HasSuffix(want, "*") {
			if !strings.HasPrefix(have, strings.TrimSuffix(want, "*")) {
				return false
			}
		} else if have != want {
			return false
		}
	}
	return true
}

func matchesSequence(path, seq []string, key func(string) string) bool {
	if len(seq) == 0 {
		return false
	}
	for start := 0; start+len(seq) <= len(path); start++ {
		all := true
		for j := 0; j < len(seq) && all; j++ {
			all = key(path[start+j]) == key(seq[j])
		}
		if all {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// PlatformOf names the rule's platform for a GOOS.
func PlatformOf(goos string) string {
	switch goos {
	case "windows", "darwin":
		return goos
	default:
		return "unix"
	}
}

func refuse(reason, detail string) (string, error) {
	return "", &Refusal{Reason: reason, Detail: detail}
}

// CheckPath returns p in its normalised form (unix and darwin: `/`
// separators, collapsed; windows: `\` separators, collapsed, the drive letter
// upper-cased, the rest as written), or a *Refusal. The first refusal in the
// rule's order wins.
func CheckPath(platform, p string) (string, error) {
	if platform != "unix" && platform != "darwin" && platform != "windows" {
		return refuse("denied", "unknown platform")
	}
	windows := platform == "windows"
	isSep := func(b byte) bool { return b == '/' || (windows && b == '\\') }

	if p == "" {
		return refuse("empty", "the path is empty")
	}
	if n := utf8.RuneCountInString(p); n > MaxPathChars {
		return refuse("too_long", fmt.Sprintf("%d characters, at most %d", n, MaxPathChars))
	}
	if windows && len(p) >= 2 && isSep(p[0]) && isSep(p[1]) {
		return refuse("unc", "two leading separators (a network share or a device path)")
	}
	n := 0
	for i, r := range p {
		n++
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(p[i:]); size == 1 {
				return refuse("bad_character", fmt.Sprintf("character %d is not valid UTF-8", n))
			}
		}
		if badRune(r) || (windows && strings.ContainsRune(windowsBadCharacters, r)) {
			return refuse("bad_character", fmt.Sprintf("character %d is U+%04X", n, r))
		}
	}

	var drive, rest string
	if windows {
		if len(p) < 3 || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') || p[1] != ':' || !isSep(p[2]) {
			return refuse("not_absolute", "the path does not start with a drive letter, a colon and a separator")
		}
		drive = strings.ToUpper(p[:1]) + ":"
		rest = p[3:]
	} else {
		if p[0] != '/' {
			return refuse("not_absolute", "the path does not start with /")
		}
		rest = p[1:]
	}

	if isSep(p[len(p)-1]) {
		return refuse("bad_segment", "a trailing separator")
	}
	parts := components(rest, windows)
	for i, c := range parts {
		if c == "." || c == ".." {
			return refuse("bad_segment", fmt.Sprintf("component %d is . or ..", i+1))
		}
	}

	if windows {
		// Each check runs over every component before the next one starts.
		for i, c := range parts {
			if strings.Contains(c, ":") {
				return refuse("stream", fmt.Sprintf("component %d has a colon (an alternate data stream)", i+1))
			}
		}
		for i, c := range parts {
			if strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") {
				return refuse("trailing_dot_or_space", fmt.Sprintf("component %d ends with a dot or a space", i+1))
			}
		}
		for i, c := range parts {
			stem := c
			if dot := strings.IndexByte(c, '.'); dot >= 0 {
				stem = c[:dot]
			}
			if device := fold(strings.TrimRight(stem, " ")); windowsDevices[device] {
				return refuse("device_name", fmt.Sprintf("component %d names the device %s", i+1, device))
			}
		}
		for i, c := range parts {
			for j := 0; j+1 < len(c); j++ {
				if c[j] == '~' && c[j+1] >= '0' && c[j+1] <= '9' {
					return refuse("short_name", fmt.Sprintf("component %d looks like a short (8.3) name", i+1))
				}
			}
		}
	}

	key := fold
	forms := [][]string{parts}
	if platform == "darwin" && len(parts) > 0 {
		first := fold(parts[0])
		if first == "private" && len(parts) > 1 && contains(darwinPrivate, fold(parts[1])) {
			forms = append(forms, parts[1:])
		} else if contains(darwinPrivate, first) {
			forms = append(forms, append([]string{"private"}, parts...))
		}
	}
	deny := Deny[platform]
	for _, form := range forms {
		for _, prefix := range deny.Prefixes {
			if matchesPrefix(form, entryComponents(prefix, windows), key) {
				return refuse("denied", "under "+prefix)
			}
		}
	}
	for _, seq := range deny.Sequences {
		if matchesSequence(parts, components(seq, windows), key) {
			return refuse("denied", "contains "+seq)
		}
	}
	sep := "/"
	if windows {
		sep = `\`
	}
	return drive + sep + strings.Join(parts, sep), nil
}
