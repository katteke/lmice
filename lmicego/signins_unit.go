package main

// lmice signins scan --unit FILE: a refused hit is "fenced", reported and not
// refused, when the systemd unit the program runs under provably makes that
// sign-in file unreachable. It is judged from that one file's text alone
// (drop-ins and .d directories are not read), and conservatively: whatever
// the text does not settle leaves the hit refused.
//
// A unit fences a file when:
//
//   - it runs as another account (User= naming neither the person who runs
//     the scan nor root, or DynamicUser=yes), and ProtectHome=yes or tmpfs,
//     or an InaccessiblePaths= entry covers the file; or
//   - it runs as that person or as root (no User=), and all of: ProtectHome=yes
//     or tmpfs, or an InaccessiblePaths= entry covering the file together with
//     ProtectHome=read-only (a writable home lets it write a user unit that
//     runs unfenced at the next login); InaccessiblePaths= closing the
//     person's runtime folder (/run/user/UID, %t, or each of its bus, systemd,
//     keyring and gnupg), as a user unit can otherwise ask the user manager
//     over its bus to start an unfenced one; and PrivateUsers=yes (or self),
//     so a system unit without User= is not root with its capabilities.
//
// Never fenced: ProtectHome=read-only alone (read-only is still readable); a
// unit with an Exec line prefixed + or ! (it runs outside User= or the
// sandbox), PermissionsStartOnly=, RootDirectory=, RootImage=, MountImages=,
// ExtensionImages= or ExtensionDirectories=; a BindPaths=, BindReadOnlyPaths=,
// ReadWritePaths=, ReadOnlyPaths= or ExecPaths= entry that covers the file
// or lies inside it (or, without User=, the runtime folder), or one whose
// specifiers it cannot resolve; a User= with a specifier in it.

import (
	"errors"
	"fmt"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// signinUnit is what a unit's [Service] section says about reach.
type signinUnit struct {
	Path         string
	user         string
	dynamic      bool
	protectHome  string // yes, tmpfs, read-only, no, or "" when not given
	privateUsers bool
	inaccessible []string // InaccessiblePaths= entries, prefixes cut
	exposes      []string // resolved sources of binds and Read*Paths=
	doubt        []string // what makes the unit unjudgeable
}

// signinOwner is the person whose sign-in files these are: the account that
// runs the scan, and its home.
type signinOwner struct {
	uid  string
	name string
	home string
}

func currentSigninOwner() (signinOwner, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return signinOwner{}, err
	}
	o := signinOwner{uid: strconv.Itoa(os.Getuid()), home: filepath.Clean(home)}
	if u, err := user.LookupId(o.uid); err == nil {
		o.name = u.Username
	}
	return o, nil
}

// readSigninUnit reads FILE; a missing or unreadable one is a usage error
// (exit 2), as the check would otherwise run without the unit it was given.
func readSigninUnit(path string, o signinOwner) (signinUnit, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return signinUnit{}, cli.UsageError(fmt.Sprintf("--unit %s: %v", path, err))
	}
	b, err := os.ReadFile(abs)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return signinUnit{}, cli.UsageError(fmt.Sprintf("--unit %s is not there", abs))
	case err != nil:
		return signinUnit{}, cli.UsageError(fmt.Sprintf("--unit %s cannot be read: %v", abs, err))
	}
	u := parseSigninUnit(string(b), o)
	u.Path = abs
	return u, nil
}

// unitBool reads systemd's booleans; ok is false for anything else.
func unitBool(v string) (bool, bool) {
	switch strings.ToLower(v) {
	case "1", "yes", "y", "true", "t", "on":
		return true, true
	case "0", "no", "n", "false", "f", "off":
		return false, true
	}
	return false, false
}

// parseSigninUnit reads the [Service] section: later lines win, an empty
// list assignment resets the list, as systemd reads them.
func parseSigninUnit(text string, o signinOwner) signinUnit {
	var u signinUnit
	section := ""
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section = line
			continue
		}
		if section != "[Service]" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "User":
			u.user = value
		case "DynamicUser":
			b, ok := unitBool(value)
			if !ok {
				u.doubt = append(u.doubt, "DynamicUser="+value)
			}
			u.dynamic = b
		case "ProtectHome":
			if b, ok := unitBool(value); ok {
				u.protectHome = map[bool]string{true: "yes", false: "no"}[b]
			} else if value == "read-only" || value == "tmpfs" {
				u.protectHome = value
			} else {
				u.doubt = append(u.doubt, "ProtectHome="+value)
			}
		case "PrivateUsers":
			b, _ := unitBool(value)
			u.privateUsers = b || value == "self"
		case "InaccessiblePaths":
			if value == "" {
				u.inaccessible = nil
			}
			for _, e := range strings.Fields(value) {
				e = strings.TrimPrefix(e, "-")
				// + is relative to RootDirectory=; quoted entries are not judged.
				if strings.HasPrefix(e, "+") || strings.ContainsAny(e, `"'\`) {
					continue
				}
				u.inaccessible = append(u.inaccessible, e)
			}
		case "BindPaths", "BindReadOnlyPaths", "ReadWritePaths", "ReadOnlyPaths", "ExecPaths":
			if value == "" {
				continue // a reset never exposes more
			}
			for _, e := range strings.Fields(value) {
				src := strings.TrimLeft(e, "-+")
				if strings.HasPrefix(key, "Bind") {
					src, _, _ = strings.Cut(src, ":")
				}
				p, ok := unitSpecifiers(src, o, true)
				if !ok || strings.ContainsAny(p, `"'\`) || !filepath.IsAbs(p) {
					u.doubt = append(u.doubt, key+"="+e+" (cannot be resolved)")
					continue
				}
				u.exposes = append(u.exposes, filepath.Clean(p))
			}
		case "RootDirectory", "RootImage", "MountImages", "ExtensionImages", "ExtensionDirectories":
			if value != "" {
				u.doubt = append(u.doubt, key+"="+value)
			}
		case "PermissionsStartOnly":
			if b, ok := unitBool(value); b || !ok {
				u.doubt = append(u.doubt, key+"="+value)
			}
		default:
			if strings.HasPrefix(key, "Exec") && !strings.HasSuffix(key, "Paths") {
				for _, c := range value {
					if c == '+' || c == '!' {
						u.doubt = append(u.doubt, key+"="+value+" (runs outside User= or the sandbox)")
						break
					}
					if c != '@' && c != '-' && c != ':' {
						break
					}
				}
			}
		}
	}
	return u
}

// unitSpecifiers resolves the specifiers a path may hold: %t and %U as the
// person's runtime folder and uid, %% as %, and with home also %h and %u as
// the person's (an over-reach for a bind's source, which is conservative).
// Any other specifier is not resolved.
func unitSpecifiers(p string, o signinOwner, home bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] != '%' {
			b.WriteByte(p[i])
			continue
		}
		if i+1 == len(p) {
			return "", false
		}
		i++
		switch p[i] {
		case '%':
			b.WriteByte('%')
		case 't':
			b.WriteString("/run/user/" + o.uid)
		case 'U':
			b.WriteString(o.uid)
		case 'h':
			if !home {
				return "", false
			}
			b.WriteString(o.home)
		case 'u':
			if !home || o.name == "" {
				return "", false
			}
			b.WriteString(o.name)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// unitPathCovers: c is p or a folder above it.
func unitPathCovers(c, p string) bool {
	return c == p || c == "/" || strings.HasPrefix(p, c+"/")
}

// signinTarget is a list path ("~/.ssh/") in the person's home.
func signinTarget(path string, o signinOwner) string {
	return filepath.Join(o.home, strings.TrimPrefix(path, "~/"))
}

// fence says what makes target unreachable, or why the unit does not.
func (u signinUnit) fence(target string, o signinOwner) (by string, why string) {
	if len(u.doubt) > 0 {
		return "", "the unit is not judged: " + strings.Join(u.doubt, "; ")
	}
	runtime := "/run/user/" + o.uid
	// A name is only known to be another account when the person's own name
	// is known.
	_, numeric := strconv.Atoi(u.user)
	separate := u.dynamic || u.user != "" && !strings.Contains(u.user, "%") &&
		u.user != "root" && u.user != "0" && u.user != o.uid && u.user != o.name &&
		(o.name != "" || numeric == nil)
	for _, e := range u.exposes {
		if unitPathCovers(e, target) || unitPathCovers(target, e) {
			return "", "the unit lays " + e + " open again (a bind or Read*Paths=)"
		}
		if !separate && (unitPathCovers(e, runtime) || unitPathCovers(runtime, e)) {
			return "", "the unit lays " + e + " open again (the person's runtime folder)"
		}
	}
	// Literal entries only for the file: %h is another home for another account.
	inaccessible := ""
	for _, e := range u.inaccessible {
		if !strings.Contains(e, "%") && filepath.IsAbs(e) && unitPathCovers(filepath.Clean(e), target) {
			inaccessible = "InaccessiblePaths=" + e
			break
		}
	}
	var home string
	switch {
	case u.protectHome == "yes" || u.protectHome == "tmpfs":
		home = "ProtectHome=" + u.protectHome
	case inaccessible != "" && (separate || u.protectHome == "read-only"):
		home = inaccessible
		if !separate {
			home += ", ProtectHome=read-only"
		}
	case u.protectHome == "read-only":
		return "", "ProtectHome=read-only still lets it read"
	case inaccessible != "":
		return "", inaccessible + " without ProtectHome=read-only, yes or tmpfs: a writable home lets it write a user unit that runs unfenced"
	default:
		return "", "neither ProtectHome=yes or tmpfs nor an InaccessiblePaths= entry covers it"
	}
	if separate {
		account := "User=" + u.user
		if u.dynamic {
			account = "DynamicUser=yes"
		}
		return account + ", " + home, ""
	}
	// As the person or as root: the user bus closed, and no root's capabilities.
	var closed []string
	for _, e := range u.inaccessible {
		p, ok := unitSpecifiers(e, o, false)
		if ok && filepath.IsAbs(p) && unitPathCovers(filepath.Clean(p), runtime) {
			closed = []string{e}
			break
		}
	}
	if closed == nil {
		for _, name := range []string{"bus", "systemd", "keyring", "gnupg"} {
			n := len(closed)
			for _, e := range u.inaccessible {
				p, ok := unitSpecifiers(e, o, false)
				if ok && filepath.IsAbs(p) && unitPathCovers(filepath.Clean(p), runtime+"/"+name) {
					closed = append(closed, e)
					break
				}
			}
			if len(closed) == n {
				return "", "without User= it runs as the person or root, and its runtime folder's " + name + " is open (InaccessiblePaths= on " + runtime + " or %t, or each of bus, systemd, keyring and gnupg): it can ask the user manager to start an unfenced unit"
			}
		}
	}
	if !u.privateUsers {
		return "", "without User= a system unit runs as root, whose capabilities step past a mount fence: PrivateUsers=yes is needed"
	}
	return home + ", InaccessiblePaths=" + strings.Join(closed, " ") + ", PrivateUsers=yes", ""
}
