//go:build !windows

package lmiceroot

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Installed: lmice-root is at Path, a regular executable owned by root that
// only root can change.
func Installed() bool {
	info, err := os.Stat(Path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 || info.Mode()&0o022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// Access is how this account reaches root here, asked once per caller:
//
//	helper  lmice-root answers (through sudo -n, or directly as root)
//	sudo    sudo -n lets it in without a password, and there is no lmice-root
//	        it may run: the same commands go through sudo -n, as before
//	root    this process is root and there is no lmice-root
//	""      no root here
//
// sudo is the sudo program to ask ("" for the one on PATH).
func Access(ctx context.Context, sudo string) string {
	if os.Geteuid() == 0 {
		if Installed() {
			return "helper"
		}
		return "root"
	}
	if sudo == "" {
		sudo = "sudo"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	quiet := func(args ...string) bool {
		cmd := exec.CommandContext(ctx, sudo, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
		return cmd.Run() == nil
	}
	switch {
	case Installed() && quiet("-n", Path, "check"):
		return "helper"
	case quiet("-n", "true"):
		return "sudo"
	}
	return ""
}

// ReadAccess is Access for a caller that only reads: "snapshot" when this
// account is not root and the probe service's snapshot is fresh and
// readable (ADR 0123 part a), with no sudo asked at all; else Access.
// ReadArgv then serves every read the snapshot holds from it and sends the
// rest through sudo -n, as with "sudo".
func ReadAccess(ctx context.Context, sudo string) string {
	if os.Geteuid() != 0 && SnapshotReadable() {
		return "snapshot"
	}
	return Access(ctx, sudo)
}

// SnapshotReadable: a snapshot this account may read, taken within
// SnapshotFresh.
func SnapshotReadable() bool {
	if time.Since(SnapshotTaken()) > SnapshotFresh {
		return false
	}
	f, err := os.Open(SnapshotDir)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// ReadArgv is the command line that runs one of lmice-root's reads (words:
// the verb and its arguments) with the access Access found: lmice-root
// itself, else the same command through sudo -n, else the same command as
// this account (as root, or without root, which then sees less, as the
// probes always did without sudo).
func ReadArgv(access string, words ...string) ([]string, error) {
	argv, err := ReadCommand(words)
	if err != nil {
		return nil, err
	}
	// The probe service's snapshot, when fresh (ADR 0123 part a): no sudo.
	if file := SnapshotFile(words...); file != "" && time.Since(SnapshotTaken()) <= SnapshotFresh {
		if f, err := os.Open(file); err == nil {
			f.Close()
			return []string{"cat", file}, nil
		}
	}
	// One chain (iptables -S CHAIN) is read out of the whole table's
	// snapshot, as caller.sh's lmroot does: its -P, -N and -A lines, exit 1
	// when it has none (iptables' own answer for a chain that is not there).
	// The chain's name was checked by ReadCommand.
	if len(words) == 3 && words[0] == "firewall" && (words[1] == "iptables" || words[1] == "ip6tables") {
		if file := SnapshotFile(words[:2]...); file != "" && time.Since(SnapshotTaken()) <= SnapshotFresh {
			if f, err := os.Open(file); err == nil {
				f.Close()
				return []string{"awk", "-v", "c=" + words[2], `($1 == "-P" || $1 == "-N" || $1 == "-A") && $2 == c { print; n++ } END { exit n ? 0 : 1 }`, file}, nil
			}
		}
	}
	// One nftables table (nft list table FAMILY NAME) is read out of the
	// ruleset's snapshot: its block, from "table FAMILY NAME {" to its "}",
	// exactly as nft prints it alone; exit 1 when it is not there (nft's
	// own answer). Family and name were checked by ReadCommand.
	if len(words) == 4 && words[0] == "firewall" && words[1] == "nft-table" {
		if file := SnapshotFile("firewall", "nft-ruleset"); file != "" && time.Since(SnapshotTaken()) <= SnapshotFresh {
			if f, err := os.Open(file); err == nil {
				f.Close()
				return []string{"awk", "-v", "h=table " + words[2] + " " + words[3] + " {", nftTableAwk, file}, nil
			}
		}
	}
	switch access {
	case "helper":
		if os.Geteuid() == 0 {
			return append([]string{Path}, words...), nil
		}
		return append([]string{"sudo", "-n", Path}, words...), nil
	case "sudo", "snapshot":
		return append([]string{"sudo", "-n"}, argv...), nil
	}
	return argv, nil
}

// nftTableAwk prints one table's block of `nft list ruleset` (h is its first
// line), exit 1 when there is none; caller.sh's lmroot runs the same.
const nftTableAwk = `$0 == h { p = 1 } p { print } p && $0 == "}" { f = 1; exit } END { exit f ? 0 : 1 }`
