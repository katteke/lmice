//go:build !windows

package lmiceroot

// The login surface (a fleet's head): what decides who
// logs in to a server and who becomes root there, as hashes a head without
// sudo can compare. lmice server setup's head step leaves the owner's login
// depending on root's files only (sudoers, root's key files, sshd's
// settings, the firewall), and the head watches them: lmice intrusion's
// login-surface finding, critical, which Attention pushes.
//
// Two copies of the same lines:
//
//   - the snapshot's (SnapshotDir/login-surface), taken by lmice-probe.service
//     every 15 minutes: how the surface is now;
//   - the record (SurfaceRecord, root:root 0644), written only by
//     `login-surface record` as root: how lmice's own root steps (server
//     setup, ssh allow and revoke on root's files, ssh keys-only) or the
//     owner (sudo, in their own terminal) last left it. That record is the
//     answer to "was it made through lmice": only root writes it, the head
//     account cannot, and every record is a line in lmice-root's change log.
//
// The root parts of the head's backup (RootPartsFile): /etc/wireguard,
// /etc/linuxmice and /etc/lmice/tls (lmice https's site certificate and key,
// so a rebuilt head serves the certificate the PCs already trust) as one
// tar, encrypted to the owner's age recipient (BackupRecipient, root's)
// inside the probe, so the head never holds the hub's private key in the
// clear. With them the fleet's authority (~/.config/linuxmice/ca, its key
// included) of the owner named in BackupOwner (root's): lmice https makes
// it in the owner's own home, which the head cannot read, and the probe sees
// that folder alone of any home (the head-backup step's drop-in). And the
// owner's lmice https site list (~/.config/linuxmice/https.toml, the same
// drop-in), so the rebuilt head serves the same sites.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// What the surface is made of, and where the record and the backup's
// recipient are (tests point them elsewhere).
var (
	SurfaceRecord   = "/etc/linuxmice/login-surface"
	BackupRecipient = "/etc/linuxmice/backup-recipient"
	BackupOwner     = "/etc/linuxmice/backup-owner"
	sudoersFile     = "/etc/sudoers"
	sudoersDir      = "/etc/sudoers.d"
	rootKeysDir     = "/etc/ssh/authorized_keys"
	rootPartsDirs   = []string{"/etc/wireguard", "/etc/linuxmice", "/etc/lmice/tls"}
)

// SurfaceFile and RootPartsFile are the snapshot's files.
const (
	SurfaceFile   = "login-surface"
	RootPartsFile = "root-parts.tar.age"
)

// runLoginSurface: `login-surface show` prints the lines; `login-surface
// record` writes them as the record, and as the snapshot's file too, so the
// watch compares like with like at once.
func runLoginSurface(c *call, args []string) error {
	if len(args) != 1 || args[0] != "show" && args[0] != "record" {
		return refuse("login-surface show or login-surface record")
	}
	c.words = append(c.words, args[0])
	text, err := takeSurface(c.ctx)
	if err != nil {
		return err
	}
	if args[0] == "show" {
		_, err = io.WriteString(c.stdout, text)
		return err
	}
	if err := writeFile(SurfaceRecord, text, 0o644); err != nil {
		return err
	}
	if info, err := os.Stat(SnapshotDir); err == nil && info.IsDir() {
		file := filepath.Join(SnapshotDir, SurfaceFile)
		if err := writeWhole(file, []byte(text)); err != nil {
			return err
		}
		// Through sudo the file is root's group; the snapshot's readers
		// are the folder's group.
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			os.Chown(file, 0, int(st.Gid))
		}
		// And the caller's umask (077 in a setup run) must not hide it
		// from them until the probe's next run (else "the login surface
		// is not read" for up to 15 minutes).
		if err := os.Chmod(file, 0o640); err != nil {
			return err
		}
	}
	fmt.Fprintln(c.stdout, "recorded="+SurfaceRecord)
	return nil
}

// takeSurface reads the surface now: sshd -T and ufw status verbose through
// snapshotRead, the files directly.
func takeSurface(ctx context.Context) (string, error) {
	read := func(words ...string) string {
		argv, err := ReadCommand(words)
		if err != nil {
			return ""
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		out, err := snapshotRead(ctx, argv)
		if err != nil {
			return ""
		}
		return string(out)
	}
	return LoginSurface(read("sshd-config"), read("firewall", "ufw"))
}

// LoginSurface is the surface's lines, one "PART SHA256" each, sorted:
// sudoers (/etc/sudoers and the sudoers.d files sudo reads), keys:USER (root's
// key file for USER), sshd (sshd -T, "none" when it did not answer) and
// ufw-ssh (ufw's state, its defaults and the rules that reach SSH's ports;
// "none" without ufw).
func LoginSurface(sshdT, ufwVerbose string) (string, error) {
	var lines []string
	sudoers, err := sudoersHash()
	if err != nil {
		return "", err
	}
	lines = append(lines, "sudoers "+sudoers)
	entries, err := os.ReadDir(rootKeysDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, e := range entries {
		// sshd reads /etc/ssh/authorized_keys/%u; a kept copy (.bak-DATE,
		// .new, .guard-) has a dot and is never read.
		if strings.Contains(e.Name(), ".") || !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(rootKeysDir, e.Name()))
		if err != nil {
			return "", err
		}
		lines = append(lines, "keys:"+e.Name()+" "+hashOf(raw))
	}
	if strings.TrimSpace(sshdT) == "" {
		lines = append(lines, "sshd none")
	} else {
		lines = append(lines, "sshd "+hashOf([]byte(sshdT)))
	}
	if ufw := ufwSSH(ufwVerbose, sshPorts(sshdT)); ufw == "" {
		lines = append(lines, "ufw-ssh none")
	} else {
		lines = append(lines, "ufw-ssh "+hashOf([]byte(ufw)))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n", nil
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sudoersHash is one hash over /etc/sudoers and every file sudo reads in
// /etc/sudoers.d (it skips a name with a dot or ending in ~), each name
// with its content.
func sudoersHash() (string, error) {
	h := sha256.New()
	raw, err := os.ReadFile(sudoersFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	fmt.Fprintf(h, "%s\x00%s\x00", sudoersFile, raw)
	entries, err := os.ReadDir(sudoersDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") || e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sudoersDir, e.Name()))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%s\x00", e.Name(), raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sshPorts are the ports sshd -T names (22 when it names none).
func sshPorts(sshdT string) []int {
	var ports []int
	for _, line := range strings.Split(sshdT, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "port" {
			if n, err := strconv.Atoi(f[1]); err == nil {
				ports = append(ports, n)
			}
		}
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	return ports
}

// ufwSSH is what of `ufw status verbose` decides whether SSH is reached: its
// Status and Default lines, and every rule whose To is an SSH port, a range
// holding one, OpenSSH, or Anywhere (every port). "" when ufw said nothing.
func ufwSSH(verbose string, ports []int) string {
	if strings.TrimSpace(verbose) == "" {
		return ""
	}
	var keep []string
	rules := false
	for _, line := range strings.Split(verbose, "\n") {
		line = strings.TrimRight(line, " \r")
		switch {
		case strings.HasPrefix(line, "Status:"), strings.HasPrefix(line, "Default:"):
			keep = append(keep, line)
			continue
		case strings.HasPrefix(line, "--"):
			rules = true
			continue
		}
		if !rules || line == "" {
			continue
		}
		if to := strings.Fields(line); len(to) > 0 && reachesSSH(to[0], ports) {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

// reachesSSH: a ufw rule's To (22, 22/tcp, 1000:2000/tcp, OpenSSH,
// Anywhere, 22,80/tcp) takes in one of the ports.
func reachesSSH(to string, ports []int) bool {
	if to == "Anywhere" || strings.HasPrefix(to, "OpenSSH") {
		return true
	}
	to, _, _ = strings.Cut(to, "/")
	for _, part := range strings.Split(to, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		for _, p := range ports {
			if p >= a && p <= b {
				return true
			}
		}
	}
	return false
}

// takeRootParts encrypts rootPartsDirs' files, as one tar, to
// the owner's recipient into the snapshot (RootPartsFile), for the head's
// backup. Without a recipient nothing is written and an old copy goes; a
// recipient that is not root's alone, or no age, is said.
func takeRootParts(ctx context.Context) error {
	file := filepath.Join(SnapshotDir, RootPartsFile)
	info, err := os.Stat(BackupRecipient)
	if errors.Is(err, os.ErrNotExist) {
		os.Remove(file)
		return nil
	}
	if err != nil {
		return err
	}
	if !rootsAlone(info) {
		os.Remove(file)
		return fmt.Errorf("%s is not a file root alone may change", BackupRecipient)
	}
	parts := make([]tarPart, 0, len(rootPartsDirs)+1)
	for _, d := range rootPartsDirs {
		parts = append(parts, tarPart{dir: d, uid: -1})
	}
	owner, err := ownerParts()
	if err != nil {
		os.Remove(file)
		return err
	}
	parts = append(parts, owner...)
	var plain bytes.Buffer
	if err := tarDirs(&plain, parts); err != nil {
		os.Remove(file)
		return err
	}
	out, err := encryptTo(ctx, BackupRecipient, &plain)
	if err != nil {
		os.Remove(file)
		return err
	}
	return writeWhole(file, out)
}

// encryptTo runs the system's age with the recipients file (a variable: a
// test runs no program).
var encryptTo = func(ctx context.Context, recipients string, in io.Reader) ([]byte, error) {
	path := program("age")
	if path == "" {
		return nil, errors.New("age is not installed here (apt install age, pacman -S age)")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-R", recipients)
	cmd.Env, cmd.Dir, cmd.Stdin = env(), "/", in
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("age: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

// rootsAlone: a regular file that root (or the trusted owner) owns and
// no group or other account may change.
func rootsAlone(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || st.Uid == trustedUID) && info.Mode().Perm()&0o022 == 0 && info.Mode().IsRegular()
}

// tarPart is one folder of the root parts: root's (uid -1, any owner), or
// an account's own, whose files must be that account's (uid, name).
type tarPart struct {
	dir   string
	uid   int64
	uname string
	// file: only this file of dir, which goes in without the folder.
	file string
}

// ownerParts are the owner's parts BackupOwner names: the fleet's
// authority folder (ownerAuthority), lmice https's site list
// (~/.config/linuxmice/https.toml), so a rebuilt head serves the same sites
// with `lmice https apply`, and lmice.toml beside it, the owner's settings in
// one file (lmice's settings read [https] there first). Each is left out when
// it is not there yet.
func ownerParts() ([]tarPart, error) {
	ca, err := ownerAuthority()
	if err != nil || ca == nil {
		return nil, err
	}
	parts := []tarPart{*ca}
	dir := filepath.Dir(ca.dir)
	for _, file := range []string{"https.toml", "lmice.toml"} {
		info, err := os.Lstat(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !info.Mode().IsRegular() || !ok || int64(st.Uid) != ca.uid {
			return nil, fmt.Errorf("%s is not a file of %s's own, so it is not taken", filepath.Join(dir, file), ca.uname)
		}
		parts = append(parts, tarPart{dir: dir, uid: ca.uid, uname: ca.uname, file: file})
	}
	return parts, nil
}

// ownerAuthority is the fleet's authority folder of the owner BackupOwner
// names, nil when there is no such file or no folder yet. The folder must be
// the owner's own and no link, as the owner's account could point it
// anywhere; its files are read without following a link (tarDirs).
func ownerAuthority() (*tarPart, error) {
	info, err := os.Stat(BackupOwner)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !rootsAlone(info) {
		return nil, fmt.Errorf("%s is not a file root alone may change", BackupOwner)
	}
	raw, err := os.ReadFile(BackupOwner)
	if err != nil {
		return nil, err
	}
	name, _, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n")
	if !accountName(name) || name == "root" {
		return nil, fmt.Errorf("%s names no account: %q", BackupOwner, name)
	}
	accounts, err := loginAccounts()
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		if a.name != name {
			continue
		}
		dir := filepath.Join(a.home, ".config", "linuxmice", "ca")
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok || st.Uid != a.uid {
			return nil, fmt.Errorf("%s is not a folder of %s's own, so the fleet's authority is not taken", dir, name)
		}
		return &tarPart{dir: dir, uid: int64(a.uid), uname: name}, nil
	}
	return nil, fmt.Errorf("%s names %s, no account that logs in here", BackupOwner, name)
}

// tarDirs writes the regular files of each folder (not deeper) as a tar,
// each under its full path without the leading slash, with its owner; a
// folder that is not there is left out. A file is opened without following
// a link, and an account's folder holds only that account's files.
func tarDirs(w io.Writer, parts []tarPart) error {
	tw := tar.NewWriter(w)
	for _, p := range parts {
		if p.file != "" {
			if err := tarFile(tw, filepath.Join(p.dir, p.file), p); err != nil {
				return err
			}
			continue
		}
		entries, err := os.ReadDir(p.dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		// An account's folder goes in as itself too, so a restore makes it
		// that account's, 0700, never root's.
		if p.uid >= 0 {
			hdr := &tar.Header{Name: strings.TrimPrefix(p.dir, "/") + "/", Mode: 0o700, ModTime: time.Now(), Typeflag: tar.TypeDir, Uid: int(p.uid), Uname: p.uname}
			if info, err := os.Lstat(p.dir); err == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok {
					hdr.Gid = int(st.Gid)
				}
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			path := filepath.Join(p.dir, e.Name())
			if err := tarFile(tw, path, p); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

func tarFile(tw *tar.Writer, path string, p tarPart) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || p.uid >= 0 && int64(st.Uid) != p.uid {
		return fmt.Errorf("%s is not a file of its folder's owner", path)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	hdr := &tar.Header{Name: strings.TrimPrefix(path, "/"), Mode: int64(info.Mode().Perm()), Size: int64(len(raw)), ModTime: info.ModTime(), Typeflag: tar.TypeReg, Uid: int(st.Uid), Gid: int(st.Gid), Uname: p.uname}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = tw.Write(raw)
	return err
}
