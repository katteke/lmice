// lmice clean on lmice.exe: the checkouts of finished agent worktrees, as
// the Linux clean takes them (clean.sh's worktree_remove). The worktrees
// read are the linked worktrees (.claude/worktrees or anywhere else) of the
// checkouts the fleet file lists for this PC, which stand in for Linux's
// ~/Documents. One goes when its branch is merged into main, git status
// lists nothing (an ignored file only when it is build output), it is not
// locked, and nothing in it, its index or its HEAD changed for 24 hours: an
// agent's app keeps its session's worktree for as long as the session is
// open, and Windows shows no other process's working folder to ask.
//
// It stays, too, when it holds a link or junction (Git for Windows 2.56's
// git worktree remove follows neither, tried in Windows Sandbox, but after
// a junction it exits 0 and leaves the folder behind), a folder it could
// not read, a file marked assume-unchanged or skip-worktree (git status
// does not show its changes), or commits in its HEAD's reflog that no
// branch reaches and main lacks (abandoned detached work; a rebase's old
// commits, whose changes main holds, do not count).
//
// It goes with git worktree remove in its main checkout, never --force,
// right after it is read again; its branch stays. A removal that leaves the
// folder behind (git forgets the worktree either way) is kept in
// ~/.local/state/linuxmice/clean-worktree-leftovers and listed by every
// clean after it until the folder is gone.
package main

import (
	"context"
	"fmt"
	"io/fs"
	"linuxmice/lmicego/internal/fileops"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// windowsWorktreeIdle is how long a worktree on a Windows PC stays
// unchanged before clean takes its checkout.
const windowsWorktreeIdle = 24 * 3600

// lostTipsChecked bounds the reflog entries no branch reaches whose
// commits are compared with main; past it the worktree is kept unasked.
const lostTipsChecked = 10

// listedWorktree is a linked worktree as git worktree list names it.
type listedWorktree struct {
	repo, abs, main string
	lines           []string
}

// listWindowsWorktrees is every linked worktree of the checkouts (fleet
// file paths, ~/REL), by its home-relative path; home is the profile as
// git writes its paths.
func listWindowsWorktrees(home string, checkouts []string) (string, map[string]listedWorktree, []string) {
	// git names a worktree by its long path: a profile given in its 8.3
	// form (C:\Users\NAME~1) or through a link is read as git writes it.
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	found := map[string]listedWorktree{}
	var order []string
	for _, c := range checkouts {
		repo := filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(c, "~/")))
		if !fileops.IsDir(filepath.Join(repo, ".git")) {
			continue
		}
		list, err := spaceGit(repo, "-c", "core.fsmonitor=false", "worktree", "list", "--porcelain")
		if err != nil {
			continue
		}
		main := mainRef(repo)
		for i, block := range strings.Split(strings.ReplaceAll(list, "\r", ""), "\n\n") {
			lines := strings.Split(strings.TrimSpace(block), "\n")
			path, ok := strings.CutPrefix(lines[0], "worktree ")
			if i == 0 || !ok || path == "" {
				continue
			}
			abs := filepath.Clean(filepath.FromSlash(path))
			rel := homeRel(home, abs)
			if _, ok := found[rel]; ok {
				continue
			}
			found[rel] = listedWorktree{repo: repo, abs: abs, main: main, lines: lines[1:]}
			order = append(order, rel)
		}
	}
	return home, found, order
}

// windowsWorktrees reads the linked worktrees of the checkouts at now, each
// as space's AgentWorktree, and the folders an earlier clean left behind. A
// worktree git calls prunable (its folder gone) and one that is a link or
// no folder are left out.
func windowsWorktrees(home string, checkouts []string, now uint64) []AgentWorktree {
	real, found, order := listWindowsWorktrees(home, checkouts)
	var out []AgentWorktree
	for _, rel := range order {
		l := found[rel]
		if w, ok := readWindowsWorktree(real, l, now); ok {
			out = append(out, w)
		}
	}
	return append(out, worktreeLeftovers(home, real, found)...)
}

// readWindowsWorktree reads one linked worktree.
func readWindowsWorktree(home string, l listedWorktree, now uint64) (AgentWorktree, bool) {
	abs := l.abs
	w := AgentWorktree{Path: homeRel(home, abs), Repo: homeRel(home, l.repo), known: true, abs: abs, mainAbs: l.repo}
	for _, line := range l.lines {
		switch {
		case strings.HasPrefix(line, "prunable"), line == "bare":
			return w, false
		case line == "locked" || strings.HasPrefix(line, "locked "):
			w.Locked = true
		case strings.HasPrefix(line, "branch refs/heads/"):
			if name := strings.TrimPrefix(line, "branch refs/heads/"); cleanBranch(name) {
				w.Branch = name
			}
		}
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.IsDir() || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return w, false
	}
	if dotGit, err := os.Lstat(filepath.Join(abs, ".git")); err != nil || !dotGit.Mode().IsRegular() {
		return w, false
	}
	// git status as the Linux probe asks it: a change or an untracked file
	// keeps the checkout, and so does an ignored file that is no build
	// output (a copied .env), since git worktree remove takes those along.
	status, err := spaceGit(abs, "-c", "core.fsmonitor=false", "status", "--porcelain", "--untracked-files=normal", "--ignored=matching")
	w.Changes = err != nil
	more := 0
	for _, line := range strings.Split(strings.ReplaceAll(status, "\r", ""), "\n") {
		if path, ignored := strings.CutPrefix(line, "!! "); ignored {
			if !rebuildableIgnored(path) {
				w.Ignored = true
				if len(w.KeptFiles) < keptShown {
					w.KeptFiles = append(w.KeptFiles, path)
				} else {
					more++
				}
			}
		} else if strings.TrimSpace(line) != "" {
			w.Changes = true
		}
	}
	if more > 0 {
		w.KeptFiles = append(w.KeptFiles, "and "+strconv.Itoa(more)+" more")
	}
	w.hidden = hiddenFromStatus(abs)
	if l.main != "" {
		w.Merged = !w.Changes && inMain(context.Background(), abs, "HEAD", "refs/heads/"+l.main)
	}
	w.lost = lostReflogWork(abs, l.main)
	// Its last change: anything in it, the build output included, and its
	// index, HEAD and HEAD's log in the repository's git folder.
	var newest uint64
	w.CheckoutKiB, newest, w.link, w.unreadable = walkWorktree(abs)
	w.LastChange = newest
	if gitDir, err := spaceGit(abs, "rev-parse", "--absolute-git-dir"); err == nil {
		for _, f := range []string{"index", "HEAD", filepath.Join("logs", "HEAD")} {
			if info, err := os.Stat(filepath.Join(filepath.FromSlash(gitDir), f)); err == nil {
				w.LastChange = max(w.LastChange, uint64(max(info.ModTime().Unix(), 0)))
			}
		}
	}
	w.recent = w.LastChange+windowsWorktreeIdle > now
	return w, true
}

// walkWorktree is a worktree's size in KiB, its newest change, the first
// link or junction in it (home-relative to the worktree, never followed)
// and the first folder or file it could not read ("" for none).
func walkWorktree(dir string) (kib, newest uint64, link, unreadable string) {
	var bytes int64
	rel := func(p string) string {
		if r, err := filepath.Rel(dir, p); err == nil {
			return filepath.ToSlash(r)
		}
		return p
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if unreadable == "" {
				unreadable = rel(p)
			}
			if d != nil && d.IsDir() && p != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if p != dir && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			if link == "" {
				link = rel(p)
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if unreadable == "" {
				unreadable = rel(p)
			}
			return nil
		}
		if !d.IsDir() {
			bytes += info.Size()
		}
		newest = max(newest, uint64(max(info.ModTime().Unix(), 0)))
		return nil
	})
	if err != nil && unreadable == "" {
		unreadable = "."
	}
	return uint64(bytes+1023) / 1024, newest, link, unreadable
}

// hiddenFromStatus is the first file of the worktree marked assume-unchanged
// (a lowercase tag in git ls-files -v) or skip-worktree (S): git status does
// not show a change to it. "" for none; when git cannot say, ".".
func hiddenFromStatus(dir string) string {
	out, err := spaceGit(dir, "-c", "core.fsmonitor=false", "ls-files", "-v")
	if err != nil {
		return "."
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if len(line) < 3 || line[1] != ' ' {
			continue
		}
		if tag := line[0]; tag == 'S' || tag >= 'a' && tag <= 'z' {
			return line[2:]
		}
	}
	return ""
}

// lostReflogWork says why a worktree's HEAD reflog keeps it: commits it
// reached that no branch reaches and whose changes main lacks (abandoned
// detached work, a reset that dropped commits). A rebase's old commits,
// whose changes main holds (git's patch ids), do not count. "" for none.
func lostReflogWork(dir, main string) string {
	raw, err := spaceGit(dir, "reflog", "show", "--format=%H", "HEAD")
	if err != nil {
		return "its HEAD's reflog could not be read"
	}
	var tips []string
	seen := map[string]bool{}
	for _, h := range strings.Fields(raw) {
		if !seen[h] {
			seen[h] = true
			tips = append(tips, h)
		}
	}
	if len(tips) == 0 {
		return ""
	}
	out, err := spaceGit(dir, append(append([]string{"rev-list"}, tips...), "--not", "--branches")...)
	if err != nil {
		return "its HEAD's reflog could not be read"
	}
	lost := map[string]bool{}
	for _, h := range strings.Fields(out) {
		lost[h] = true
	}
	if len(lost) == 0 {
		return ""
	}
	why := fmt.Sprintf("%d commit(s) in its HEAD's reflog that no branch reaches (git -C %s reflog)", len(lost), dir)
	var lostTips []string
	for _, t := range tips {
		if lost[t] {
			lostTips = append(lostTips, t)
		}
	}
	if main == "" || len(lostTips) > lostTipsChecked {
		return why
	}
	// Each one's changes compared with main's: '=' marks a commit whose
	// patch main holds.
	missing := map[string]bool{}
	for _, t := range lostTips {
		marked, err := spaceGit(dir, "rev-list", "--cherry-mark", "--right-only", "--no-merges", "refs/heads/"+main+"..."+t)
		if err != nil {
			return why
		}
		for _, line := range strings.Fields(marked) {
			if h, ok := strings.CutPrefix(line, "+"); ok && lost[h] {
				missing[h] = true
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf("%d commit(s) in its HEAD's reflog that no branch reaches and main lacks (git -C %s reflog)", len(missing), dir)
}

// homeRel is a path as space writes it: home-relative with forward
// slashes, or absolute (forward slashes) outside the home folder.
func homeRel(home, abs string) string {
	if rel, err := filepath.Rel(home, abs); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

// leftoversFile keeps the worktree folders a removal left behind, one per
// line: the folder, its main checkout and why, tab-separated.
func leftoversFile(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "clean-worktree-leftovers")
}

// worktreeLeftovers are the folders an earlier clean's removal left behind
// that are still there and that git no longer lists, each kept with why;
// the file is written again without the ones that are gone.
func worktreeLeftovers(home, real string, listed map[string]listedWorktree) []AgentWorktree {
	raw, err := os.ReadFile(leftoversFile(home))
	if err != nil {
		return nil
	}
	var out []AgentWorktree
	var keep []string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] == "" {
			continue
		}
		if _, err := os.Lstat(f[0]); err != nil {
			continue
		}
		keep = append(keep, line)
		if _, ok := listed[homeRel(real, f[0])]; ok {
			// git lists it again (a worktree added at the same place):
			// read as any other.
			continue
		}
		kib, newest, _, _ := walkWorktree(f[0])
		out = append(out, AgentWorktree{Path: homeRel(real, f[0]), Repo: homeRel(real, f[1]), LastChange: newest, CheckoutKiB: kib, Unlisted: true, known: true, leftover: f[2], abs: f[0], mainAbs: f[1]})
	}
	text := strings.Join(keep, "\n")
	if text != "" {
		text += "\n"
	}
	if text != string(raw) {
		_ = os.WriteFile(leftoversFile(home), []byte(text), 0o600)
	}
	return out
}

// noteLeftover keeps a folder a removal left behind for the next cleans.
func noteLeftover(home, dir, main, why string) {
	file := leftoversFile(home)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace
	fmt.Fprintf(f, "%s\t%s\t%s\n", clean(dir), clean(main), clean(why))
}

// removeWindowsCheckouts removes the planned agent worktree checkouts. Each
// is read again directly before its own removal: still a linked worktree of
// a checkout the fleet file lists, on the planned branch, and still one
// clean may take. git worktree remove runs in its main checkout, never with
// --force; its branch stays. A removal that leaves the folder is reported
// with the folder's path and kept for the next cleans (noteLeftover).
func removeWindowsCheckouts(r *CleanReport, home string, checkouts []string, now uint64) {
	for _, c := range r.Checkouts {
		real, found, _ := listWindowsWorktrees(home, checkouts)
		l, ok := found[c.Path]
		var w AgentWorktree
		if ok {
			w, ok = readWindowsWorktree(real, l, now)
		}
		if ok {
			w.State = worktreeState(w, now)
			w.Keep = worktreeKeep(w)
		}
		if !ok || w.Keep != "" || w.Branch != c.Branch {
			r.Skipped = append(r.Skipped, c.Path)
			continue
		}
		why := worktreeRemover(w.mainAbs, w.abs)
		if why == "" {
			r.RemovedCheckouts = append(r.RemovedCheckouts, c.Path)
			r.FreedKiB += c.KiB
			continue
		}
		if _, err := os.Lstat(w.abs); err == nil {
			why += "; the folder " + w.abs + " is left"
			if _, again, _ := listWindowsWorktrees(home, checkouts); again[c.Path].abs == "" {
				// git forgot it: the next cleans list it from the file.
				noteLeftover(home, w.abs, w.mainAbs, why)
				why += ", listed by the next lmice clean"
			}
		}
		r.Failed = append(r.Failed, c.Path)
		if r.FailedWhy == nil {
			r.FailedWhy = map[string]string{}
		}
		r.FailedWhy[c.Path] = why
	}
}

// worktreeRemover removes one worktree; a test stands in for it to act
// between two removals or to fail halfway.
var worktreeRemover = gitWorktreeRemove

// gitWorktreeRemove runs git worktree remove (no --force) in the main
// checkout and says why it did not remove the folder ("" when it did).
func gitWorktreeRemove(main, dir string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", main, "-c", "core.fsmonitor=false", "worktree", "remove", dir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		why := strings.TrimSpace(string(out))
		if i := strings.IndexByte(why, '\n'); i >= 0 {
			why = why[:i]
		}
		if why == "" {
			why = err.Error()
		}
		return "git worktree remove: " + why
	}
	if _, err := os.Lstat(dir); err == nil {
		return "git worktree remove left the folder"
	}
	return ""
}
