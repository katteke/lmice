package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// outsiderProject creates a separate branch and worktree for a selected project.
func outsiderProject(root, project string) (string, error) {
	if !filepath.IsAbs(project) {
		return "", errors.New("project path must be absolute")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	project, err = boxFolder(project, home)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	git := func(args ...string) ([]byte, error) {
		args = append([]string{"-C", project, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = outsiderGitEnv()
		return cmd.CombinedOutput()
	}
	top, err := git("rev-parse", "--show-toplevel")
	topPath := filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(top))))
	if resolved, rerr := filepath.EvalSymlinks(topPath); rerr == nil {
		topPath = resolved
	}
	sameTop := topPath == project || (runtime.GOOS == "windows" && strings.EqualFold(topPath, project))
	if err != nil || !sameTop {
		return "", errors.New("project must be a Git worktree root")
	}
	// Checkout filters are executable commands from Git configuration.
	filters, err := git("config", "--get-regexp", `^filter\..*\.(smudge|process)$`)
	var exit *exec.ExitError
	if err == nil || len(filters) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return "", errors.New("project has checkout filters")
	}
	dir, err := outsiderNew(root, nil, false)
	if err != nil {
		return "", err
	}
	success := false
	created := false
	branch := "phone/" + filepath.Base(dir)
	defer func() {
		if !success {
			if created {
				// Cleanup must still run when checkout exhausted its deadline.
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				ctx = cleanup
				_, _ = git("worktree", "remove", "--force", filepath.Join(dir, "work"))
				_, _ = git("branch", "-D", branch)
			}
			_ = os.RemoveAll(dir)
		}
	}()
	work := filepath.Join(dir, "work")
	if err = os.Remove(work); err != nil {
		return "", err
	}
	if out, e := git("worktree", "add", "--no-checkout", "-b", branch, work, "HEAD"); e != nil {
		return "", fmt.Errorf("create worktree: %s: %w", strings.TrimSpace(string(out)), e)
	}
	created = true
	if out, e := git("-C", work, "checkout", "--force", "HEAD"); e != nil {
		return "", fmt.Errorf("checkout worktree: %s: %w", strings.TrimSpace(string(out)), e)
	}
	if out, e := git("-C", work, "symbolic-ref", "--short", "HEAD"); e != nil || strings.TrimSpace(string(out)) != branch {
		return "", errors.New("worktree branch is not attached")
	}
	if err = os.WriteFile(filepath.Join(dir, "project"), []byte(project), 0600); err != nil {
		return "", err
	}
	success = true
	return dir, nil
}

func outsiderProjectValid(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, "project"))
	if err != nil {
		return err
	}
	project := string(data)
	if !filepath.IsAbs(project) {
		return errors.New("invalid project marker")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	checked, err := boxFolder(project, home)
	if err != nil || checked != project {
		return errors.New("invalid project path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", project, "rev-parse", "--path-format=absolute", "--git-common-dir")
	cmd.Env = outsiderGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	common, err := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
	if err != nil {
		return err
	}
	info, err := os.Lstat(filepath.Join(dir, "work", ".git"))
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("invalid worktree git file")
	}
	link, err := os.ReadFile(filepath.Join(dir, "work", ".git"))
	if err != nil {
		return err
	}
	value := strings.TrimSpace(string(link))
	if !strings.HasPrefix(value, "gitdir: ") {
		return errors.New("invalid worktree gitdir")
	}
	gitdir, err := filepath.EvalSymlinks(strings.TrimPrefix(value, "gitdir: "))
	if err != nil {
		return err
	}
	if filepath.Dir(gitdir) != filepath.Join(common, "worktrees") {
		return errors.New("worktree does not belong to project")
	}
	back, err := os.ReadFile(filepath.Join(gitdir, "gitdir"))
	if err != nil {
		return err
	}
	backPath := filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(back))))
	if resolved, rerr := filepath.EvalSymlinks(backPath); rerr == nil {
		backPath = resolved
	}
	wantBack := filepath.Join(dir, "work", ".git")
	if resolved, rerr := filepath.EvalSymlinks(wantBack); rerr == nil {
		wantBack = resolved
	}
	sameBack := backPath == wantBack || (runtime.GOOS == "windows" && strings.EqualFold(backPath, wantBack))
	if !sameBack {
		return errors.New("worktree points elsewhere")
	}
	head, err := os.ReadFile(filepath.Join(gitdir, "HEAD"))
	if err != nil || strings.TrimSpace(string(head)) != "ref: refs/heads/phone/"+filepath.Base(dir) {
		return errors.New("invalid worktree branch")
	}
	return nil
}

func outsiderGitEnv() []string {
	return []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1"}
}
