package main

import (
	"bytes"
	"context"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// inMain: the changes of tip (a commit or ref) are on main (a ref such as
// refs/heads/main) in the repository at dir. Either tip is one of main's
// commits, or what tip changed since its merge base with main is, as one
// patch, one of main's commits since then (a branch merged with git merge
// --squash, the repository's rule for an agent's branch), or each of its
// commits is (merged one commit at a time).
// The patches are compared as git patch-id compares them, from diffs
// without context lines and limited to the files tip changed, so main's
// changes around those lines, or to them in a later commit, leave it in
// main; a branch with one change main lacks is not. git runs read-only.
// The one decision lmice space, clean and its re-check on the device
// (clean.sh's in_main, through lmice-go probe in-main) ask.
func inMain(ctx context.Context, dir, tip, main string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	git := func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks", "-C", dir, "-c", "core.fsmonitor=false"}, args...)...)
		cmd.Env = probeEnv("GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1")
		cmd.WaitDelay = time.Second
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		return cmd.Output()
	}
	if _, err := git(nil, "merge-base", "--is-ancestor", tip, main); err == nil {
		return true
	}
	out, err := git(nil, "merge-base", tip, main)
	base := strings.TrimSpace(string(out))
	if err != nil || base == "" {
		return false
	}
	diff := []string{"--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary", "-U0"}
	files, err := git(nil, "diff", "--no-renames", "--name-only", "-z", base, tip)
	if err != nil || len(files) == 0 {
		return false
	}
	// ids are the patch ids of a diff or a log -p, one per commit.
	ids := func(args ...string) ([]string, bool) {
		patch, err := git(nil, slices.Concat(args[:1], diff, args[1:])...)
		if err != nil {
			return nil, false
		}
		out, err := git(patch, "patch-id", "--stable")
		var list []string
		for _, line := range strings.Split(string(out), "\n") {
			if id, _, _ := strings.Cut(line, " "); id != "" {
				list = append(list, id)
			}
		}
		return list, err == nil
	}
	whole, ok := ids("diff", base, tip)
	if !ok || len(whole) == 0 {
		return false
	}
	paths := strings.Split(strings.TrimRight(string(files), "\x00"), "\x00")
	ofMain, ok := ids(append([]string{"log", "-p", "--no-merges", "--format=commit %H", base + ".." + main, "--"}, paths...)...)
	if !ok {
		return false
	}
	if slices.Contains(ofMain, whole[0]) {
		return true
	}
	each, ok := ids("log", "-p", "--no-merges", "--format=commit %H", base+".."+tip)
	if !ok || len(each) == 0 {
		return false
	}
	for _, id := range each {
		if !slices.Contains(ofMain, id) {
			return false
		}
	}
	return true
}
