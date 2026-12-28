// Which files are rebuildable junk, as the integration that answers
// `files.junk` says it (ADR 0114; its component file names the words): one
// reader of its answer for every feature that leaves junk out, the handover
// (ADR 0097) and the workspace manifest and carry (ADR 0053). Each feature
// keeps its own list of rebuildable names as the fallback for a path the
// integration could not judge; only provable junk is left out, so whatever
// it cannot classify travels.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// junkCapability is the capability asked which files are rebuildable junk:
// one call per path, `COMMAND WORDS... PATH`, answering
// {schema_version: "*.classify.v1", junk: [{path, dir, rule, source}]}.
const junkCapability = "files.junk"

type junkClassified struct {
	SchemaVersion string       `json:"schema_version"`
	Junk          []junkJudged `json:"junk"`
}

type junkJudged struct {
	Path string `json:"path"`
	Rule string `json:"rule"`
	Dir  bool   `json:"dir"`
}

type junkUnjudged struct {
	Rel string
	Why string
}

// Junk holds what the integration called rebuildable junk: for every path it
// judged, the junk it named (each at its highest folder); paths it could not
// judge, with why, go to the caller's own list.
type Junk struct {
	// Paths maps home-relative folders and files called junk to their rule.
	Paths map[string]string
	// Dirs marks which entries in Paths are folders (a walk skips them).
	Dirs map[string]bool
	// Judged is the set of home-relative paths asked about that were judged.
	Judged map[string]bool
	// Unjudged lists paths not judged, each with why.
	Unjudged []junkUnjudged
	// By is the integration's display name when one answers files.junk here.
	By string
	// Absent says why it is not here and how to install it, when absent.
	Absent string
}

func newJunk() *Junk {
	return &Junk{
		Paths:  map[string]string{},
		Dirs:   map[string]bool{},
		Judged: map[string]bool{},
	}
}

func junkJoin(rel, path string) string {
	if rel == "" {
		return path
	}
	return rel + "/" + path
}

// Take parses and validates one path's answer; an error leaves Junk unchanged.
func (j *Junk) Take(rel, said string) error {
	if j.Paths == nil {
		j.Paths = map[string]string{}
	}
	if j.Dirs == nil {
		j.Dirs = map[string]bool{}
	}
	if j.Judged == nil {
		j.Judged = map[string]bool{}
	}
	var answer junkClassified
	if err := json.Unmarshal([]byte(strings.TrimSpace(said)), &answer); err != nil {
		return fmt.Errorf("its answer is no classify JSON (%v)", err)
	}
	if !strings.HasSuffix(answer.SchemaVersion, ".classify.v1") {
		return fmt.Errorf("it answered %s", answer.SchemaVersion)
	}
	type entry struct {
		full, rule string
		dir        bool
	}
	found := make([]entry, 0, len(answer.Junk))
	for _, judged := range answer.Junk {
		p := judged.Path
		if p != "." {
			bad := strings.HasPrefix(p, "/")
			if !bad {
				for _, part := range strings.Split(p, "/") {
					if part == "" || part == "." || part == ".." {
						bad = true
						break
					}
				}
			}
			if bad {
				return fmt.Errorf("it named %q, not a path under ~/%s", p, rel)
			}
		}
		full := rel
		if p != "." {
			full = junkJoin(rel, p)
		}
		if full == "" {
			return errors.New("it called the whole home folder junk")
		}
		found = append(found, entry{full: full, rule: judged.Rule, dir: judged.Dir})
	}
	for _, item := range found {
		if item.dir {
			j.Dirs[item.full] = true
		}
		j.Paths[item.full] = item.rule
	}
	j.Judged[rel] = true
	return nil
}

// LeftOut reports whether home-relative rel under judged path root is junk.
func (j *Junk) LeftOut(root, rel string) bool {
	if !j.Judged[root] {
		return false
	}
	_, ok := j.Paths[rel]
	return ok
}

// FoldersUnder returns the sorted junk folders at or under judged path root.
func (j *Junk) FoldersUnder(root string) []string {
	if !j.Judged[root] {
		return nil
	}
	prefix := junkJoin(root, "")
	var out []string
	for dir := range j.Dirs {
		if dir == root || strings.HasPrefix(dir, prefix) {
			out = append(out, dir)
		}
	}
	slices.Sort(out)
	return out
}

// ByLine summarizes who judged in one line.
func (j *Junk) ByLine() string {
	const own = "lmice's own list"
	if j.By == "" {
		if j.Absent != "" {
			return fmt.Sprintf("%s (%s)", own, j.Absent)
		}
		return fmt.Sprintf("%s (no integration answers %s)", own, junkCapability)
	}
	if len(j.Unjudged) == 0 {
		return j.By
	}
	type grouped struct {
		why  string
		rels []string
	}
	var reasons []grouped
	for _, u := range j.Unjudged {
		idx := -1
		for i := range reasons {
			if reasons[i].why == u.Why {
				idx = i
				break
			}
		}
		if idx >= 0 {
			reasons[idx].rels = append(reasons[idx].rels, "~/"+u.Rel)
		} else {
			reasons = append(reasons, grouped{why: u.Why, rels: []string{"~/" + u.Rel}})
		}
	}
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf("%s: %s", strings.Join(r.rels, ", "), r.why)
	}
	why := strings.Join(parts, "; ")
	if len(j.Judged) == 0 {
		return fmt.Sprintf("%s (%s could not judge %s)", own, j.By, why)
	}
	return fmt.Sprintf("%s, and %s where it could not (%s)", j.By, own, why)
}

// junkProgram locates the program answering files.junk on this device:
// LMICE_JUNK_TOOL (empty means none), else ~/.local/bin/<command>, else PATH.
func junkProgram(home, command string) string {
	if val, ok := os.LookupEnv("LMICE_JUNK_TOOL"); ok {
		return val
	}
	installed := filepath.Join(home, ".local", "bin", command)
	if info, err := os.Stat(installed); err == nil && info.Mode().IsRegular() {
		return installed
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		cand := filepath.Join(dir, command)
		if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
			return cand
		}
	}
	return ""
}

// junkRunBounded runs a command with bounded stdout and a timeout.
func junkRunBounded(program string, args []string, limit int, timeout time.Duration) (stdout string, code *int, truncated bool, err error) {
	cmd := exec.Command(program, args...)
	healthOwnGroup(cmd)
	outR, outW, err := os.Pipe()
	if err != nil {
		return "", nil, false, err
	}
	cmd.Stdout = outW
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		outR.Close()
		outW.Close()
		return "", nil, false, err
	}
	outW.Close()
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(outR, int64(limit)+1))
		_, _ = io.Copy(io.Discard, outR)
		got <- b
	}()
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		healthKillGroup(cmd)
	})
	waitErr := cmd.Wait()
	timer.Stop()
	healthKillGroup(cmd)
	grace := time.AfterFunc(healthGrace, func() { outR.Close() })
	raw := <-got
	grace.Stop()
	outR.Close()
	if timedOut.Load() {
		return "", nil, false, fmt.Errorf("timed out after %s", timeout)
	}
	if len(raw) > limit {
		raw = raw[:limit]
		truncated = true
	}
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if c := exitErr.ExitCode(); c >= 0 {
				exitCode = c
				code = &exitCode
			}
		} else {
			return "", nil, truncated, waitErr
		}
	} else {
		code = &exitCode
	}
	return string(raw), code, truncated, nil
}

// junkHere asks the files.junk integration on this device about each existing
// home-relative path, bounded by output bytes and timeout per path.
func junkHere(home string, rels []string, output int, timeout time.Duration) *Junk {
	junk := newJunk()
	product, words, ok := bridgeCapability(junkCapability)
	if !ok {
		return junk
	}
	program := junkProgram(home, product.Bridge.Command)
	if program == "" {
		junk.Absent = bridgeMissing(product, platform.DeviceName(""))
		return junk
	}
	junk.By = product.Name
	for _, rel := range rels {
		path := filepath.Join(home, filepath.FromSlash(rel))
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		args := append(slices.Clone(words), path)
		said, code, truncated, err := junkRunBounded(program, args, output, timeout)
		if err != nil {
			junk.Unjudged = append(junk.Unjudged, junkUnjudged{Rel: rel, Why: err.Error()})
			continue
		}
		if code == nil || *code != 0 || truncated {
			codeStr := "by a signal"
			if code != nil {
				codeStr = fmt.Sprintf("%d", *code)
			}
			junk.Unjudged = append(junk.Unjudged, junkUnjudged{
				Rel: rel,
				Why: fmt.Sprintf("it does not classify here (exit %s); %s", codeStr, product.Bridge.Update),
			})
			continue
		}
		if err := junk.Take(rel, said); err != nil {
			junk.Unjudged = append(junk.Unjudged, junkUnjudged{Rel: rel, Why: err.Error()})
		}
	}
	return junk
}
