//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// spaceFacts measures this Linux machine as space-probe.sh does and returns
// the same facts in the same order: entry=KIND|KIB|USED|PATH for each folder
// a build tool or a tool's cache recreates, and with disk the disk
// (disk=USED|SIZE|FREE) and each file and folder directly in the home
// folder (home=KIB|NAME). Sizes are du's: the blocks in use, a hard link
// once per folder measured, links not followed; they are all measured at
// once instead of one du after another. Two facts only it has, which a
// reader of the shell probe's facts does without: changed=UNIX|PATH, the
// newest change anywhere in an entry (read during the same walk), and
// worktree=LASTCHANGE|MERGED|CHECKOUTKIB|FLAGS|BRANCH|PATH for each agent
// worktree (worktreeFacts), with worktree_kept=PATH|FILE for each ignored
// file that keeps one, branch=TIPTIME|MERGED|AHEAD|FLAGS|HASH|NAME|REPO
// for each local branch of a repository under ~/Documents (branchFacts),
// and worktree_stale=PATH|BRANCH|REPO for each worktree record whose folder
// is gone (staleWorktrees).
// WSL keeps the shell probe for now.
func spaceFacts(disk bool, limit time.Duration) ([]string, error) {
	if kernelIsWSL() {
		return nil, noGoProbe{"space", "WSL"}
	}
	home := os.Getenv("HOME")
	if !strings.HasPrefix(home, "/") {
		return nil, errors.New("HOME is not an absolute path, so there is no home folder to measure")
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	s := &spaceScan{ctx: ctx, home: home, now: strconv.FormatInt(time.Now().Unix(), 10)}
	return s.facts(disk), nil
}

// walkers bounds the folders read at once, across every measurement.
var walkers = make(chan struct{}, 4*runtime.GOMAXPROCS(0))

type spaceScan struct {
	ctx  context.Context
	home string
	// now is `date +%s`, for what is in use.
	now string
	wg  sync.WaitGroup
	// lists are the repositories' worktree lists, read once.
	lists worktreeLists
}

// worktreeLists keeps each repository's git worktree list --porcelain for
// one scan: its branches, its linked worktrees and each of those ask for
// it, and the answer is the same from any of its checkouts. A repository
// is known by its git folder (the main checkout's .git), links resolved.
type worktreeLists struct {
	mu   sync.Mutex
	read map[string]*worktreeList
}

type worktreeList struct {
	once sync.Once
	out  string
	ok   bool
}

// get is git worktree list --porcelain run in dir, whose repository's git
// folder is gitDir: once for each repository. ok is whether git answered.
func (w *worktreeLists) get(ctx context.Context, dir, gitDir string) (string, bool) {
	run := func() (string, bool) {
		cmd := exec.CommandContext(ctx, "git", "-C", dir, "-c", "core.fsmonitor=false", "worktree", "list", "--porcelain")
		cmd.Env = probeEnv("GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		return string(out), err == nil
	}
	key, err := filepath.EvalSymlinks(gitDir)
	if err != nil {
		return run()
	}
	w.mu.Lock()
	if w.read == nil {
		w.read = map[string]*worktreeList{}
	}
	l := w.read[key]
	if l == nil {
		l = &worktreeList{}
		w.read[key] = l
	}
	w.mu.Unlock()
	l.once.Do(func() { l.out, l.ok = run() })
	return l.out, l.ok
}

// measured is one du, run in the background; read it after wg.Wait.
// newest is the latest change time of anything it walked.
type measured struct {
	kib    int64
	newest int64
	ok     bool
}

// text is what `$(du -sk P | cut -f1)` gives: empty when du printed nothing.
func (m *measured) text() string {
	if !m.ok {
		return ""
	}
	return strconv.FormatInt(m.kib, 10)
}

// or0 is `${s:-0}`.
func (m *measured) or0() int64 {
	if !m.ok {
		return 0
	}
	return m.kib
}

func (s *spaceScan) du(path string, oneFS bool) *measured {
	return s.duFinding(path, oneFS, nil, nil)
}

// duFinding is du that also adds the disk images it walks past to images
// (nil: none), and is counted in done as well.
func (s *spaceScan) duFinding(path string, oneFS bool, images *diskImageFinds, done *sync.WaitGroup) *measured {
	m := &measured{}
	s.wg.Add(1)
	if done != nil {
		done.Add(1)
	}
	go func() {
		defer s.wg.Done()
		if done != nil {
			defer done.Done()
		}
		walkers <- struct{}{}
		defer func() { <-walkers }()
		m.kib, m.newest, m.ok = diskUsageFinding(s.ctx, path, oneFS, images)
	}()
	return m
}

func (s *spaceScan) rel(path string) string { return strings.TrimPrefix(path, s.home+"/") }

func (s *spaceScan) facts(disk bool) []string {
	// The home folder first: it is the longest walk.
	type homeRow struct {
		name string
		size *measured
	}
	var homeRows []homeRow
	var diskFact []string
	// The disk images the home walk finds, for the system part.
	var homeImages chan []string
	if disk {
		diskFact = dfFact(s.ctx, s.home)
		var st syscall.Stat_t
		if syscall.Stat(s.home, &st) == nil {
			images := &diskImageFinds{dev: uint64(st.Dev)}
			homeImages = make(chan []string, 1)
			var walked sync.WaitGroup
			for _, name := range homeNames(s.home) {
				homeRows = append(homeRows, homeRow{name, s.duFinding(s.home+"/"+name, true, images, &walked)})
			}
			go func() {
				walked.Wait()
				homeImages <- images.sorted()
			}()
		} else {
			for _, name := range homeNames(s.home) {
				homeRows = append(homeRows, homeRow{name, s.du(s.home+"/"+name, true)})
			}
		}
	}
	// What fills the machine outside its build output: one shell part both
	// probes run (space-system.sh), beside the walks.
	var system []string
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		system = systemFacts(s.ctx, homeImages)
	}()
	branches := s.startBranches()
	cwds := processCwds()
	building := os.Getenv("LMICE_SPACE_IGNORE_BUILDS") == "" && rustcRunning()
	type inc struct {
		path string
		size *measured
		used string
	}
	type row struct {
		kind, path, used string
		size             *measured
		incs             []inc
	}
	var rows []row
	for _, d := range buildDirs(s.ctx, s.home+"/Documents") {
		kind, ok := kindOf(d)
		if !ok || strings.Contains(d, "\n") {
			continue
		}
		r := row{kind: kind, path: d, size: s.du(d, false), used: newest(d)}
		if inUse(cwds, d) {
			r.used = s.now
		}
		if kind == "cargo" {
			for _, session := range incSessions(d) {
				used := mtimeText(session)
				if building {
					used = s.now
				}
				r.incs = append(r.incs, inc{session, s.du(session, false), used})
			}
		}
		rows = append(rows, r)
	}
	// The worktrees and branches are read beside the walks; the worktrees'
	// last changes wait for the walks of their build output.
	buildPaths := map[string]int64{}
	for _, r := range rows {
		buildPaths[r.path] = 0
	}
	worktrees := s.startWorktrees(buildPaths, cwds)
	type cacheRow struct {
		kind, path, used string
		size             *measured
	}
	var caches []cacheRow
	for _, release := range codexOld(s.home) {
		caches = append(caches, cacheRow{"codex", release, "0", s.du(release, false)})
	}
	for _, c := range [][2]string{
		{"npm-cache", ".npm/_cacache"},
		{"go-cache", "Library/Caches/go-build"},
		{"go-cache", ".cache/go-build"},
		{"pnpm-store", "Library/pnpm/store"},
		{"pnpm-store", ".local/share/pnpm/store"},
		{"uv-cache", ".cache/uv"},
		{"pip-cache", ".cache/pip"},
		{"pip-cache", "Library/Caches/pip"},
		{"homebrew-cache", "Library/Caches/Homebrew"},
		{"homebrew-cache", ".cache/Homebrew"},
		{"brave-cache", "Library/Caches/BraveSoftware"},
		{"brave-cache", ".cache/BraveSoftware"},
	} {
		if path := s.home + "/" + c[1]; isDirFollowed(path) {
			caches = append(caches, cacheRow{c[0], path, newest(path), s.du(path, false)})
		}
	}
	for _, root := range []string{".cache/ms-playwright", "Library/Caches/ms-playwright"} {
		dir := s.home + "/" + root
		if !isDirFollowed(dir + "/.links") {
			continue
		}
		revs := " " + playwrightUsed(dir) + " "
		for _, name := range globNames(dir, false) {
			b := dir + "/" + name
			if !browserBuildGlob.MatchString(name) || !isDirFollowed(b) || isLink(b) {
				continue
			}
			used := "0"
			if strings.Contains(revs, " "+name[strings.LastIndexByte(name, '-')+1:]+" ") {
				used = s.now
			}
			caches = append(caches, cacheRow{"browser-build", b, used, s.du(b, false)})
		}
	}
	// Old program copies in lmice's retired folder (retired.go): a folder
	// directly in it, neither it nor the folder a link and not a handover's
	// copy, holding an ELF executable; its last use is its status-change
	// time, when it was moved there.
	if retired := s.home + "/" + retiredRel; isDirFollowed(retired) && !isLink(retired) {
		for _, name := range globNames(retired, false) {
			d := retired + "/" + name
			if !isDirFollowed(d) || isLink(d) || strings.HasPrefix(name, "handover-") || strings.Contains(name, "\n") || !strings.HasPrefix(name, "vm-image-") && !programCopy(s.ctx, d) {
				continue
			}
			used := ctimeText(d)
			if worksIn(cwds, d) {
				used = s.now
			}
			caches = append(caches, cacheRow{"retired", d, or0(used), s.du(d, false)})
		}
	}

	s.wg.Wait()
	var facts, changed []string
	note := func(path string, m *measured) {
		if m.ok && m.newest > 0 {
			changed = append(changed, "changed="+strconv.FormatInt(m.newest, 10)+"|"+s.rel(path))
		}
	}
	builds := map[string]int64{}
	for _, r := range rows {
		size := r.size.or0()
		for _, i := range r.incs {
			facts = append(facts, "entry=cargo-inc|"+strconv.FormatInt(i.size.or0(), 10)+"|"+or0(i.used)+"|"+s.rel(i.path))
			size -= i.size.or0()
			note(i.path, i.size)
		}
		facts = append(facts, "entry="+r.kind+"|"+strconv.FormatInt(size, 10)+"|"+or0(r.used)+"|"+s.rel(r.path))
		note(r.path, r.size)
		builds[r.path] = r.size.newest
	}
	for _, c := range caches {
		facts = append(facts, "entry="+c.kind+"|"+c.size.text()+"|"+c.used+"|"+s.rel(c.path))
		note(c.path, c.size)
	}
	facts = append(facts, system...)
	// Docker Desktop's disk: its images, containers and volumes, shown and
	// never cleaned.
	for _, f := range dockerDisks {
		var st syscall.Stat_t
		if syscall.Lstat(s.home+"/"+f, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			facts = append(facts, "docker_disk="+strconv.FormatInt((st.Blocks+1)/2, 10)+"|"+f)
		}
	}
	facts = append(facts, changed...)
	facts = append(facts, worktrees(builds)...)
	facts = append(facts, branches()...)
	facts = append(facts, diskFact...)
	for _, h := range homeRows {
		facts = append(facts, "home="+strconv.FormatInt(h.size.or0(), 10)+"|"+h.name)
	}
	return facts
}

// systemFacts runs space-system.sh, which the shell probe runs too, and
// returns its lines. images, when not nil, gives the disk images in the
// home folder once the walk of it ends: the script reads them on file
// descriptor 3 instead of walking the home folder itself, and runs its
// other parts in the meantime.
func systemFacts(ctx context.Context, images <-chan []string) []string {
	cmd := exec.CommandContext(ctx, "sh", "-s")
	cmd.Stdin = strings.NewReader("export LC_ALL=C\n" + spaceCommonShell + spaceSystemShell)
	if images != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return nil
		}
		cmd.Env = append(os.Environ(), "LMICE_SPACE_HOME_IMAGES_FD3=1")
		cmd.ExtraFiles = []*os.File{r}
		go func() {
			defer w.Close()
			var list strings.Builder
			select {
			case paths := <-images:
				for _, p := range paths {
					list.WriteString(p + "\n")
				}
			case <-ctx.Done():
			}
			// The script may have ended already: a broken pipe is no error here.
			io.WriteString(w, list.String())
		}()
		defer r.Close()
	}
	out, _ := cmd.Output()
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// worktreeDepth is how deep under ~/Documents a repository is looked for
// (Documents/NAME up to Documents/A/B/C), for its linked worktrees and its
// agent worktree folder (.claude/worktrees); an agent worktree deeper down
// is found through its build output.
const worktreeDepth = 3

// worktreeGits bounds the agent worktrees read at once.
const worktreeGits = 8

// startWorktrees starts reading the worktree facts
// worktree=LASTCHANGE|MERGED|CHECKOUTKIB|FLAGS|BRANCH|PATH|REPO for each git
// worktree of a repository under ~/Documents: every linked worktree git
// worktree list names for a repository up to worktreeDepth deep (a main
// checkout: .git a folder), wherever the worktree lies, each folder in a
// repository's agent worktree folder (.claude/worktrees), and each agent
// worktree that holds build output (buildPaths: each build folder space
// lists). A folder counts only when it is a linked git worktree (.git is a
// file naming its git folder). Its last change is the newest of its own
// files, its build output, its git index, HEAD and their log, or now when
// a process works in it. CHECKOUTKIB is its size without the build output.
// MERGED, FLAGS (c: changes, i: ignored files that are no build output, l:
// locked, u: not listed by git worktree list), BRANCH and REPO (the main
// checkout) are worktreeGit's. It runs beside the walks of the build
// output; the function it returns waits for it and takes the build
// output's newest changes (builds: each build folder with its newest
// change) into the last change, worktree_kept=PATH|FILE after each
// worktree.
func (s *spaceScan) startWorktrees(buildPaths map[string]int64, cwds []string) func(builds map[string]int64) []string {
	type read struct {
		root string
		// last is the last change without the build output; now: a
		// process works in it.
		last  int64
		now   bool
		after string
		kept  []string
	}
	var reads []read
	done := make(chan struct{})
	go func() {
		defer close(done)
		var roots []string
		seen := map[string]bool{}
		added := map[string]bool{}
		add := func(root string) {
			if added[root] || isLink(root) || !isDirFollowed(root) {
				return
			}
			real, err := filepath.EvalSymlinks(root)
			if err == nil && seen[real] {
				return
			}
			seen[real] = true
			added[root] = true
			roots = append(roots, root)
		}
		for depth := 1; depth <= worktreeDepth; depth++ {
			found, _ := filepath.Glob(s.home + "/Documents" + strings.Repeat("/*", depth) + agentWorktrees + "*")
			for _, path := range found {
				if root := worktreeRoot(path); root != "" {
					add(root)
				}
			}
		}
		for path := range buildPaths {
			if root := worktreeRoot(path); root != "" {
				add(root)
			}
		}
		// Each repository's linked worktrees, asked at once and added in
		// the order the repositories are found.
		var repos []string
		for depth := 1; depth <= worktreeDepth; depth++ {
			found, _ := filepath.Glob(s.home + "/Documents" + strings.Repeat("/*", depth) + "/.git")
			for _, dotGit := range found {
				if !isLink(dotGit) && isDirFollowed(dotGit) {
					repos = append(repos, filepath.Dir(dotGit))
				}
			}
		}
		linked := make([][]string, len(repos))
		gits := make(chan struct{}, worktreeGits)
		var wg sync.WaitGroup
		for i, repo := range repos {
			wg.Add(1)
			go func() {
				defer wg.Done()
				gits <- struct{}{}
				defer func() { <-gits }()
				linked[i] = linkedWorktrees(s.ctx, &s.lists, repo)
			}()
		}
		wg.Wait()
		for _, list := range linked {
			for _, root := range list {
				add(root)
			}
		}
		sort.Strings(roots)
		got := make([]read, len(roots))
		for i, root := range roots {
			raw, err := os.ReadFile(root + "/.git")
			gitDir, linked := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir: ")
			if err != nil || !linked || !isFileFollowed(root+"/.git") || strings.ContainsAny(root, "\n|") {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				gits <- struct{}{}
				defer func() { <-gits }()
				newest, kib := checkoutTree(s.ctx, root, buildPaths)
				last := newest
				if !strings.HasPrefix(gitDir, "/") {
					gitDir = root + "/" + gitDir
				}
				for _, f := range []string{"index", "HEAD", "logs/HEAD"} {
					if at, err := strconv.ParseInt(mtimeText(gitDir+"/"+f), 10, 64); err == nil {
						last = max(last, at)
					}
				}
				inUse := false
				for _, cwd := range cwds {
					if cwd == root || strings.HasPrefix(cwd, root+"/") {
						inUse = true
					}
				}
				g := worktreeGit(s.ctx, &s.lists, root, gitDir)
				merged, flags := "0", ""
				if g.merged {
					merged = "1"
				}
				if g.changes {
					flags += "c"
				}
				if g.locked {
					flags += "l"
				}
				if g.ignored {
					flags += "i"
				}
				if !g.listed {
					flags += "u"
				}
				repo := ""
				if g.main != "" && !strings.ContainsAny(g.main, "\n|") {
					repo = s.rel(g.main)
				}
				r := read{root: root, last: last, now: inUse, after: "|" + merged + "|" + strconv.FormatInt(kib, 10) + "|" + flags + "|" + g.branch + "|" + s.rel(root) + "|" + repo}
				for _, file := range g.kept {
					r.kept = append(r.kept, "worktree_kept="+s.rel(root)+"|"+file)
				}
				got[i] = r
			}()
		}
		wg.Wait()
		reads = got
	}()
	return func(builds map[string]int64) []string {
		<-done
		var out []string
		for _, r := range reads {
			if r.root == "" {
				continue
			}
			last := r.last
			for path, newest := range builds {
				if strings.HasPrefix(path, r.root+"/") {
					last = max(last, newest)
				}
			}
			if r.now {
				last, _ = strconv.ParseInt(s.now, 10, 64)
			}
			out = append(out, "worktree="+strconv.FormatInt(last, 10)+r.after)
			out = append(out, r.kept...)
		}
		return out
	}
}

// startBranches starts branchFacts beside the walks; the function it
// returns waits for them.
func (s *spaceScan) startBranches() func() []string {
	done := make(chan []string, 1)
	go func() { done <- s.branchFacts() }()
	return func() []string { return <-done }
}

// branchFacts are branch=TIPTIME|MERGED|AHEAD|FLAGS|HASH|NAME|REPO for each
// local branch of each repository whose main checkout lies up to
// worktreeDepth deep under ~/Documents (.git a folder) and that has a main
// (or else master) branch, its default: the tip's commit time, whether its
// changes are in the default branch (1 or 0, inMain: its commits, or a
// squash merge of them), how many commits it has
// that the default branch lacks, FLAGS (d: the default branch itself, h:
// checked out in the main checkout, w: checked out in a linked worktree),
// the tip's hash, its name and REPO (home-relative). A name with | is left
// out.
func (s *spaceScan) branchFacts() []string {
	var repos []string
	seen := map[string]bool{}
	for depth := 1; depth <= worktreeDepth; depth++ {
		found, _ := filepath.Glob(s.home + "/Documents" + strings.Repeat("/*", depth) + "/.git")
		for _, dotGit := range found {
			repo := filepath.Dir(dotGit)
			real, err := filepath.EvalSymlinks(repo)
			if isLink(dotGit) || !isDirFollowed(dotGit) || err != nil || seen[real] || strings.ContainsAny(repo, "\n|") {
				continue
			}
			seen[real] = true
			repos = append(repos, repo)
		}
	}
	sort.Strings(repos)
	facts := make([][]string, len(repos))
	gits := make(chan struct{}, worktreeGits)
	var wg sync.WaitGroup
	for i, repo := range repos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gits <- struct{}{}
			defer func() { <-gits }()
			facts[i] = append(repoBranches(s.ctx, repo, s.rel(repo)), staleWorktrees(s.ctx, &s.lists, repo, s.rel(repo))...)
		}()
	}
	wg.Wait()
	var out []string
	for _, f := range facts {
		out = append(out, f...)
	}
	return out
}

// repoBranches are branchFacts' lines for one repository. git is asked
// not to write and not to run a file monitor.
func repoBranches(ctx context.Context, repo, rel string) []string {
	git := func(args ...string) (string, bool) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo, "-c", "core.fsmonitor=false"}, args...)...)
		cmd.Env = probeEnv("GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		return string(out), err == nil
	}
	main := ""
	for _, name := range []string{"main", "master"} {
		if _, ok := git("rev-parse", "--verify", "--quiet", "refs/heads/"+name); ok {
			main = name
			break
		}
	}
	if main == "" {
		return nil
	}
	list, ok := git("for-each-ref", "--merged", "refs/heads/"+main, "--format=%(refname:short)", "refs/heads")
	if !ok {
		return nil
	}
	merged := map[string]bool{}
	for _, name := range strings.Split(list, "\n") {
		merged[name] = true
	}
	refs, ok := git("for-each-ref", "--format=%(refname:short)%09%(objectname)%09%(committerdate:unix)%09%(worktreepath)", "refs/heads")
	if !ok {
		return nil
	}
	top, _ := filepath.EvalSymlinks(repo)
	var out []string
	for _, line := range strings.Split(strings.TrimRight(refs, "\n"), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] == "" || strings.Contains(f[0], "|") {
			continue
		}
		name, hash, at, where := f[0], f[1], f[2], f[3]
		flags, isMerged, ahead := "", "1", "0"
		if name == main {
			flags += "d"
		}
		switch {
		case where == "":
		case where == repo || where == top:
			flags += "h"
		default:
			flags += "w"
		}
		if !merged[name] && (name == main || !inMain(ctx, repo, "refs/heads/"+name, "refs/heads/"+main)) {
			isMerged = "0"
			if n, ok := git("rev-list", "--count", "refs/heads/"+main+"..refs/heads/"+name); ok {
				ahead = strings.TrimSpace(n)
			}
		}
		out = append(out, "branch="+at+"|"+isMerged+"|"+ahead+"|"+flags+"|"+hash+"|"+name+"|"+rel)
	}
	return out
}

// staleWorktrees are worktree_stale=PATH|BRANCH|REPO for each record git
// worktree list marks prunable in the repository whose main checkout is
// repo, not locked, whose folder (PATH, absolute) is gone: what git
// worktree prune removes. BRANCH is the branch the record holds ("" for
// none, or for a name clean does not pass on). A record whose folder is
// there (git also marks one whose .git file points elsewhere) is left
// out.
func staleWorktrees(ctx context.Context, lists *worktreeLists, repo, rel string) []string {
	out, ok := lists.get(ctx, repo, repo+"/.git")
	if !ok {
		return nil
	}
	var facts []string
	for _, block := range strings.Split(strings.TrimSpace(string(out)), "\n\n") {
		path, branch, prunable, locked := "", "", false, false
		for _, line := range strings.Split(block, "\n") {
			key, value, _ := strings.Cut(line, " ")
			switch key {
			case "worktree":
				path = value
			case "branch":
				branch = strings.TrimPrefix(value, "refs/heads/")
			case "prunable":
				prunable = true
			case "locked":
				locked = true
			}
		}
		if !prunable || locked || !strings.HasPrefix(path, "/") || strings.Contains(path, "|") {
			continue
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if !cleanBranch(branch) {
			branch = ""
		}
		facts = append(facts, "worktree_stale="+path+"|"+branch+"|"+rel)
	}
	return facts
}

// linkedWorktrees are the linked worktrees git worktree list names for the
// repository whose main checkout is repo (not the main checkout itself),
// wherever they lie.
func linkedWorktrees(ctx context.Context, lists *worktreeLists, repo string) []string {
	out, ok := lists.get(ctx, repo, repo+"/.git")
	if !ok {
		return nil
	}
	var linked []string
	for i, block := range strings.Split(strings.TrimSpace(string(out)), "\n\n") {
		path, ok := strings.CutPrefix(strings.SplitN(block, "\n", 2)[0], "worktree ")
		if i > 0 && ok && strings.HasPrefix(path, "/") {
			linked = append(linked, path)
		}
	}
	return linked
}

// checkoutTree is the latest change time in a folder and everything below
// it, and its size in KiB (the blocks in use, as du counts them, a hard
// link each time), links not followed, without going into build output
// (skip: the build folders space lists) or a .git folder.
func checkoutTree(ctx context.Context, dir string, skip map[string]int64) (int64, int64) {
	var st syscall.Stat_t
	if ctx.Err() != nil || syscall.Lstat(dir, &st) != nil {
		return 0, 0
	}
	newest, blocks := st.Mtim.Sec, st.Blocks
	f, err := os.Open(dir)
	if err != nil {
		return newest, (blocks + 1) / 2
	}
	names, _ := f.Readdirnames(-1)
	f.Close()
	var kib int64
	for _, name := range names {
		child := dir + "/" + name
		if syscall.Lstat(child, &st) != nil {
			continue
		}
		newest = max(newest, st.Mtim.Sec)
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			blocks += st.Blocks
			continue
		}
		if _, build := skip[child]; build || name == ".git" {
			continue
		}
		n, k := checkoutTree(ctx, child, skip)
		newest, kib = max(newest, n), kib+k
	}
	return newest, kib + (blocks+1)/2
}

// gitWorktree is what git says about an agent worktree.
type gitWorktree struct {
	// merged: HEAD is in the repository's main branch (master where there
	// is no main) and git status lists nothing, so all its work is in main.
	merged bool
	// changes: git status lists something (a change or an untracked file),
	// or could not be read.
	changes bool
	// ignored: git ignores a file in it that is no build output
	// (rebuildableIgnored), such as a copied .env: git worktree remove
	// would take it along, so the checkout stays.
	ignored bool
	// kept: those ignored files as git status names them, the first
	// keptShown and then how many more.
	kept []string
	// locked: git worktree list says so.
	locked bool
	// listed: git worktree list names it as a linked worktree (not the
	// main checkout).
	listed bool
	// branch is the branch checked out: "" for none, or for a name clean
	// does not pass on (cleanBranch).
	branch string
	// main is the repository's main checkout, the first one git worktree
	// list names.
	main string
}

// worktreeGit reads an agent worktree. git is asked not to write
// (GIT_OPTIONAL_LOCKS=0: status leaves the index alone) and not to run a
// file monitor.
func worktreeGit(ctx context.Context, lists *worktreeLists, root, gitDir string) gitWorktree {
	git := func(args ...string) (string, bool) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root, "-c", "core.fsmonitor=false"}, args...)...)
		cmd.Env = probeEnv("GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		return string(out), err == nil
	}
	var g gitWorktree
	// --ignored=matching names what an ignore pattern names (a folder
	// whole, or the files in it), not a folder that only holds ignored
	// files: android/app/src/main/assets/public/, not android/app/.
	status, ok := git("status", "--porcelain", "--untracked-files=normal", "--ignored=matching")
	g.changes = !ok
	more := 0
	for _, line := range strings.Split(status, "\n") {
		if path, ignored := strings.CutPrefix(line, "!! "); ignored {
			if !rebuildableIgnored(path) {
				g.ignored = true
				if len(g.kept) < keptShown {
					g.kept = append(g.kept, path)
				} else {
					more++
				}
			}
		} else if strings.TrimSpace(line) != "" {
			g.changes = true
		}
	}
	if more > 0 {
		g.kept = append(g.kept, "and "+strconv.Itoa(more)+" more")
	}
	if branch, ok := git("symbolic-ref", "--quiet", "--short", "HEAD"); ok && cleanBranch(strings.TrimSpace(branch)) {
		g.branch = strings.TrimSpace(branch)
	}
	for _, main := range []string{"refs/heads/main", "refs/heads/master"} {
		if _, ok := git("rev-parse", "--verify", "--quiet", main); !ok {
			continue
		}
		g.merged = !g.changes && inMain(ctx, root, "HEAD", main)
		break
	}
	real, err := filepath.EvalSymlinks(root)
	common := gitDir
	if raw, err := os.ReadFile(gitDir + "/commondir"); err == nil {
		if common = strings.TrimSpace(string(raw)); !strings.HasPrefix(common, "/") {
			common = gitDir + "/" + common
		}
	}
	list, ok := lists.get(ctx, root, common)
	if err != nil || !ok {
		return g
	}
	for i, block := range strings.Split(strings.TrimSpace(list), "\n\n") {
		lines := strings.Split(block, "\n")
		if i == 0 {
			g.main, _ = strings.CutPrefix(lines[0], "worktree ")
		}
		if i == 0 || lines[0] != "worktree "+real {
			continue
		}
		g.listed = true
		for _, line := range lines[1:] {
			if line == "locked" || strings.HasPrefix(line, "locked ") {
				g.locked = true
			}
		}
	}
	return g
}

func or0(text string) string {
	if text == "" {
		return "0"
	}
	return text
}

// browserBuildGlob is the shell's */-[0-9]*: a dash, then a digit.
var browserBuildGlob = regexp.MustCompile(`-[0-9]`)

// diskUsage is what `du -sk PATH` prints (`du -xsk` with oneFS: folders on
// another filesystem are left out): the blocks in use of PATH and all below
// it, in KiB rounded up, a file with several hard links once, links never
// followed. Folders are read in parallel; at the deadline it stops and
// answers with what it has. It also returns the latest change time of
// anything it walked (what clean --emergency and agent worktrees read as
// "changed lately"; du has no such number, so the shell probe has none).
func diskUsage(ctx context.Context, path string, oneFS bool) (int64, int64, bool) {
	return diskUsageFinding(ctx, path, oneFS, nil)
}

// diskUsageFinding is diskUsage that also adds to images (when not nil)
// each disk image it walks past, as images_in in space-system.sh finds
// them in the home folder with find -xdev: a regular file over 50 MiB
// named like a VM disk or an installer image, on the filesystem
// images.dev, outside the folders images_in prunes.
func diskUsageFinding(ctx context.Context, path string, oneFS bool, images *diskImageFinds) (int64, int64, bool) {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil {
		return 0, 0, false
	}
	u := &usage{ctx: ctx, oneFS: oneFS, dev: uint64(st.Dev), seen: map[[2]uint64]bool{}}
	if images != nil && uint64(st.Dev) == images.dev && !imagePruned[baseName(path)] {
		u.images = images
	}
	u.count(&st)
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFDIR:
		u.dir(path)
	case u.images != nil:
		u.images.check("", path, &st)
	}
	u.wg.Wait()
	return (u.blocks.Load() + 1) / 2, u.newest.Load(), true
}

type usage struct {
	ctx    context.Context
	oneFS  bool
	dev    uint64
	blocks atomic.Int64
	newest atomic.Int64
	mu     sync.Mutex
	seen   map[[2]uint64]bool
	wg     sync.WaitGroup
	// images, when not nil, gathers the disk images the walk passes.
	images *diskImageFinds
}

// imagePruned are the folders images_in (space-system.sh) does not look
// into for disk images.
var imagePruned = map[string]bool{"node_modules": true, ".git": true, "target": true, ".cache": true, ".rustup": true, ".cargo": true, ".npm": true, "go": true}

// imageSuffixes are the names images_in looks for, in any case.
var imageSuffixes = []string{".qcow2", ".vmdk", ".vdi", ".raw", ".iso", ".dmg"}

// diskImageFinds are the disk images the walk of the home folder found,
// handed to space-system.sh, which otherwise walks the home folder once
// more with find. dev is the home folder's filesystem (find -xdev stays
// on it).
type diskImageFinds struct {
	dev   uint64
	mu    sync.Mutex
	paths []string
}

// check adds a path when find -type f -size +50M -iname PATTERN would print
// it: a regular file whose size in MiB, rounded up, is over 50, named with
// one of imageSuffixes. A path with a newline is left out (the script
// reads one path a line). Join the directory and name only for a match.
// For a file measured directly, name already holds the full path.
func (d *diskImageFinds) check(dir, name string, st *unix.Stat_t) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 50<<20 {
		return
	}
	lower := strings.ToLower(baseName(name))
	for _, suffix := range imageSuffixes {
		if strings.HasSuffix(lower, suffix) {
			path := name
			if dir != "" {
				path = dir + "/" + name
			}
			if strings.Contains(path, "\n") {
				return
			}
			d.mu.Lock()
			d.paths = append(d.paths, path)
			d.mu.Unlock()
			return
		}
	}
}

// sorted is the paths found, in byte order (the walk's own order changes
// from run to run).
func (d *diskImageFinds) sorted() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	paths := append([]string(nil), d.paths...)
	sort.Strings(paths)
	return paths
}

// count adds a file's blocks (512 bytes each), a hard-linked file's once,
// and keeps the latest change time.
func (u *usage) count(st *unix.Stat_t) {
	for mtime := st.Mtim.Sec; ; {
		old := u.newest.Load()
		if mtime <= old || u.newest.CompareAndSwap(old, mtime) {
			break
		}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR && uint64(st.Nlink) > 1 {
		key := [2]uint64{uint64(st.Dev), uint64(st.Ino)}
		u.mu.Lock()
		dup := u.seen[key]
		u.seen[key] = true
		u.mu.Unlock()
		if dup {
			return
		}
	}
	u.blocks.Add(int64(st.Blocks))
}

func (u *usage) dir(path string) {
	u.dirFinding(path, u.images)
}

// direntBuffers are the buffers statDir reads folder entries into.
var direntBuffers = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// statDir calls each with the name and lstat of every entry in the folder
// path (not . and ..), as Readdirnames and Lstat would, but each entry is
// read relative to the open folder rather than looked up from / again, and
// the folder is opened without Go's poller: the home folder's walk makes
// these calls for every file in it. A folder that cannot be opened has no
// entries; a read that fails part way keeps the entries read before.
// Consume one batch at a time. The callback must not retain st.
func statDir(path string, each func(name string, st *unix.Stat_t)) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	for err == unix.EINTR {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return
	}
	defer unix.Close(fd)
	buf := direntBuffers.Get().(*[]byte)
	var names []string
	var st unix.Stat_t // Reused for each callback.
	for {
		n, err := unix.Getdents(fd, *buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		_, _, names = unix.ParseDirent((*buf)[:n], -1, names[:0])
		for _, name := range names {
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
				each(name, &st)
			}
		}
	}
	direntBuffers.Put(buf)
}

// dirFinding walks path; images is nil inside a folder images_in prunes.
func (u *usage) dirFinding(path string, images *diskImageFinds) {
	if u.ctx.Err() != nil {
		return
	}
	type sub struct {
		path   string
		images *diskImageFinds
	}
	var subs []sub
	statDir(path, func(name string, st *unix.Stat_t) {
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if isDir && u.oneFS && uint64(st.Dev) != u.dev {
			return
		}
		u.count(st)
		if !isDir {
			if images != nil {
				images.check(path, name, st)
			}
			return
		}
		inner := images
		if imagePruned[name] {
			inner = nil
		}
		subs = append(subs, sub{path + "/" + name, inner})
	})
	// The folder is closed before its subfolders are read: a deep tree
	// holds no descriptor per level.
	for _, s := range subs {
		child, inner := s.path, s.images
		select {
		case walkers <- struct{}{}:
			u.wg.Add(1)
			go func() {
				defer u.wg.Done()
				defer func() { <-walkers }()
				u.dirFinding(child, inner)
			}()
		default:
			u.dirFinding(child, inner)
		}
	}
}

// buildNames are the folder names find looks for.
var buildNames = map[string]bool{"target": true, "node_modules": true, ".venv": true, "venv": true, ".next": true, ".turbo": true, ".dart_tool": true, "build": true}

// buildDirs is `find ROOT -type d \( -name target -o ... \) -prune -print`:
// every folder with one of buildNames, not looked into, in find's order
// (depth first, each folder's entries as the folder lists them); links are
// not followed.
func buildDirs(ctx context.Context, root string) []string {
	var st syscall.Stat_t
	if syscall.Lstat(root, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil
	}
	if buildNames[root[strings.LastIndexByte(root, '/')+1:]] {
		return []string{root}
	}
	return findIn(ctx, root)
}

func findIn(ctx context.Context, dir string) []string {
	if ctx.Err() != nil {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	entries, _ := f.ReadDir(-1)
	f.Close()
	found := make([][]string, len(entries))
	var wg sync.WaitGroup
	for i, e := range entries {
		if !e.IsDir() {
			continue
		}
		child := dir + "/" + e.Name()
		if buildNames[e.Name()] {
			found[i] = []string{child}
			continue
		}
		select {
		case walkers <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-walkers }()
				found[i] = findIn(ctx, child)
			}()
		default:
			found[i] = findIn(ctx, child)
		}
	}
	wg.Wait()
	var all []string
	for _, f := range found {
		all = append(all, f...)
	}
	return all
}

// kindOf is the shell probe's kind_of: what kind of rebuildable output the
// folder is, judged by its name and the project file beside it.
func kindOf(d string) (string, bool) {
	n, p := d, d
	if i := strings.LastIndexByte(d, '/'); i >= 0 {
		n, p = d[i+1:], d[:i]
	}
	if isLink(d) {
		return "", false
	}
	// One incremental-compilation session inside a Cargo target
	// (target/PROFILE/incremental/NAME): Cargo never removes old ones.
	if q, ok := strings.CutSuffix(p, "/incremental"); ok && strings.Contains(q, "/target/") {
		t := cutLast(q)
		if isFileFollowed(cutLast(t)+"/Cargo.toml") || isFileFollowed(t+"/CACHEDIR.TAG") {
			return "cargo-inc", true
		}
		return "", false
	}
	switch {
	case n == "target" && (isFileFollowed(p+"/Cargo.toml") || isFileFollowed(d+"/CACHEDIR.TAG")):
		return "cargo", true
	case (n == "node_modules" || n == ".next" || n == ".turbo") && isFileFollowed(p+"/package.json"):
		return "node", true
	case (n == ".venv" || n == "venv") && isFileFollowed(d+"/pyvenv.cfg"):
		return "python", true
	case n == ".dart_tool" && isFileFollowed(p+"/pubspec.yaml"):
		return "dart", true
	case n == "build" && isFileFollowed(p+"/pubspec.yaml"):
		return "flutter", true
	}
	return "", false
}

// cutLast is the shell's ${t%/*}: t without its last /part.
func cutLast(t string) string {
	if i := strings.LastIndexByte(t, '/'); i >= 0 {
		return t[:i]
	}
	return t
}

// incSessions is the shell's "$d"/*/incremental/*: each folder (not a link)
// in an incremental folder of the target's profiles.
func incSessions(target string) []string {
	var sessions []string
	for _, profile := range globNames(target, false) {
		dir := target + "/" + profile + "/incremental"
		for _, name := range globNames(dir, false) {
			if session := dir + "/" + name; isDirFollowed(session) && !isLink(session) && !strings.Contains(session, "\n") {
				sessions = append(sessions, session)
			}
		}
	}
	return sessions
}

// codexOld are the Codex releases to offer: every release of each package
// but the current one and the one before it (by version number).
func codexOld(home string) []string {
	var old []string
	packages := home + "/.codex/packages"
	for _, name := range globNames(packages, false) {
		pkg := packages + "/" + name
		releases := pkg + "/releases"
		if !isDirFollowed(pkg) || !isDirFollowed(releases) {
			continue
		}
		link, _ := os.Readlink(pkg + "/current")
		current := baseName(link)
		if current == "" {
			continue
		}
		names := globNames(releases, false)
		previous := ""
		for _, r := range names {
			if r != current && (previous == "" || versionBefore(previous, r)) {
				previous = r
			}
		}
		for _, r := range names {
			if r != current && r != previous && !strings.Contains(r, "\n") {
				old = append(old, releases+"/"+r)
			}
		}
	}
	return old
}

// baseName is basename(1): the last part, trailing slashes ignored.
func baseName(path string) string {
	if path == "" {
		return ""
	}
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed[strings.LastIndexByte(trimmed, '/')+1:]
}

// versionBefore is `sort -t. -k1,1n -k2,2n -k3,3n` (then the whole name):
// whether release a sorts before b.
func versionBefore(a, b string) bool {
	fa, fb := strings.Split(a, "."), strings.Split(b, ".")
	for k := 0; k < 3; k++ {
		field := func(f []string) string {
			if k < len(f) {
				return f[k]
			}
			return ""
		}
		if c := numericCompare(field(fa), field(fb)); c != 0 {
			return c < 0
		}
	}
	return a < b
}

// numericCompare compares the numbers two texts start with, as sort -n
// does (leading blanks, a minus, digits; no number is 0).
func numericCompare(a, b string) int {
	number := func(s string) (bool, string) {
		s = strings.TrimLeft(s, " \t")
		negative := strings.HasPrefix(s, "-")
		s = strings.TrimPrefix(s, "-")
		end := 0
		for end < len(s) && s[end] >= '0' && s[end] <= '9' {
			end++
		}
		digits := strings.TrimLeft(s[:end], "0")
		return negative && digits != "", digits
	}
	na, da := number(a)
	nb, db := number(b)
	magnitude := func() int {
		if len(da) != len(db) {
			if len(da) < len(db) {
				return -1
			}
			return 1
		}
		return strings.Compare(da, db)
	}
	switch {
	case na && !nb:
		return -1
	case !na && nb:
		return 1
	case na:
		return -magnitude()
	}
	return magnitude()
}

// playwrightUsed is the shell's pw_used: the revisions the installs that
// ROOT/.links names still list in their browsers.json, each with a space.
func playwrightUsed(root string) string {
	var revs strings.Builder
	for _, name := range globNames(root+"/.links", false) {
		// Plain files only: a pipe would never end.
		link := root + "/.links/" + name
		if !isFileFollowed(link) {
			continue
		}
		raw, err := os.ReadFile(link)
		if err != nil {
			continue
		}
		install := strings.TrimRight(string(raw), "\n") + "/browsers.json"
		if !isFileFollowed(install) {
			continue
		}
		list, err := os.ReadFile(install)
		if err != nil {
			continue
		}
		for _, quoted := range quotedNumber.FindAllString(string(list), -1) {
			revs.WriteString(strings.Trim(quoted, `"`) + " ")
		}
	}
	return revs.String()
}

var quotedNumber = regexp.MustCompile(`"[0-9]+"`)

// dfFact is the disk the home folder is on, as `df -kP` counts it.
func dfFact(ctx context.Context, home string) []string {
	lines := strings.Split(commandOutput(ctx, probeEnv(), "df", "-kP", home), "\n")
	if len(lines) < 2 || len(strings.Fields(lines[1])) < 4 {
		return nil
	}
	f := strings.Fields(lines[1])
	return []string{"disk=" + f[2] + "|" + f[1] + "|" + f[3]}
}

// homeNames is the shell's "$HOME"/* "$HOME"/.[!.]*, without links: the
// names directly in the home folder, the plain ones first, each part in
// byte order.
func homeNames(home string) []string {
	var names []string
	for _, name := range append(globNames(home, false), globNames(home, true)...) {
		var st syscall.Stat_t
		if syscall.Lstat(home+"/"+name, &st) == nil && st.Mode&syscall.S_IFMT != syscall.S_IFLNK && !strings.Contains(name, "\n") {
			names = append(names, name)
		}
	}
	return names
}

// globNames are the names in dir, sorted: without dot only those not
// starting with a dot (the shell's *), with dot only those starting with
// one dot and another character (.[!.]*).
func globNames(dir string, dot bool) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	all, _ := f.Readdirnames(-1)
	f.Close()
	var names []string
	for _, name := range all {
		hidden := strings.HasPrefix(name, ".")
		if !dot && !hidden || dot && hidden && len(name) > 1 && name[1] != '.' {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// newest is `mtime D D/* | sort -n | tail -n 1`: the latest change time of
// D and of what lies directly in it (not the names starting with a dot),
// links not followed; empty when D cannot be read.
func newest(d string) string {
	top, found := int64(0), false
	for _, path := range append([]string{d}, prefixed(d, globNames(d, false))...) {
		var st syscall.Stat_t
		if syscall.Lstat(path, &st) == nil && (!found || st.Mtim.Sec > top) {
			top, found = st.Mtim.Sec, true
		}
	}
	if !found {
		return ""
	}
	return strconv.FormatInt(top, 10)
}

// mtimeText is `stat -c %Y PATH`: empty when it cannot be read.
func mtimeText(path string) string {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return ""
	}
	return strconv.FormatInt(st.Mtim.Sec, 10)
}

// ctimeText is `stat -c %Z PATH`, the status-change time (for a folder
// moved into retired/, when it was moved): empty when it cannot be read.
func ctimeText(path string) string {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return ""
	}
	return strconv.FormatInt(st.Ctim.Sec, 10)
}

// programCopy is the shell's has_elf: the folder holds an ELF executable, a
// regular file with an execute bit whose first four bytes are 7f 45 4c 46.
// Links are never followed (WalkDir does not, and the file is opened with
// O_NOFOLLOW); it stops at the first one.
func programCopy(ctx context.Context, dir string) bool {
	found := false
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return filepath.SkipAll
		case err != nil || !d.Type().IsRegular():
			return nil
		}
		var st syscall.Stat_t
		if syscall.Lstat(path, &st) != nil || st.Mode&0o111 == 0 {
			return nil
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil
		}
		magic := make([]byte, 4)
		n, _ := io.ReadFull(f, magic)
		f.Close()
		if n == 4 && string(magic) == "\x7fELF" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func prefixed(dir string, names []string) []string {
	paths := make([]string, len(names))
	for i, name := range names {
		paths[i] = dir + "/" + name
	}
	return paths
}

// processCwds are the folders running processes work in (the ones this
// user may read, as readlink /proc/PID/cwd).
func processCwds() []string {
	entries, _ := os.ReadDir("/proc")
	seen := map[string]bool{}
	var cwds []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if cwd, err := os.Readlink("/proc/" + e.Name() + "/cwd"); err == nil && !seen[cwd] {
			seen[cwd] = true
			cwds = append(cwds, cwd)
		}
	}
	return cwds
}

// inUse is the shell probe's in_use: a process works in the folder or in
// the project beside it, or anywhere below that project.
func inUse(cwds []string, d string) bool {
	parent := cutLast(d)
	for _, cwd := range cwds {
		if cwd == parent || cwd == d || strings.Contains(cwd, parent+"/") {
			return true
		}
	}
	return false
}

// worksIn is the shell probe's works_in: a process works in the folder or
// below it (for a copy in retired/, which has no project beside it).
func worksIn(cwds []string, d string) bool {
	for _, cwd := range cwds {
		if cwd == d || strings.Contains(cwd, d+"/") {
			return true
		}
	}
	return false
}

// rustcRunning is `pgrep -x rustc`: a compiler may be using any
// incremental session.
func rustcRunning() bool {
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if comm, ok := readText("/proc/" + e.Name() + "/comm"); ok && comm == "rustc" {
			return true
		}
	}
	return false
}

func isLink(path string) bool {
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFLNK
}

// isDirFollowed is test -d.
func isDirFollowed(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// isFileFollowed is test -f.
func isFileFollowed(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
