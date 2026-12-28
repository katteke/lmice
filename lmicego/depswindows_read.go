package main

// `lmice.exe probe deps`: deps-probe.ps1's read done by lmice.exe itself on
// a Windows PC, in Go, so the read costs no PowerShell (about 9.6 s of its
// CPU on a PC for each deps run). The same lines in the same order of
// sources, read from the same places with the same limits: npm's global
// folders walked to depth 24 for package.json, bun's and pnpm's lockfiles,
// the pipx and uv tool environments, pip install --user, cargo install, the
// Go programs (by `go version -m`, when go is here) and the .NET runtimes.
// A folder it cannot read is skipped silently, as the script's
// SilentlyContinue does, and a hidden item is left out where the script's
// wildcard or walk leaves it out (Get-ChildItem and Get-Item without
// -Force). Within one source the packages are sorted by byte, where the
// script's Sort-Object sorts by the culture's rules: parseDeps reads them
// in any order. Its first line, probe=go, says lmice.exe answered.
//
// The answer is written whole at the end, so a run that fails part way
// prints nothing and the PowerShell fallback's answer stands alone
// (exeFirstCommand). Nothing is read from stdin: that holds the
// fallback's script.

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	depsNodePackage  = regexp.MustCompile(`(?i)[\\/]node_modules[\\/]((@[^\\/]+[\\/])?[^\\/@.][^\\/]*)[\\/]package\.json$`)
	depsNodeVersion  = regexp.MustCompile(`^\s*"version"\s*:\s*"([^"]+)"`)
	depsBunPackage   = regexp.MustCompile(`^    "[^"]+": \["(@?[^@"]+)@([0-9][^"]*)"`)
	depsCargoCrate   = regexp.MustCompile(`^"(\S+) (\S+) \(registry\+`)
	depsGoProgram    = regexp.MustCompile(`(?i)^(\S.*): go([0-9]\S*)`)
	depsGoModule     = regexp.MustCompile(`(?i)^\s+(dep|=>)\s+(\S+)\s+(v\S+)`)
	depsGoAside      = regexp.MustCompile(`(?i)\.(bak|old|new)`)
	depsWalkMaxDepth = 24
)

// depsWindowsFacts is deps-probe.ps1's answer, read in Go.
func depsWindowsFacts() []string {
	home := psHome()
	appdata, local := os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
	out := []string{"probe=go", "user=" + os.Getenv("USERNAME"), "home=" + home}
	var path []string
	if home != "" {
		path = []string{filepath.Join(home, ".cargo", "bin"), filepath.Join(home, "go", "bin"), filepath.Join(home, ".local", "bin"), filepath.Join(home, ".bun", "bin")}
	}
	path = append(path, filepath.SplitList(os.Getenv("PATH"))...)
	tools := map[string]string{}
	for _, t := range []string{"npm", "bun", "pnpm", "uv", "pipx", "cargo", "go", "pip"} {
		if p := depsTool(path, t); p != "" {
			tools[t] = p
			out = append(out, "tool="+t)
		}
	}

	// Settings, by key only.
	said := func(file, tool, key, pattern string) {
		re := regexp.MustCompile(pattern)
		for _, line := range depsLines(file) {
			if m := re.FindStringSubmatch(line); m != nil {
				out = append(out, "setting="+tool+"|"+key+"|"+m[1])
			}
		}
	}
	if home != "" {
		said(filepath.Join(home, ".npmrc"), "npm", "ignore-scripts", `^\s*ignore-scripts\s*=\s*([^\s;#|]*)`)
		said(filepath.Join(home, ".npmrc"), "npm", "min-release-age", `^\s*min-release-age\s*=\s*([^\s;#|]*)`)
	}
	pc := ""
	if local != "" {
		pc = filepath.Join(local, "pnpm", "config")
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		pc = filepath.Join(x, "pnpm")
	}
	if pc != "" {
		said(filepath.Join(pc, "config.yaml"), "pnpm", "minimumReleaseAge", `^minimumReleaseAge:\s*([0-9]*)`)
		said(filepath.Join(pc, "rc"), "pnpm", "minimumReleaseAge", `^\s*minimum-release-age\s*=\s*([0-9]*)`)
	}
	if home != "" {
		said(filepath.Join(home, ".bunfig.toml"), "bun", "minimumReleaseAge", `^\s*minimumReleaseAge\s*=\s*([0-9]*)`)
	}
	if appdata != "" {
		said(filepath.Join(appdata, "uv", "uv.toml"), "uv", "exclude-newer", `^\s*exclude-newer\s*=\s*"([^"|]*)"`)
	}

	// npm: npm's own global folder, Node's (npm itself), nvm's versions (not
	// the link to the one in use) and mise's.
	var roots []string
	if npm := tools["npm"]; npm != "" {
		roots = append(roots, strings.Join(depsRun(npm, "root", "-g"), " "))
	}
	if appdata != "" {
		roots = append(roots, filepath.Join(appdata, "npm", "node_modules"))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		roots = append(roots, filepath.Join(pf, "nodejs", "node_modules"))
	}
	if local != "" {
		roots = append(roots, depsGlob(local, "mise", "installs", "node", "*", "node_modules")...)
	}
	if nvm := os.Getenv("NVM_HOME"); nvm != "" {
		roots = append(roots, depsGlob(nvm, "v*", "node_modules")...)
	}
	seen := map[string]bool{}
	symlink := strings.ToLower(os.Getenv("NVM_SYMLINK"))
	for _, r := range roots {
		if !depsIsDir(r) {
			continue
		}
		if symlink != "" && strings.HasPrefix(strings.ToLower(r), symlink+`\`) {
			continue
		}
		key := strings.ToLower(strings.TrimRight(r, `\`))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, "source=npm-global|"+r)
		out = append(out, depsNodeModules(r)...)
	}
	if home != "" {
		dir := filepath.Join(home, ".bun", "install", "global")
		if f := filepath.Join(dir, "bun.lock"); depsExists(f) {
			out = append(out, "source=bun-global|"+dir)
			out = append(out, depsMatches(f, depsBunPackage)...)
		}
	}
	ph := ""
	if local != "" {
		ph = filepath.Join(local, "pnpm")
	}
	if p := os.Getenv("PNPM_HOME"); p != "" {
		ph = p
	}
	if ph != "" {
		for _, f := range append(depsGlob(ph, "global", "*", "pnpm-lock.yaml"), depsGlob(ph, "global", "*", "*", "pnpm-lock.yaml")...) {
			out = append(out, "source=pnpm-global|"+filepath.Dir(f))
			out = append(out, depsPnpmLock(f)...)
		}
	}

	// Python: each pipx and uv tool environment, and pip install --user.
	var homes []string
	for _, h := range []string{os.Getenv("PIPX_HOME"), depsJoin(local, "pipx", "pipx"), depsJoin(home, "pipx"), depsJoin(home, ".local", "pipx")} {
		if h != "" && !slices.Contains(homes, h) {
			homes = append(homes, h)
		}
	}
	for _, h := range homes {
		for _, v := range depsGlob(h, "venvs", "*") {
			if depsIsDir(v) {
				out = append(out, "source=pipx|"+v)
				out = append(out, depsDist(filepath.Join(v, "Lib", "site-packages"))...)
			}
		}
	}
	tools2 := depsJoin(appdata, "uv", "data", "tools")
	if t := os.Getenv("UV_TOOL_DIR"); t != "" {
		tools2 = t
	}
	if tools2 != "" {
		for _, v := range depsGlob(tools2, "*") {
			if depsIsDir(v) {
				out = append(out, "source=uv-tool|"+v)
				out = append(out, depsDist(filepath.Join(v, "Lib", "site-packages"))...)
			}
		}
	}
	if appdata != "" {
		for _, s := range depsGlob(appdata, "Python", "Python3*", "site-packages") {
			out = append(out, "source=pip-user|"+s)
			out = append(out, depsDist(s)...)
		}
	}

	// cargo install: the crates installed from crates.io.
	if home != "" {
		if f := filepath.Join(home, ".cargo", ".crates.toml"); depsExists(f) {
			out = append(out, "source=cargo-install|"+f)
			out = append(out, depsMatches(f, depsCargoCrate)...)
		}
	}

	// Go programs: the modules each was built with, and its Go as the
	// stdlib, from the program itself.
	var exes []string
	var globs [][]string
	if home != "" {
		globs = append(globs, []string{home, "go", "bin", "*.exe"}, []string{home, ".local", "bin", "*.exe"})
	}
	if local != "" {
		globs = append(globs, []string{local, "lmice", "*.exe"})
	}
	for _, g := range globs {
		for _, e := range depsGlob(g[0], g[1:]...) {
			if !depsGoAside.MatchString(filepath.Base(e)) {
				exes = append(exes, e)
			}
		}
	}
	if gobin := tools["go"]; gobin != "" && len(exes) > 0 {
		for _, line := range depsRun(gobin, append([]string{"version", "-m"}, exes...)...) {
			if m := depsGoProgram.FindStringSubmatch(line); m != nil {
				out = append(out, "source=go-binary|"+m[1], "p=stdlib|"+m[2])
				continue
			}
			if m := depsGoModule.FindStringSubmatch(line); m != nil {
				out = append(out, "p="+m[2]+"|"+m[3])
			}
		}
	} else if len(exes) > 0 {
		out = append(out, "unread=the Go programs' modules (no go here to read them with)")
	}

	// .NET runtimes, by their shared\NAME\VERSION folders; nothing is started.
	arch := "x64"
	switch strings.ToUpper(os.Getenv("PROCESSOR_ARCHITECTURE")) {
	case "ARM64":
		arch = "arm64"
	case "X86":
		arch = "x86"
	}
	if depsNativeARM64() {
		arch = "arm64"
	}
	for _, d := range [][2]string{{depsJoin(os.Getenv("ProgramFiles"), "dotnet"), arch}, {depsJoin(os.Getenv("ProgramFiles(x86)"), "dotnet"), "x86"}, {depsJoin(home, ".dotnet"), arch}} {
		if d[0] == "" {
			continue
		}
		var lines []string
		for _, v := range depsGlob(d[0], "shared", "Microsoft.*.App", "*") {
			name := filepath.Base(v)
			if depsIsDir(v) && name[0] >= '0' && name[0] <= '9' {
				lines = append(lines, "p="+filepath.Base(filepath.Dir(v))+".Runtime.win-"+d[1]+"|"+name)
			}
		}
		if len(lines) == 0 {
			continue
		}
		out = append(out, "source=dotnet-runtime|"+filepath.Join(d[0], "shared"))
		out = append(out, sortedUnique(lines)...)
	}
	return append(out, "unread=projects' lockfiles (on a Windows PC only what is installed for the account and the .NET runtimes are read)", "done=ok")
}

// psHome is PowerShell's $HOME: HOMEDRIVE and HOMEPATH on Windows (a
// company's home on a network drive included), else the user's profile;
// HOME elsewhere.
func psHome() string {
	if runtime.GOOS == "windows" && os.Getenv("HOMEDRIVE") != "" && os.Getenv("HOMEPATH") != "" {
		return os.Getenv("HOMEDRIVE") + os.Getenv("HOMEPATH")
	}
	home, _ := os.UserHomeDir()
	return home
}

// depsJoin joins a path below base, or "" when base is not set (the script
// would read below the drive's root then).
func depsJoin(base string, elem ...string) string {
	if base == "" {
		return ""
	}
	return filepath.Join(append([]string{base}, elem...)...)
}

// depsTool is where Get-Command -CommandType Application finds a program
// on path: on Windows the first name with an extension PATHEXT lists.
func depsTool(path []string, name string) string {
	exts := []string{""}
	if runtime.GOOS == "windows" {
		exts = filepath.SplitList(strings.ToLower(os.Getenv("PATHEXT")))
		if len(exts) == 0 {
			exts = []string{".com", ".exe", ".bat", ".cmd"}
		}
	}
	for _, dir := range path {
		if dir == "" {
			continue
		}
		for _, ext := range exts {
			p := filepath.Join(dir, name+ext)
			info, err := os.Stat(p)
			if err != nil || info.IsDir() {
				continue
			}
			if runtime.GOOS == "windows" || info.Mode()&0o111 != 0 {
				return p
			}
		}
	}
	return ""
}

// depsRun runs a program found by depsTool and returns its output's lines;
// its errors, stdin and a failure are left out, as `& $tool ... 2>$null`.
func depsRun(program string, args ...string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.WaitDelay = 2 * time.Second
	raw, _ := cmd.Output()
	text := strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// depsLines is a file's lines as Select-String and Get-Content read them
// (a UTF-8 byte order mark dropped); nothing for a file that cannot be read.
func depsLines(file string) []string {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	text := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n")
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// depsMatches: p=NAME|VERSION for each line of the file the pattern's two
// groups match, sorted and once each.
func depsMatches(file string, re *regexp.Regexp) []string {
	var lines []string
	for _, line := range depsLines(file) {
		if m := re.FindStringSubmatch(line); m != nil {
			lines = append(lines, "p="+m[1]+"|"+m[2])
		}
	}
	return sortedUnique(lines)
}

// depsNodeModules: a Node global node_modules, each package's folder its
// name and the first "version" line of its package.json its version.
// Package files at most depsWalkMaxDepth folders below the root, as
// Get-ChildItem -Recurse -Depth 24; a junction or link is not followed.
func depsNodeModules(root string) []string {
	var lines []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			// A folder it cannot read: skipped, the walk goes on.
			return nil
		}
		if depsHidden(p, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		depth := strings.Count(rel, string(filepath.Separator))
		if d.IsDir() {
			if depth >= depsWalkMaxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(d.Name(), "package.json") {
			return nil
		}
		m := depsNodePackage.FindStringSubmatch(p)
		if m == nil {
			return nil
		}
		for _, line := range depsLines(p) {
			if v := depsNodeVersion.FindStringSubmatch(line); v != nil {
				lines = append(lines, "p="+strings.ReplaceAll(m[1], `\`, "/")+"|"+v[1])
				break
			}
		}
		return nil
	})
	return sortedUnique(lines)
}

// depsPnpmLock: pnpm-lock.yaml 6 and 9, keys under packages: like
// /NAME@VERSION or 'NAME@VERSION(peer)'.
func depsPnpmLock(file string) []string {
	var lines []string
	in := false
	unquote := strings.NewReplacer(`"`, "", "'", "")
	for _, line := range depsLines(file) {
		if strings.HasPrefix(line, "packages:") {
			in = true
			continue
		}
		if line != "" && (line[0] >= 'a' && line[0] <= 'z' || line[0] >= 'A' && line[0] <= 'Z') {
			in = false
		}
		if !in || len(line) < 3 || !strings.HasPrefix(line, "  ") || line[2] == ' ' {
			continue
		}
		k := strings.TrimSuffix(unquote.Replace(line[2:]), ":")
		k = strings.TrimPrefix(k, "/")
		if i := strings.Index(k, "("); i >= 0 {
			k = k[:i]
		}
		if i := strings.LastIndex(k, "@"); i > 0 && i+1 < len(k) && k[i+1] >= '0' && k[i+1] <= '9' {
			lines = append(lines, "p="+k[:i]+"|"+k[i+1:])
		}
	}
	return sortedUnique(lines)
}

// depsDist: Python's NAME-VERSION.dist-info folders in a site-packages.
func depsDist(site string) []string {
	entries, _ := os.ReadDir(site)
	var lines []string
	for _, e := range entries {
		name := e.Name()
		if len(name) <= len(".dist-info") || !strings.EqualFold(name[len(name)-len(".dist-info"):], ".dist-info") || depsHidden(filepath.Join(site, name), e) || !depsIsDir(filepath.Join(site, name)) {
			continue
		}
		b := name[:len(name)-len(".dist-info")]
		if i := strings.Index(b, "-"); i > 0 {
			lines = append(lines, "p="+b[:i]+"|"+b[i+1:])
		}
	}
	return sortedUnique(lines)
}

// depsGlob is Get-Item -Path BASE\SEG\...: each segment with * or ? matched
// against a folder's names (without case on Windows), hidden ones left
// out as Get-Item leaves them out; what exists, in name order.
func depsGlob(base string, segs ...string) []string {
	paths := []string{base}
	for _, seg := range segs {
		if !strings.ContainsAny(seg, "*?") {
			for i := range paths {
				paths[i] = filepath.Join(paths[i], seg)
			}
			continue
		}
		pattern := seg
		if runtime.GOOS == "windows" {
			pattern = strings.ToLower(seg)
		}
		var next []string
		for _, p := range paths {
			entries, _ := os.ReadDir(p)
			for _, e := range entries {
				name := e.Name()
				if runtime.GOOS == "windows" {
					name = strings.ToLower(name)
				}
				if ok, _ := filepath.Match(pattern, name); ok && !depsHidden(filepath.Join(p, e.Name()), e) {
					next = append(next, filepath.Join(p, e.Name()))
				}
			}
		}
		paths = next
	}
	var found []string
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			found = append(found, p)
		}
	}
	return found
}

func depsExists(p string) bool {
	_, err := os.Stat(p)
	return p != "" && err == nil
}

func depsIsDir(p string) bool {
	info, err := os.Stat(p)
	return p != "" && err == nil && info.IsDir()
}

// sortedUnique sorts lines by byte and keeps each once.
func sortedUnique(lines []string) []string {
	sort.Strings(lines)
	var out []string
	for i, l := range lines {
		if i == 0 || l != lines[i-1] {
			out = append(out, l)
		}
	}
	return out
}
