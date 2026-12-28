//go:build linux

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// inventoryFacts lists this Linux machine as inventory-probe.sh does and
// returns the same facts in the same order. It reads the same files and
// asks the same programs (dpkg-query, apt-mark, flatpak, snap, systemctl,
// docker, git and each runtime itself), but every part at once, two of its
// programs at a time (probeAtOnce), where the shell probe asks them one
// after another and spends most of its time waiting for each: the slow
// systemctl list-unit-files no longer waits for the runtimes' versions, the
// containers and the checkouts. WSL keeps the shell probe for now.
func inventoryFacts(limit time.Duration) ([]string, error) {
	if kernelIsWSL() {
		return nil, noGoProbe{"inventory", "WSL"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	facts := newInventoryScan(ctx).facts()
	if ctx.Err() != nil {
		// What had not answered by then is missing: not a whole answer.
		return nil, fmt.Errorf("the inventory probe stopped at its time limit (%s)", limit)
	}
	return facts, nil
}

// inventoryScan is one listing. The system files it reads are fields so a
// test can point them elsewhere.
type inventoryScan struct {
	ctx  context.Context
	home string
	// path is PATH as the probe found it; runPath is the one the shell
	// probe sets before the runtimes (HOME's bin folders, Homebrew and
	// /usr/local first), which the runtimes, programs and checkouts are
	// asked with. env and runEnv are the environments with each.
	path, runPath                       string
	env, runEnv                         []string
	osRelease, initialStatus, machineID string
	// docker is how docker is asked: docker, or through sudo -n where
	// docker needs root and sudo lets in without a password.
	docker func() []string
	// slots bounds how many of the probe's programs run at once.
	slots chan struct{}
}

func newInventoryScan(ctx context.Context) *inventoryScan {
	home, path := os.Getenv("HOME"), os.Getenv("PATH")
	env := probeEnv()
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		// The shell probe's ${XDG_RUNTIME_DIR:-/run/user/$(id -u)}, for
		// systemctl --user over SSH.
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Geteuid()))
	}
	runPath := home + "/.local/bin:" + home + "/.bun/bin:" + home + "/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin:" + path
	s := &inventoryScan{
		ctx: ctx, home: home, path: path, runPath: runPath,
		env: env, runEnv: append(append([]string{}, env...), "PATH="+runPath),
		osRelease: "/etc/os-release", initialStatus: "/var/log/installer/initial-status.gz", machineID: "/etc/machine-id",
	}
	s.slots = make(chan struct{}, probeAtOnce)
	s.docker = sync.OnceValue(func() []string {
		if _, _, ok := s.run(0, false, "docker", "ps"); !ok {
			if _, _, ok := s.run(0, false, "sudo", "-n", "true"); ok {
				return []string{"sudo", "-n", "docker"}
			}
		}
		return []string{"docker"}
	})
	return s
}

func (s *inventoryScan) facts() []string {
	return together(s.system, s.apps, s.services, s.containers, s.runtimes, s.programs, s.repos)
}

// run is what a program printed on stdout and stderr, whatever its exit,
// and whether it ended well, within timeout (0: the probe's own limit).
// later: it is asked as the shell probe asks after it set PATH, with
// runPath, where its name is looked up too.
func (s *inventoryScan) run(timeout time.Duration, later bool, argv ...string) (string, string, bool) {
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	ctx := s.ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	name, env := argv[0], s.env
	if later {
		env = s.runEnv
		if !strings.Contains(name, "/") {
			if name = lookPath(name, s.runPath); name == "" {
				return "", "", false
			}
		}
	}
	cmd := exec.CommandContext(ctx, name, argv[1:]...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = probeLimit, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err == nil
}

// probeAtOnce is how many of the probe's programs run at the same time.
// Two leave room for what runs beside the probe: with every part's programs
// at once, a read of another machine over SSH during `inventory compare` or
// `--fleet` took 0.3 to 0.5 s longer (the probe 1.2 s instead of 1.5 s);
// with two, as long as alone (measured on a four-core machine).
const probeAtOnce = 2

// system is the distribution by name and the packages the person
// installed, with the count of all.
func (s *inventoryScan) system() []string {
	var facts []string
	if raw, err := os.ReadFile(s.osRelease); err == nil {
		var names []string
		for _, line := range shellLines(string(raw)) {
			if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				names = append(names, name)
			}
		}
		facts = append(facts, "os="+strings.TrimRight(strings.ReplaceAll(strings.Join(names, "\n"), `"`, ""), "\n"))
	}
	switch {
	case lookPath("dpkg-query", s.path) != "":
		facts = append(facts, s.debianPackages()...)
	case lookPath("pacman", s.path) != "":
		all, _, _ := s.run(0, false, "pacman", "-Qq")
		explicit, _, _ := s.run(0, false, "pacman", "-Qe")
		facts = append(facts, "system=arch", "total="+strconv.Itoa(strings.Count(all, "\n")))
		for _, line := range shellLines(explicit) {
			f := awkFields(line)
			facts = append(facts, "packages="+awkField(f, 1)+"|"+awkField(f, 2))
		}
	}
	return facts
}

// debianPackages are apt-mark's manual packages less the installer's
// (initial-status.gz), each with every version dpkg has installed of it, in
// the order sort, comm and join give them.
func (s *inventoryScan) debianPackages() []string {
	var initial map[string]bool
	var dpkg, manual string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); initial = installerPackages(s.initialStatus) }()
	go func() {
		defer wg.Done()
		dpkg, _, _ = s.run(0, false, "dpkg-query", "-W", `-f=${db:Status-Abbrev} ${Package} ${Version}\n`)
	}()
	go func() { defer wg.Done(); manual, _, _ = s.run(0, false, "apt-mark", "showmanual") }()
	wg.Wait()
	var installed []string
	for _, line := range shellLines(dpkg) {
		if f := awkFields(line); awkField(f, 1) == "ii" {
			installed = append(installed, awkField(f, 2)+" "+awkField(f, 3))
		}
	}
	sort.Strings(installed)
	versions := map[string][]string{}
	for _, line := range installed {
		f := awkFields(line)
		versions[awkField(f, 1)] = append(versions[awkField(f, 1)], awkField(f, 2))
	}
	facts := []string{"system=debian", "total=" + strconv.Itoa(len(installed))}
	names := shellLines(manual)
	sort.Strings(names)
	for i, name := range names {
		if name == "" || i > 0 && name == names[i-1] || initial[name] {
			continue
		}
		for _, version := range versions[name] {
			facts = append(facts, "packages="+name+"|"+version)
		}
	}
	return facts
}

// installerPackages are the packages the installer put on the machine.
func installerPackages(path string) map[string]bool {
	names := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return names
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return names
	}
	r := bufio.NewReader(z)
	for {
		line, err := r.ReadString('\n')
		if name, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "Package: "); ok {
			names[name] = true
		}
		if err != nil {
			return names
		}
	}
}

// snapBase are the snaps that are part of snap itself, not apps.
var snapBase = regexp.MustCompilePOSIX(`^(core|core[0-9]+|snapd|bare|gtk-common-themes|gnome-[0-9-]+|mesa-.*)$`)

// apps are the Flatpak and Snap apps with their versions.
func (s *inventoryScan) apps() []string {
	flatpak := func() []string {
		if lookPath("flatpak", s.path) == "" {
			return nil
		}
		out, _, _ := s.run(0, false, "flatpak", "list", "--app", "--columns=application,version")
		var facts []string
		for _, line := range shellLines(out) {
			if line != "" {
				f := strings.Split(line, "\t")
				facts = append(facts, "apps=flatpak:"+awkField(f, 1)+"|"+awkField(f, 2))
			}
		}
		return facts
	}
	snap := func() []string {
		if lookPath("snap", s.path) == "" {
			return nil
		}
		out, _, _ := s.run(0, false, "snap", "list")
		var facts []string
		for i, line := range shellLines(out) {
			if f := awkFields(line); i > 0 && !snapBase.MatchString(awkField(f, 1)) {
				facts = append(facts, "apps=snap:"+awkField(f, 1)+"|"+awkField(f, 2))
			}
		}
		return facts
	}
	return together(flatpak, snap)
}

// services are the enabled system and user services and timers.
func (s *inventoryScan) services() []string {
	if lookPath("systemctl", s.path) == "" {
		return nil
	}
	enabled := func(kind string, scope ...string) func() []string {
		return func() []string {
			argv := append(append([]string{"systemctl"}, scope...), "list-unit-files", "--type=service,timer", "--state=enabled", "--no-legend")
			out, _, _ := s.run(0, false, argv...)
			var facts []string
			for _, line := range shellLines(out) {
				facts = append(facts, "services="+kind+":"+awkField(awkFields(line), 1)+"|")
			}
			return facts
		}
	}
	return together(enabled("system"), enabled("user", "--user"))
}

// containers are the Docker containers and their images.
func (s *inventoryScan) containers() []string {
	if lookPath("docker", s.path) == "" {
		return nil
	}
	out, _, _ := s.run(0, false, append(s.docker(), "ps", "-a", "--format", "{{.Names}}|{{.Image}}")...)
	var facts []string
	for _, line := range shellLines(out) {
		if i := strings.Index(line, "@sha256:"); i >= 0 {
			line = line[:i]
		}
		facts = append(facts, "containers="+line)
	}
	return facts
}

var (
	runtimeNames = []string{"node", "bun", "deno", "python3", "php", "go", "rustc", "java", "ruby", "dotnet"}
	// versionNumber is the shell probe's grep -oE: the first number with a
	// dot in it.
	versionNumber = regexp.MustCompilePOSIX(`[0-9]+\.[0-9]+(\.[0-9]+)*`)
	// electronVersion is an Electron version at the start of a line.
	electronVersion = regexp.MustCompilePOSIX(`^[0-9]+\.[0-9]+\.[0-9]+`)
	// playwrightRevision is a revision in Playwright's browsers.json.
	playwrightRevision = regexp.MustCompilePOSIX(`"[0-9]+"`)
	chromiumNames      = map[string]bool{"chrome": true, "chrome-headless-shell": true, "Google Chrome for Testing": true, "Chromium": true}
)

// containerRuntimes is what the shell probe runs in each running container.
const containerRuntimes = `for n in node bun deno php python3; do command -v "$n" >/dev/null 2>&1 || continue; printf "%s|%s\n" "$n" "$("$n" --version 2>&1 | head -n1)"; done; for f in /ms-playwright/*/*/chrome /ms-playwright/*/*/chrome-headless-shell; do [ -x "$f" ] && printf "chromium|%s\n" "$("$f" --version 2>&1 | head -n1)"; done; true`

// runtimeCopy is one runtime to ask for its version.
type runtimeCopy struct {
	name, path string
	// onPath: the one its name runs on PATH, shown by its name alone.
	onPath bool
}

// runtimes are every runtime copy, Chromium build and Electron app with its
// version, then the ones in running containers.
func (s *inventoryScan) runtimes() []string {
	return together(s.installedRuntimes, s.electronApps, s.inContainers)
}

// installedRuntimes are the shell probe's rt lines: what each name runs on
// PATH, every other copy in the usual folders and under ~/.local, and the
// Chromium builds tools downloaded, each copy once by where it leads.
func (s *inventoryScan) installedRuntimes() []string {
	var copies []runtimeCopy
	add := func(seen map[string]bool, name, path string, onPath bool) {
		if c, ok := s.runtimeCopy(seen, name, path, onPath); ok {
			copies = append(copies, c)
		}
	}
	seen := map[string]bool{}
	for _, name := range runtimeNames {
		if path := lookPath(name, s.runPath); path != "" {
			add(seen, name, path, true)
		}
	}
	h := globQuote(s.home)
	for _, pattern := range []string{h + "/.nvm/versions/node/*/bin", h + "/.local/share/mise/installs/*/*/bin", h + "/.bun/bin", h + "/.cargo/bin", "/usr/bin", "/usr/local/bin", "/usr/local/go/bin", "/opt/homebrew/bin"} {
		for _, dir := range shellGlob(pattern) {
			if !isDirFollowed(dir) {
				continue
			}
			for _, name := range runtimeNames {
				if fileExists(dir + "/" + name) {
					add(seen, name, dir+"/"+name, false)
				}
			}
		}
	}
	// The shell probe reads the copies below in a pipeline, whose shell
	// starts from the list of copies seen so far and drops what it adds.
	inPipeline := maps.Clone(seen)
	for _, path := range findExecutables(s.ctx, 10*time.Second, []string{s.home + "/.local/share", s.home + "/.local/opt"}, 5, func(path string, info os.FileInfo) bool {
		name := info.Name()
		return (name == "node" || name == "bun" || name == "php") && !strings.Contains(path, "/node_modules/") && !strings.Contains(path, "/mise/")
	}) {
		add(inPipeline, filepath.Base(path), path, false)
	}
	// Chromium builds that tools download for themselves (Playwright,
	// Puppeteer): a Playwright build none of the installs in ROOT/.links
	// lists no longer runs, so it is left out.
	for _, root := range []string{os.Getenv("PLAYWRIGHT_BROWSERS_PATH"), s.home + "/.cache/ms-playwright", s.home + "/Library/Caches/ms-playwright", s.home + "/.cache/puppeteer"} {
		if root == "" || !isDirFollowed(root) {
			continue
		}
		revisions, listed := playwrightRevisions(root)
		inPipeline := maps.Clone(seen)
		for _, path := range findExecutables(s.ctx, 10*time.Second, []string{root}, 6, func(_ string, info os.FileInfo) bool { return chromiumNames[info.Name()] }) {
			if listed {
				build, _, _ := strings.Cut(strings.TrimPrefix(path, root+"/"), "/")
				if i := strings.LastIndexByte(build, '-'); i >= 0 {
					build = build[i+1:]
				}
				if !strings.Contains(revisions, " "+build+" ") {
					continue
				}
			}
			add(inPipeline, "chromium", path, false)
		}
	}
	versions := parallelMap(copies, 4, s.runtimeVersion)
	var facts []string
	for i, c := range copies {
		switch {
		case versions[i] == "":
		case c.onPath:
			facts = append(facts, "runtimes="+c.name+"|"+versions[i])
		default:
			facts = append(facts, "runtimes="+c.name+" @"+s.tilde(strings.TrimSuffix(filepath.Dir(c.path), "/bin"))+"|"+versions[i])
		}
	}
	return facts
}

// runtimeCopy is the shell probe's rt: the copy at path by where it leads
// (a mise shim, mise or rustup stays itself, since its name picks what it
// runs), if it may run and was not seen yet.
func (s *inventoryScan) runtimeCopy(seen map[string]bool, name, path string, onPath bool) (runtimeCopy, bool) {
	resolved := readlinkF(path)
	if resolved == "" {
		return runtimeCopy{}, false
	}
	if !strings.Contains(resolved, "/mise/shims/") && !strings.HasSuffix(resolved, "/bin/mise") && !strings.HasSuffix(resolved, "/bin/rustup") {
		path = resolved
	}
	if !executable(path) || seen[name+":"+resolved] {
		return runtimeCopy{}, false
	}
	seen[name+":"+resolved] = true
	return runtimeCopy{name: name, path: path, onPath: onPath}, true
}

// runtimeVersion is the first number in what the copy says its version is
// (stdout, or stdout and stderr when stdout says nothing), within 5 seconds.
func (s *inventoryScan) runtimeVersion(c runtimeCopy) string {
	flag := "--version"
	switch c.name {
	case "java":
		flag = "-version"
	case "go":
		flag = "version"
	}
	stdout, stderr, _ := s.run(5*time.Second, true, c.path, flag)
	out := strings.TrimRight(stdout, "\n")
	if out == "" {
		out = stdout + stderr
	}
	return grepFirst(versionNumber, out)
}

// playwrightRevisions are the browser revisions the Playwright installs in
// ROOT/.links use, as the shell probe's " 1247 1248  ", and whether ROOT
// has that list at all.
func playwrightRevisions(root string) (string, bool) {
	if !isDirFollowed(root + "/.links") {
		return "", false
	}
	var revisions strings.Builder
	for _, link := range shellGlob(globQuote(root) + "/.links/*") {
		raw, err := os.ReadFile(link)
		if err != nil {
			continue
		}
		browsers, err := os.ReadFile(strings.TrimRight(string(raw), "\n") + "/browsers.json")
		if err != nil || bytes.IndexByte(browsers, 0) >= 0 {
			continue
		}
		for _, line := range shellLines(string(browsers)) {
			for _, quoted := range playwrightRevision.FindAllString(line, -1) {
				revisions.WriteString(strings.Trim(quoted, `"`) + " ")
			}
		}
	}
	return " " + revisions.String() + " ", true
}

// electronApps are the Electron apps, each with the Electron it carries:
// a folder with Chromium's V8 snapshot and an app bundle under resources/,
// its version from its `version` file or the Electron/X.Y.Z in its program;
// on a Mac from its framework's Info.plist. No app is started to ask.
func (s *inventoryScan) electronApps() []string {
	h := globQuote(s.home)
	seen := map[string]bool{}
	var apps []string
	for _, pattern := range []string{"/opt/*", "/opt/*/*", "/usr/lib/*", "/usr/share/*", h + "/.local/share/*", h + "/.local/opt/*", h + "/Applications/*", "/snap/*/current", "/snap/*/current/opt/*", "/snap/*/current/usr/lib/*", "/var/lib/flatpak/app/*/current/active/files/*", "/var/lib/flatpak/app/*/current/active/files/lib/*", h + "/.local/share/flatpak/app/*/current/active/files/*"} {
		for _, app := range shellGlob(pattern) {
			if !isFileFollowed(app+"/v8_context_snapshot.bin") && !isFileFollowed(app+"/snapshot_blob.bin") || !isFileFollowed(app+"/resources/app.asar") && !isFileFollowed(app+"/resources/app/package.json") {
				continue
			}
			if key := readlinkF(app); !seen[key] {
				seen[key] = true
				apps = append(apps, app)
			}
		}
	}
	versions := parallelMap(apps, 2, s.electronAppVersion)
	var facts []string
	for i, app := range apps {
		if versions[i] != "" {
			facts = append(facts, "runtimes=electron @"+s.tilde(app)+"|"+versions[i])
		}
	}
	for _, app := range append(shellGlob("/Applications/*.app"), shellGlob(h+"/Applications/*.app")...) {
		plist := app + "/Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"
		if !isFileFollowed(plist) {
			continue
		}
		out, _, _ := s.run(0, true, "plutil", "-extract", "CFBundleVersion", "raw", plist)
		if v := grepFirst(electronVersion, out); v != "" {
			facts = append(facts, "runtimes=electron @"+s.tilde(app)+"|"+v)
		}
	}
	return facts
}

// electronAppVersion is the Electron an app folder carries: the start of
// its `version` file, else the first Electron/X.Y.Z in one of its programs
// over 40 MiB.
func (s *inventoryScan) electronAppVersion(app string) string {
	if f, err := os.Open(app + "/version"); err == nil {
		head := make([]byte, 32)
		n, _ := io.ReadFull(f, head)
		f.Close()
		if v := grepFirst(electronVersion, string(head[:n])); v != "" {
			return v
		}
	}
	// find does not go into a folder it was given as a link.
	if info, err := os.Lstat(app); err != nil || !info.IsDir() {
		return ""
	}
	for _, program := range findExecutables(s.ctx, 0, []string{app}, 1, func(_ string, info os.FileInfo) bool { return info.Size() > 40<<20 }) {
		if v := electronIn(s.ctx, program); v != "" {
			return v
		}
	}
	return ""
}

// electronIn is the version in the first Electron/X.Y.Z in a program, as
// grep -a -o -m1 finds it, read in chunks within 15 seconds; "" when there
// is none.
func electronIn(ctx context.Context, path string) string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	marker := []byte("Electron/")
	chunk := make([]byte, 4<<20)
	var buf []byte
	for ctx.Err() == nil {
		n, err := f.Read(chunk)
		buf = append(buf, chunk[:n]...)
		end := err != nil
		for {
			i := bytes.Index(buf, marker)
			if i < 0 {
				// Keep what could be the start of a marker.
				buf = buf[max(0, len(buf)-len(marker)+1):]
				break
			}
			v, done := versionAt(buf[i+len(marker):], end)
			if !done {
				buf = buf[i:]
				break
			}
			if v != "" {
				return v
			}
			buf = buf[i+1:]
		}
		if end {
			return ""
		}
	}
	return ""
}

// versionAt reads X.Y.Z at the start of b, its numbers as long as they
// go; done is false when b ends before that is certain and more follows.
func versionAt(b []byte, end bool) (version string, done bool) {
	i := 0
	for part := range 3 {
		start := i
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
		if i == len(b) && !end {
			return "", false
		}
		if i == start {
			return "", true
		}
		if part == 2 {
			break
		}
		if i == len(b) || b[i] != '.' {
			return "", true
		}
		i++
	}
	return string(b[:i]), true
}

// inContainers are the runtimes and Playwright builds in each running
// container, asked with the shell probe's own script, 5 seconds each.
func (s *inventoryScan) inContainers() []string {
	if lookPath("docker", s.path) == "" {
		return nil
	}
	docker := s.docker()
	out, _, _ := s.run(0, true, append(docker, "ps", "--format", "{{.Names}}")...)
	names := strings.FieldsFunc(out, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
	answers := parallelMap(names, 4, func(name string) string {
		out, _, _ := s.run(5*time.Second, true, append(docker, "exec", name, "sh", "-c", containerRuntimes)...)
		return out
	})
	var facts []string
	for i, name := range names {
		lines := strings.Split(answers[i], "\n")
		// read takes whole lines only.
		for _, line := range lines[:len(lines)-1] {
			runtime, said, _ := strings.Cut(line, "|")
			if v := grepFirst(versionNumber, said); v != "" {
				facts = append(facts, "runtimes="+runtime+" @container:"+name+"|"+v)
			}
		}
	}
	return facts
}

// programs are the programs in ~/.local/bin with the commit a LinuxMice
// tool was built from, then the ones put in /usr/local after the machine
// was made (newer than /etc/machine-id, as describe counts them).
func (s *inventoryScan) programs() []string {
	var facts []string
	for _, path := range shellGlob(globQuote(s.home) + "/.local/bin/*") {
		name := filepath.Base(path)
		if !isFileFollowed(path) || !executable(path) || setAside(name) {
			continue
		}
		commit, _ := os.ReadFile(s.home + "/.local/state/linuxmice/tools/" + name + ".commit")
		facts = append(facts, "programs="+name+"|"+cutColumns(string(commit), 10))
	}
	// mise's shims: the programs mise installed, which a shell that
	// activates mise finds; a name ~/.local/bin has is counted once.
	mise := os.Getenv("MISE_DATA_DIR")
	if mise == "" {
		mise = s.home + "/.local/share/mise"
	}
	for _, path := range shellGlob(globQuote(mise) + "/shims/*") {
		name := filepath.Base(path)
		if !isFileFollowed(path) || !executable(path) {
			continue
		}
		if _, err := os.Stat(s.home + "/.local/bin/" + name); err == nil {
			continue
		}
		facts = append(facts, "programs="+name+"|")
	}
	first := modified(s.machineID)
	for _, path := range append(shellGlob("/usr/local/bin/*"), shellGlob("/usr/local/sbin/*")...) {
		if !isFileFollowed(path) && !isLink(path) || strings.Contains(path, ".bak") || strings.Contains(path, ".pre-") || strings.HasSuffix(path, ".orig") || strings.HasSuffix(path, "~") {
			continue
		}
		if modified(path) >= first {
			facts = append(facts, "programs="+path+"|")
		}
	}
	// Every other program a login shell finds by name (onPathFolders), by
	// name only.
	for _, folder := range onPathFolders(s.home) {
		for _, path := range shellGlob(globQuote(folder) + "/*") {
			if isFileFollowed(path) && executable(path) {
				facts = append(facts, "onpath="+filepath.Base(path))
			}
		}
	}
	return facts
}

// onPathFolders are the folders a login shell's PATH holds beyond
// ~/.local/bin and mise's shims, which the programs list: cargo's, Go's,
// Bun's and Deno's in the home, /usr/local, the system packages', Homebrew
// and snap. inventory-probe.sh reads the same.
func onPathFolders(home string) []string {
	return []string{home + "/bin", home + "/.cargo/bin", home + "/go/bin", home + "/.bun/bin", home + "/.deno/bin", "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/opt/homebrew/bin", "/snap/bin"}
}

// setAside: a program in ~/.local/bin that is a kept copy, not one in use.
func setAside(name string) bool {
	for _, part := range []string{".bak", ".stale", ".pre-", ".previous"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	for _, end := range []string{".linuxmice", ".new", ".old", ".orig"} {
		if strings.HasSuffix(name, end) {
			return true
		}
	}
	return name == "__pycache__"
}

// repos are the checkouts in the checkouts' folder (paths.go) and the
// commit each is on;
// none where the device's data stays on it (ADR 0120: the caller says so).
func (s *inventoryScan) repos() []string {
	if probeWithholds() {
		return nil
	}
	var dirs []string
	for _, path := range shellGlob(globQuote(checkoutsFolder(s.home)) + "/*") {
		if isDirFollowed(path) {
			dirs = append(dirs, path+"/")
		}
	}
	// sh sorts them with their trailing slash.
	sort.Strings(dirs)
	var checkouts []string
	for _, dir := range dirs {
		if fileExists(dir + ".git") {
			checkouts = append(checkouts, dir)
		}
	}
	heads := parallelMap(checkouts, 4, func(dir string) string {
		out, _, _ := s.run(0, true, "git", "-C", dir, "rev-parse", "HEAD")
		return cutColumns(out, 10)
	})
	var facts []string
	for i, dir := range checkouts {
		facts = append(facts, "repos="+filepath.Base(dir)+"|"+heads[i])
	}
	return facts
}

// tilde writes a path under HOME as ~/..., as the shell probe does.
func (s *inventoryScan) tilde(path string) string {
	if rest, ok := strings.CutPrefix(path, s.home); ok {
		return "~" + rest
	}
	return path
}

// lookPath is where sh's `command -v NAME` finds a program on path: the
// first regular file there this user may run, "" when there is none.
func lookPath(name, path string) string {
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		if candidate := dir + "/" + name; isFileFollowed(candidate) && executable(candidate) {
			return candidate
		}
	}
	return ""
}

// shellGlob expands a pattern as sh does: the matches in byte order, no
// name starting with a dot unless the pattern says so, and the pattern
// itself when nothing matches.
func shellGlob(pattern string) []string {
	matches, _ := filepath.Glob(pattern)
	words := strings.Split(pattern, "/")
	var kept []string
	for _, match := range matches {
		hidden := false
		for i, part := range strings.Split(match, "/") {
			if i < len(words) && strings.ContainsAny(words[i], "*?[") && !strings.HasPrefix(words[i], ".") && strings.HasPrefix(part, ".") {
				hidden = true
			}
		}
		if !hidden {
			kept = append(kept, match)
		}
	}
	if len(kept) == 0 {
		return []string{pattern}
	}
	sort.Strings(kept)
	return kept
}

// globQuote makes text match only itself in a pattern (a quoted "$HOME").
func globQuote(text string) string {
	var b strings.Builder
	for _, r := range text {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// readlinkF is `readlink -f PATH`: where it leads, every link followed;
// "" when that cannot be told.
func readlinkF(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return ""
	}
	return resolved
}

// findExecutables is `find ROOT... -maxdepth DEPTH -type f -perm -u+x` with
// keep's tests, in find's order (each folder's entries as the folder lists
// them, a folder's contents right after it), never following a link,
// within timeout (0: the probe's own limit), as far as it got by then.
func findExecutables(ctx context.Context, timeout time.Duration, roots []string, depth int, keep func(path string, info os.FileInfo) bool) []string {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var found []string
	test := func(path string, info os.FileInfo) {
		if info.Mode().IsRegular() && info.Mode().Perm()&0o100 != 0 && keep(path, info) {
			found = append(found, path)
		}
	}
	var walk func(dir string, level int)
	walk = func(dir string, level int) {
		f, err := os.Open(dir)
		if err != nil {
			return
		}
		entries, _ := f.ReadDir(-1)
		f.Close()
		prefix := strings.TrimSuffix(dir, "/") + "/"
		for _, e := range entries {
			if ctx.Err() != nil {
				return
			}
			path := prefix + e.Name()
			switch {
			case e.Type().IsRegular():
				if info, err := e.Info(); err == nil {
					test(path, info)
				}
			case e.IsDir() && level < depth:
				walk(path, level+1)
			}
		}
	}
	for _, root := range roots {
		info, err := os.Lstat(root)
		switch {
		case err != nil:
		case info.IsDir():
			walk(root, 1)
		default:
			test(root, info)
		}
	}
	return found
}

// grepFirst is `grep -oE RE | head -n1` on text: the first match, line by
// line; "" in binary text (a NUL byte), whose matches grep does not print.
func grepFirst(re *regexp.Regexp, text string) string {
	if strings.IndexByte(text, 0) >= 0 {
		return ""
	}
	for _, line := range shellLines(text) {
		if match := re.FindString(line); match != "" {
			return match
		}
	}
	return ""
}

// cutColumns is `cut -c1-N` as $(...) gives it: each line's first N bytes,
// without the newlines at the end.
func cutColumns(text string, n int) string {
	lines := shellLines(text)
	for i, line := range lines {
		if len(line) > n {
			lines[i] = line[:n]
		}
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// modified is a file's own modification time (stat -c %Y, a link's own),
// 0 when it cannot be read.
func modified(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return info.ModTime().Unix()
}

// executable is test -x: this user may run it (or enter it).
func executable(path string) bool { return syscall.Access(path, 1) == nil }

// fileExists is test -e: it is there, through links.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
