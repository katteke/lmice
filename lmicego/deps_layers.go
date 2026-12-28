package main

// The layers `lmice deps` reads beside the projects and global installs
// (deps-probe.sh): the system's own packages (dpkg's or apk's database,
// matched against the advisories of the distribution release they come
// from) and every running container, read from outside with docker cp:
// its system's packages, the Go programs and .NET runtimes its processes
// run, and the runtimes its image declares. What could not be read is
// said per machine and per container, and a layer that could not be read
// on a machine that answered is a finding of its own (`unread`), so a
// blind spot never reads as clean. A machine offline or held is not read
// and not judged (status offline); it is read at the first run after it is
// back.

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
)

// DepsOS is a system's release and how its packages were matched.
type DepsOS struct {
	Name string `json:"name"`
	// Ecosystem: OSV's for its release (Ubuntu:24.04:LTS for Linux Mint
	// 22), empty when none lmice reads is, with why in Unread.
	Ecosystem string `json:"ecosystem,omitempty"`
	Packages  int    `json:"packages"`
	Unread    string `json:"unread,omitempty"`
	// Kernel: the kernel's packages (NAME VERSION), left to lmice cve,
	// which judges the kernel that runs (kernelPackages).
	Kernel []string `json:"kernel,omitempty"`
}

// DepsRuntime is a container runtime on a machine: how many containers
// run, or why this account may not ask it.
type DepsRuntime struct {
	Name    string `json:"name"`
	Running int    `json:"running"`
	Error   string `json:"error,omitempty"`
}

// DepsContainer is what was read of one running container, and what not.
type DepsContainer struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	Runtime  string   `json:"runtime"`
	OS       *DepsOS  `json:"os,omitempty"`
	Packages int      `json:"packages"`
	Read     []string `json:"read"`
	Unread   []string `json:"unread,omitempty"`
	blind    []string
	programs [][2]string
}

// bitnamiName is Bitnami's name (OSV's ecosystem for runtimes) for a
// runtime as a .NET program's runtimeconfig.json or an image's
// environment names it.
var bitnamiName = map[string]string{
	"Microsoft.NETCore.App": "dotnet", "Microsoft.AspNetCore.App": "aspnet-core",
	"DOTNET_VERSION": "dotnet", "ASPNET_VERSION": "aspnet-core",
	"NODE_VERSION": "node", "PYTHON_VERSION": "python", "RUBY_VERSION": "ruby", "PHP_VERSION": "php",
}

var (
	releaseNumber = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	ubuntuRelease = regexp.MustCompile(`^([0-9]{2})\.(04|10)$`)
	alpineRelease = regexp.MustCompile(`^([0-9]+)\.([0-9]+)`)
)

// osFromLine reads the probe's os= line: ID, VERSION_ID, ID_LIKE,
// UBUNTU_CODENAME, DEBIAN_CODENAME, PRETTY_NAME, and the release a
// derivative is built on.
func osFromLine(f []string) *DepsOS {
	get := func(i int) string {
		if i < len(f) {
			return strings.TrimSpace(f[i])
		}
		return ""
	}
	o := &DepsOS{Name: cmp.Or(get(5), get(0))}
	o.Ecosystem, o.Unread = osEcosystem(get(0), get(1), get(2), get(3), get(4), get(6))
	if o.Name == "" {
		o.Name = "an unnamed system"
	}
	return o
}

// osEcosystem is the OSV ecosystem a system's packages are matched against
// (Debian:13, Ubuntu:24.04:LTS, Alpine:v3.23), or why there is none. A
// derivative counts as the release it is built on (Linux Mint as its
// Ubuntu, LMDE as its Debian). Release numbers are taken only as digits
// and dots: they name a file and an address.
func osEcosystem(id, version, like, ubuntu, debian, base string) (string, string) {
	likes := " " + like + " "
	switch {
	case id == "debian" && releaseNumber.MatchString(version):
		major, _, _ := strings.Cut(version, ".")
		return "Debian:" + major, ""
	case id == "ubuntu" && ubuntuRelease.MatchString(version):
		return ubuntuEcosystem(version), ""
	case id == "alpine" && alpineRelease.MatchString(version):
		m := alpineRelease.FindStringSubmatch(version)
		return "Alpine:v" + m[1] + "." + m[2], ""
	case id != "ubuntu" && strings.Contains(likes, " ubuntu ") && ubuntu != "":
		if !ubuntuRelease.MatchString(base) {
			return "", fmt.Sprintf("the Ubuntu release it is built on (%s) is not named in its /usr/share/distro-info/ubuntu.csv", ubuntu)
		}
		return ubuntuEcosystem(base), ""
	case id != "debian" && strings.Contains(likes, " debian ") && debian != "":
		if !releaseNumber.MatchString(base) {
			return "", fmt.Sprintf("the Debian release it is built on (%s) is not named in its /usr/share/distro-info/debian.csv", debian)
		}
		return "Debian:" + base, ""
	case id == "debian":
		return "", "Debian testing or unstable: OSV keeps Debian's advisories per stable release"
	case archFamily(map[string]string{"ID": id, "ID_LIKE": like}):
		return "", "Arch's own packages: OSV keeps no advisory list for Arch, and Arch's security tracker is not kept up to date (lmice cve judges the kernel and named packages from the CVE record itself)"
	}
	return "", fmt.Sprintf("no advisory list lmice reads is for %s (it reads Debian's, Ubuntu's and Alpine's releases and those built on them)", cmp.Or(id, "this system"))
}

// ubuntuEcosystem: 24.04 is Ubuntu:24.04:LTS (an even year's April
// release), 25.10 Ubuntu:25.10.
func ubuntuEcosystem(version string) string {
	m := ubuntuRelease.FindStringSubmatch(version)
	if m != nil && m[2] == "04" && (m[1][1]-'0')%2 == 0 {
		return "Ubuntu:" + version + ":LTS"
	}
	return "Ubuntu:" + version
}

// goBuildInfo reads what `go version -m` lists from the bytes of a Go
// program that start at its "\xff Go buildinf:" mark (the probe sends
// them base64), as Go 1.18 and later keep them: the Go it was built with
// (as stdlib) and its modules, the main one too when it has a version.
func goBuildInfo(encoded string) ([][2]string, error) {
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("its build info did not arrive whole")
	}
	const mark = "\xff Go buildinf:"
	if len(blob) < 32 || string(blob[:len(mark)]) != mark {
		return nil, errors.New("no Go build info at its mark")
	}
	if blob[15]&2 == 0 {
		return nil, errors.New("built with a Go before 1.18, whose build info lmice does not read")
	}
	rest := blob[32:]
	read := func() (string, bool) {
		n, w := binary.Uvarint(rest)
		if w <= 0 || n > uint64(len(rest)-w) {
			return "", false
		}
		s := string(rest[w : w+int(n)])
		rest = rest[w+int(n):]
		return s, true
	}
	version, ok := read()
	mod, ok2 := read()
	if !ok || !ok2 {
		return nil, errors.New("its build info is cut short")
	}
	var pkgs [][2]string
	if fields := strings.Fields(version); len(fields) > 0 {
		if v := strings.TrimPrefix(fields[0], "go"); v != "" && v[0] >= '0' && v[0] <= '9' {
			pkgs = append(pkgs, [2]string{"stdlib", v})
		}
	}
	// The module list sits between two 16-byte markers; without one, the
	// program was built outside a module.
	if len(mod) < 33 || mod[len(mod)-17] != '\n' {
		return pkgs, nil
	}
	info, err := debug.ParseBuildInfo(mod[16 : len(mod)-16])
	if err != nil {
		return pkgs, fmt.Errorf("its module list: %v", err)
	}
	add := func(m *debug.Module) {
		if m != nil && m.Path != "" && strings.HasPrefix(m.Version, "v") {
			pkgs = append(pkgs, [2]string{m.Path, m.Version})
		}
	}
	add(&info.Main)
	for _, dep := range info.Deps {
		add(dep)
		add(dep.Replace)
	}
	return pkgs, nil
}

// kernelBinaries are the binary packages that make a source package the
// kernel's: its image, modules, headers (the user-space ones too), tools,
// and the meta packages that pull them in.
var kernelBinaries = []string{"linux-image-", "linux-modules-", "linux-main-modules-", "linux-headers-", "linux-libc-dev", "linux-tools-", "linux-cloud-tools-", "linux-buildinfo-", "linux-kbuild-", "linux-source-", "linux-generic", "linux-lowlatency", "linux-virtual", "linux-hwe-", "linux-lts", "linux-virt", "linux-edge"}

// kernelSource says whether a system package is the kernel's (linux,
// linux-hwe-7.0, linux-signed-hwe-7.0, linux-meta-...; not linux-firmware
// or linux-base, which build none of those).
func kernelSource(name string, bins []string) bool {
	if kernelFlavor.MatchString(name) {
		return true
	}
	if name != "linux" && !strings.HasPrefix(name, "linux-") {
		return false
	}
	for _, b := range bins {
		for _, prefix := range kernelBinaries {
			if strings.HasPrefix(b, prefix) {
				return true
			}
		}
	}
	return false
}

// kernelPackages takes the kernel's packages out of a system's (and a
// container's) and names them in its DepsOS: the kernel is lmice cve's,
// judged against the one running (ADR 0094); an older one left installed
// does not run, nor does a container's, and matched here they were
// thousands of advisories with a wrong fix (one old 7.0.0-31 kernel left
// installed: 4,717).
func kernelPackages(d *DepsDevice) {
	for i := range d.Sources {
		s := &d.Sources[i]
		if s.Kind != "dpkg" && s.Kind != "apk" {
			continue
		}
		o := d.OS
		if s.Container != "" {
			o = nil
			for j := range d.Containers {
				if d.Containers[j].Name == s.Container {
					o = d.Containers[j].OS
				}
			}
		}
		var kept [][2]string
		for _, p := range s.pkgs {
			if !kernelSource(p[0], s.bins[p[0]+"|"+p[1]]) {
				kept = append(kept, p)
			} else if o != nil {
				o.Kernel = append(o.Kernel, p[0]+" "+p[1])
			}
		}
		s.pkgs = kept
	}
}

// systemProgram: a program where a distribution installs its packages'
// (/usr/bin, /bin, ...), which the system's packages already cover when
// they were read.
func systemProgram(path string) bool {
	for _, dir := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/"} {
		if strings.HasPrefix(path, dir) {
			return true
		}
	}
	return false
}

// osPackages is a machine's or container's system packages: how many, of
// which kind.
func osPackages(sources []DepsSource, container string) (kind string, n int) {
	for _, s := range sources {
		if s.Container == container && (s.Kind == "dpkg" || s.Kind == "apk") {
			return s.Kind, len(s.pkgs)
		}
	}
	return "", 0
}

// layerCoverage fills in, after the probe's lines are read, what was read
// of the system and of each container, and what was not.
func layerCoverage(d *DepsDevice) {
	if d.OS != nil {
		_, d.OS.Packages = osPackages(d.Sources, "")
	}
	for i := range d.Containers {
		c := &d.Containers[i]
		c.Read, c.Unread = []string{}, nil
		kind, n := osPackages(d.Sources, c.Name)
		systemRead := kind != "" && c.OS != nil && c.OS.Ecosystem != ""
		if c.OS != nil {
			c.OS.Packages = n
		}
		distinct := map[string]bool{}
		for _, s := range d.Sources {
			if s.Container != c.Name {
				continue
			}
			for _, p := range s.pkgs {
				distinct[s.Ecosystem+"|"+p[0]+"|"+p[1]] = true
			}
			switch s.Kind {
			case "dpkg", "apk":
				what := fmt.Sprintf("%s: %d package(s)", s.Kind, len(s.pkgs))
				if c.OS != nil && c.OS.Ecosystem != "" {
					what += " (" + c.OS.Ecosystem + ")"
				}
				if c.OS != nil && len(c.OS.Kernel) > 0 {
					what += fmt.Sprintf(", the kernel's %d left out (a container runs the host's)", len(c.OS.Kernel))
				}
				c.Read = append(c.Read, what)
			case "go-binary":
				c.Read = append(c.Read, fmt.Sprintf("Go program %s: %d module(s) and its Go", s.Path, len(s.pkgs)))
			case "dotnet":
				c.Read = append(c.Read, fmt.Sprintf(".NET runtimes of %s: %s", s.Path, pkgList(s.pkgs)))
			case "runtime-env":
				c.Read = append(c.Read, "runtimes its image declares: "+pkgList(s.pkgs))
			}
		}
		c.Packages = len(distinct)
		if c.OS != nil && c.OS.Ecosystem == "" {
			c.Unread = append(c.Unread, fmt.Sprintf("its system's packages (%s): %s", c.OS.Name, c.OS.Unread))
		} else if c.OS != nil && kind == "" && len(c.blind) == 0 {
			c.Unread = append(c.Unread, fmt.Sprintf("its system's packages (%s): no dpkg or apk database found in it", c.OS.Name))
		}
		for _, b := range c.blind {
			c.Unread = append(c.Unread, b)
		}
		for _, p := range c.programs {
			if systemRead && systemProgram(p[0]) {
				continue
			}
			c.Unread = append(c.Unread, fmt.Sprintf("program %s: %s", p[0], p[1]))
		}
		if len(c.Read) == 0 && len(c.Unread) == 0 {
			c.Unread = append(c.Unread, "nothing in it: no system release, package database or program lmice can read")
		}
	}
}

func pkgList(pkgs [][2]string) string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p[0]+" "+p[1])
	}
	if len(out) == 0 {
		return "none named"
	}
	return strings.Join(out, ", ")
}

// layerFindings are the layers of a machine that answered and could not
// be read: its system's packages, a container runtime it may not ask, a
// container nothing or part of whose system could be read. A program in a
// container whose dependencies are not listed (a Rust or C program) is
// said in the container's unread, not raised: nothing can be done about
// it from here but follow its project.
func layerFindings(d *DepsDevice) {
	add := func(title, detail, fix string) {
		d.Findings = append(d.Findings, DepsFinding{Rule: "unread", Severity: "warn", Title: d.Device + ": " + title, Detail: detail, Fix: fix})
	}
	for _, b := range d.blind {
		add("not read: "+b, "This part of the machine could not be read, so what is in it is not known.", "look at why on that machine: lmice describe -d "+d.Device)
	}
	if d.OS != nil {
		kind, _ := osPackages(d.Sources, "")
		switch {
		case d.OS.Ecosystem == "":
			add(fmt.Sprintf("the system's packages (%s) are not matched against any advisory list", d.OS.Name), d.OS.Unread+".", "nothing on lmice's side yet: its updates are the distribution's to say (its package manager's upgrade list)")
		case kind == "":
			add(fmt.Sprintf("the system's packages (%s) were not found", d.OS.Name), "Neither dpkg's status nor apk's installed database could be read.", "look at why on that machine: lmice describe -d "+d.Device)
		}
	}
	for _, r := range d.Runtimes {
		if r.Error != "" && strings.Contains(strings.ToLower(r.Error), "permission denied") {
			add(fmt.Sprintf("its containers (%s) could not be read", r.Name), fmt.Sprintf("%s may not ask %s: %s.", cmp.Or(d.User, "The account lmice logs in with"), r.Name, r.Error), fmt.Sprintf("read them as an account that may ask %s (its group is as good as root, so think before adding %s to it)", r.Name, cmp.Or(d.User, "this account")))
		}
	}
	for _, c := range d.Containers {
		var blind, programs []string
		nothing := len(c.Read) == 0
		for _, u := range c.Unread {
			if strings.HasPrefix(u, "program ") && !nothing {
				programs = append(programs, u)
			} else {
				blind = append(blind, u)
			}
		}
		for i, list := range [][]string{blind, programs} {
			if len(list) == 0 {
				continue
			}
			f := DepsFinding{Rule: "unread", Severity: "warn", Container: c.Name, Image: c.Image,
				Title:  fmt.Sprintf("%s: in container %s (%s): not read: %s", d.Device, c.Name, c.Image, list[0]),
				Detail: "Not read: " + strings.Join(list, "; ") + ".",
				Fix:    fmt.Sprintf("nothing on lmice's side: follow the security notices of %s's project and keep its image current (lmice reads Debian's, Ubuntu's and Alpine's packages, Go programs and .NET runtimes)", c.Image),
			}
			if i == 1 {
				// A program whose dependencies are not listed, in a
				// container whose system was read: said, not raised.
				f.Severity = "info"
				f.Title = fmt.Sprintf("%s: in container %s (%s): what %d program(s) are built from is not listed in them", d.Device, c.Name, c.Image, len(list))
			}
			if len(c.Read) > 0 {
				f.Detail += " Read: " + strings.Join(c.Read, "; ") + "."
			}
			d.Findings = append(d.Findings, f)
		}
	}
}

// containerFix is how a finding in a container is moved on: a newer image
// of its service, as lmice does not rebuild images.
func containerFix(name, image, pkg, fixed string) string {
	with := pkg
	if fixed != "" {
		with += " " + fixed + " or later"
	} else {
		with += " without it"
	}
	return fmt.Sprintf("a newer image of %s (%s), one with %s: pull it and recreate the container (lmice does not rebuild images; when no newer image has it yet, its project has not taken the fix)", name, image, with)
}

// systemFix is how the system's own package is moved on: its
// distribution's update, taken now. With none published there is nothing
// to take; with apt, whether the archive has the fixed build, and whether
// another source's pin keeps an older one, is the machine's to say, so the
// command is deps fix's plan, which asks it (apt-cache policy), never an
// --only-upgrade that may do nothing.
func systemFix(device, eco string, bins []string, fixed string) string {
	if fixed == "" {
		return "nothing to take yet: its distribution has published no fixed build; its security updates take it once it does"
	}
	if strings.HasPrefix(eco, "Alpine:") {
		return fmt.Sprintf("apk upgrade %s (to %s)", strings.Join(bins, " "), fixed)
	}
	return fmt.Sprintf("lmice deps fix -d %s -n: it asks the machine's archive (apt-cache policy) whether %s %s is published and plans the command (apt-get install --only-upgrade, or the version by name where another source's pin keeps an older build); unattended-upgrades takes it on its next run once it is published", device, strings.Join(bins, " "), fixed)
}

// fixedBy is the advisory whose fix this version is (it closes a range):
// a release taken because it fixes a known vulnerability, which is not
// held to the 14 days (the fleet's rule: a CVE is fixed at once).
func fixedBy(list []advisory, eco, version string) string {
	for _, a := range list {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if at, ok := e["fixed"]; ok && sameVersion(eco, at, version) {
					return a.ID
				}
			}
		}
	}
	return ""
}

// aboutAdvisory says whether a finding is about the advisory id (its own
// id or an alias, such as the CVE of a distribution's DEBIAN-CVE-...).
func aboutAdvisory(f DepsFinding, id string) bool {
	for _, have := range append(append([]string{f.Advisory}, f.Advisories...), f.Aliases...) {
		if have != "" && strings.EqualFold(have, id) {
			return true
		}
	}
	return false
}

// onlyAdvisory keeps a machine's findings about one advisory, and those
// that say a layer could not be read (where it could not be looked for).
func onlyAdvisory(d *DepsDevice, id string) {
	kept := []DepsFinding{}
	for _, f := range d.Findings {
		if f.Rule == "unread" || aboutAdvisory(f, id) {
			kept = append(kept, f)
		}
	}
	d.Findings = kept
}

// osvHeld are the language ecosystems the machines read have packages of.
func osvHeld(devices []DepsDevice) []string {
	var held []string
	for _, d := range devices {
		for _, s := range d.Sources {
			if slices.Contains(osvEcosystems, s.Ecosystem) && !slices.Contains(held, s.Ecosystem) {
				held = append(held, s.Ecosystem)
			}
		}
	}
	sort.Strings(held)
	return held
}

// osvNeeded are the ecosystems the machines read have packages of beyond
// the language ones: their distribution releases and Bitnami.
func osvNeeded(devices []DepsDevice) []string {
	var needed []string
	for _, d := range devices {
		for _, s := range d.Sources {
			if s.Ecosystem != "" && !slices.Contains(osvEcosystems, s.Ecosystem) && !slices.Contains(needed, s.Ecosystem) {
				needed = append(needed, s.Ecosystem)
			}
		}
	}
	sort.Strings(needed)
	return needed
}
