package main

// lmice setup apply on Linux: adds what a device lacks of a setup file
// (setuplinux.go), and the command line of lmice setup there. As the Rust
// lmice's setup.rs did it, every script sent byte for byte the same.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// setupQuote is the Rust part's shell_quote ('"'"' for a quote), so the
// scripts stay the same.
func setupQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// runMarked runs an install script: the names it says done=NAME for, and
// its output (or why the device was not reached).
func (s *setupLinux) runMarked(device, script string) (map[string]bool, string) {
	_, output, away := s.run(device, script, setupInstallTime)
	if away != nil {
		return map[string]bool{}, away.detail
	}
	done := map[string]bool{}
	for _, line := range rustLines(output) {
		if name, ok := strings.CutPrefix(line, "done="); ok {
			done[name] = true
		}
	}
	return done, output
}

// markSetup marks the missing items of kind added when done names them,
// else failed with failure.
func markSetup(r *SetupReport, kind string, done map[string]bool, failure string) {
	for i := range r.Items {
		item := &r.Items[i]
		if item.Kind != kind || item.State != "missing" {
			continue
		}
		key := item.Name
		if kind == "package" {
			key = strings.TrimPrefix(item.Target, "aur/")
		}
		if done[key] {
			item.State, item.Detail = "added", ""
		} else {
			item.State, item.Detail = "failed", failure
		}
	}
}

// setupLastLine is Rust's output.lines().last(), or "no answer".
func setupLastLine(output string) string {
	lines := rustLines(output)
	if len(lines) == 0 {
		return "no answer"
	}
	return lines[len(lines)-1]
}

// lastNotDone is the last line that is no done=NAME, or "".
func lastNotDone(output string) string {
	lines := rustLines(output)
	for i := len(lines) - 1; i >= 0; i-- {
		if !strings.HasPrefix(lines[i], "done=") {
			return lines[i]
		}
	}
	return ""
}

// releaseScript installs one package or program from its vendor's
// release: downloaded over https, its sha256 checked against the one the
// vendor published and, where the vendor signs it, its signature against
// the vendor's key; only then installed. It answers done=NAME, or
// fail=NAME|why.
func releaseScript(name string, release SetupDownloaded, how string) string {
	q := setupQuote
	file := setupReleaseFile(release.URL)
	script := fmt.Sprintf("export LC_ALL=C; n=%s; t=$(mktemp -d) || exit 1; trap 'rm -rf \"$t\"' EXIT\n"+
		"fail() { echo \"fail=$n|$1\"; exit 0; }\n"+
		"get() { curl -fsSL --proto '=https' --tlsv1.2 --retry 2 -o \"$1\" \"$2\"; }\n"+
		"command -v curl >/dev/null 2>&1 || fail 'no curl here'\n"+
		"f=\"$t\"/%s\n"+
		"get \"$f\" %s || fail %s\n"+
		"echo %s' '\"$f\" | sha256sum -c --status - || fail 'its sha256 is not the one its vendor published: not installed'\n",
		q(name), q(file), q(release.URL), q("could not download "+release.URL), q(strings.ToLower(release.SHA256)+" "))
	if release.Signature != "" {
		script += fmt.Sprintf("command -v gpg >/dev/null 2>&1 || fail 'no gpg here to check its signature'\n"+
			"get \"$t/key\" %s && get \"$t/sig\" %s || fail 'could not download its signature or its vendor key'\n"+
			"mkdir -m 700 \"$t/g\" && gpg --homedir \"$t/g\" --batch --quiet --import \"$t/key\" >/dev/null 2>&1 || fail 'its vendor key could not be read'\n"+
			"gpg --homedir \"$t/g\" --batch --status-fd 1 --verify \"$t/sig\" \"$f\" 2>/dev/null | awk -v k=%s '$2 == \"VALIDSIG\" && toupper($NF) == k { ok = 1 } END { exit !ok }' || fail %s\n",
			q(release.Key), q(release.Signature), q(strings.ToUpper(release.Fingerprint)),
			q(fmt.Sprintf("its signature is not one of its vendor key %s: not installed", release.Fingerprint)))
	}
	switch how {
	case "deb":
		script += "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -- \"$f\" >\"$t/log\" 2>&1 || fail \"install failed: $(tail -n 1 \"$t/log\")\"\n" +
			"dpkg-query -W -- \"$n\" >/dev/null 2>&1 && echo \"done=$n\"\n"
	case "pacman":
		script += "sudo -n pacman -U --needed --noconfirm -- \"$f\" >\"$t/log\" 2>&1 || fail \"install failed: $(tail -n 1 \"$t/log\")\"\n" +
			"pacman -Qq -- \"$n\" >/dev/null 2>&1 && echo \"done=$n\"\n"
	default:
		script += fmt.Sprintf("b=%s; p=\"$f\"\n"+
			"case \"$f\" in\n"+
			"*.tar.gz|*.tgz|*.tar.xz|*.txz|*.tar.bz2|*.tar.zst|*.tar) mkdir \"$t/x\" && tar -xf \"$f\" -C \"$t/x\" || fail 'could not unpack it' ;;\n"+
			"*.zip) mkdir \"$t/x\" && unzip -q \"$f\" -d \"$t/x\" || fail 'could not unpack it (unzip)' ;;\n"+
			"esac\n"+
			"if [ -d \"$t/x\" ]; then p=$(find \"$t/x\" -type f -name \"$b\" | head -n 1); [ -n \"$p\" ] || fail \"no $b in it\"; fi\n"+
			"[ -e \"$HOME/.local/bin/$b\" ] && fail \"$HOME/.local/bin/$b is there already; apply never overwrites\"\n"+
			"mkdir -p \"$HOME/.local/bin\" && install -m 755 \"$p\" \"$HOME/.local/bin/$b\" && echo \"done=$n\"\n", q(release.Bin))
	}
	return script
}

// failReason is a script's fail=NAME|WHY, else "not installed: LAST".
func failReason(output, prefix string) string {
	for _, line := range rustLines(output) {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			if prefix == "fail=" {
				_, why, found := strings.Cut(rest, "|")
				if !found {
					continue
				}
				return why
			}
			return rest
		}
	}
	return "not installed: " + setupLastLine(output)
}

// applyDownloaded installs, from its vendor's release, each package and
// program that has one with a published checksum ([downloaded.NAME] url
// and sha256). A package needs sudo; without it the commands are named.
func (s *setupLinux) applyDownloaded(r *SetupReport, o setupObserved) {
	type want struct {
		at  int
		how string
	}
	var wanted []want
	for at, item := range r.Items {
		if item.State != "missing" {
			continue
		}
		release, ok := r.downloaded[item.Name]
		if !ok {
			continue
		}
		switch {
		case item.Kind == "program" && release.checkable():
			wanted = append(wanted, want{at, "bin"})
		case item.Kind == "package" && release.checkable() && item.Target == release.URL:
			if how, err := releaseKind(release.URL, r.System); err == nil {
				wanted = append(wanted, want{at, how})
			}
		}
	}
	for _, w := range wanted {
		item := &r.Items[w.at]
		release := r.downloaded[item.Name]
		if w.how != "bin" && !o.sudo {
			item.State = "failed"
			item.Detail = fmt.Sprintf("needs sudo on the device; then `lmice setup apply --device %s` again", r.Device)
			continue
		}
		done, output := s.runMarked(r.Device, releaseScript(item.Name, release, w.how))
		if done[item.Name] {
			item.State, item.Detail = "added", release.fromRelease()
		} else {
			item.State, item.Detail = "failed", failReason(output, "fail=")
		}
	}
}

// againLine is how apply is run again for the rest.
func (r *SetupReport) againLine() string {
	like := ""
	if r.Source != r.Device {
		like = " --like " + r.Source
	}
	return fmt.Sprintf("lmice setup apply --device %s%s", r.Device, like)
}

type setupCuratedPackage struct{ name, installer string }

// packageScript keeps each retry's output separate, so its failure belongs to
// that package even when the initial batch or a later package also fails.
func packageScript(install, check string, repo []string, curated []setupCuratedPackage) string {
	script := "export LC_ALL=C PATH=\"$HOME/.local/share/omarchy/bin:$PATH\"; log=$(mktemp)\n"
	script += `record_failure() {
  n=$1; shift
  if ! "$@" </dev/null >"$log" 2>&1; then
    reason=$(grep -i '404' "$log" | head -n 1)
    if [ -n "$reason" ]; then reason="$reason (HTTP 404: the package mirror may be out of sync)"; else reason=$(grep -i 'error' "$log" | tail -n 1); fi
    [ -n "$reason" ] || reason=$(tail -n 1 "$log")
    [ -n "$reason" ] || reason='installer gave no error details'
    printf 'fail=%s|%s\n' "$n" "$reason"
  fi
}

`
	all := append([]string{}, repo...)
	for _, c := range curated {
		script += fmt.Sprintf("if command -v %s >/dev/null 2>&1; then record_failure %s %s; else record_failure %s %s %s; fi\n", c.installer, c.name, c.installer, c.name, install, c.name)
		all = append(all, c.name)
	}
	if len(repo) > 0 {
		names := strings.Join(repo, " ")
		script += fmt.Sprintf("if ! %s %s </dev/null >\"$log\" 2>&1; then for n in %s; do record_failure \"$n\" %s \"$n\"; done; fi\n", install, names, names, install)
	}
	script += fmt.Sprintf("for n in %s; do %s \"$n\" >/dev/null 2>&1 && echo \"done=$n\"; done\nrm -f \"$log\"\n", strings.Join(all, " "), check)
	return script
}

func markPackages(r *SetupReport, done map[string]bool, output string) {
	fallback := "installer gave no error details"
	failures := map[string]string{}
	for _, line := range rustLines(output) {
		if rest, ok := strings.CutPrefix(line, "fail="); ok {
			if name, reason, found := strings.Cut(rest, "|"); found {
				failures[name] = reason
			}
		} else if !strings.HasPrefix(line, "done=") && line != "" {
			fallback = line
		}
	}
	markSetup(r, "package", done, "install failed: "+fallback)
	for i := range r.Items {
		item := &r.Items[i]
		if reason, ok := failures[item.Target]; ok && item.Kind == "package" && item.State == "failed" {
			item.Detail = "install failed: " + reason
		}
	}
}

func (s *setupLinux) applyPackages(r *SetupReport, o setupObserved) {
	// Never an aur/NAME: the plan reports those as AUR only (ADR 0143).
	// Each name once: two setup names can be one package here.
	var allRepo []string
	for _, item := range r.Items {
		if item.Kind == "package" && item.State == "missing" && !strings.HasPrefix(item.Target, "aur/") && !slices.Contains(allRepo, item.Target) {
			allRepo = append(allRepo, item.Target)
		}
	}
	installer := func(name string) (string, bool) {
		if !o.omarchy {
			return "", false
		}
		return setupOne(omarchyInstallers, name)
	}
	var curated []setupCuratedPackage
	var repo []string
	for _, name := range allRepo {
		if i, ok := installer(name); ok {
			curated = append(curated, setupCuratedPackage{name, i})
		} else {
			repo = append(repo, name)
		}
	}
	var install, check string
	switch {
	// Omarchy's own helper: installs what is missing, never upgrades.
	case r.System == "arch" && o.omarchy:
		install, check = "omarchy-pkg-add", "pacman -Qq --"
	case r.System == "arch":
		install, check = "sudo -n pacman -S --needed --noconfirm --", "pacman -Qq --"
	// A settings file already in place is kept, never asked about.
	case r.System == "debian":
		install, check = "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --", "dpkg-query -W --"
	}
	if install != "" && !(len(repo) == 0 && len(curated) == 0) {
		if !o.sudo {
			for _, c := range curated {
				r.Next = append(r.Next, c.installer)
			}
			command := strings.ReplaceAll(install, "sudo -n ", "sudo ")
			for _, name := range repo {
				command += " " + name
			}
			if len(repo) > 0 {
				r.Next = append(r.Next, command)
			}
			r.Next = append(r.Next, fmt.Sprintf("then `%s` again for the rest", r.againLine()))
			markSetup(r, "package", map[string]bool{}, "needs sudo on the device; see the command below")
		} else {
			script := packageScript(install, check, repo, curated)
			done, output := s.runMarked(r.Device, script)
			markPackages(r, done, output)
		}
	}
	var flatpaks []string
	for _, item := range r.Items {
		if item.Kind == "flatpak" && item.State == "missing" {
			flatpaks = append(flatpaks, item.Name)
		}
	}
	if len(flatpaks) > 0 {
		script := fmt.Sprintf("command -v flatpak >/dev/null 2>&1 || { echo 'flatpak is not installed'; exit 1; }\n"+
			"flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo\n"+
			"for id in %s; do flatpak install --user -y --noninteractive flathub \"$id\" >/dev/null 2>&1 && echo \"done=$id\"; done\n", strings.Join(flatpaks, " "))
		done, _ := s.runMarked(r.Device, script)
		markSetup(r, "flatpak", done, "flatpak install failed")
	}
}

// applyMise installs mise where the setup needs it and the device lacks
// it, before the languages and versions it installs. Needs sudo.
func (s *setupLinux) applyMise(r *SetupReport, o setupObserved) {
	at := slices.IndexFunc(r.Items, func(i SetupItem) bool {
		return i.Kind == "program" && i.Name == "mise" && i.State == "missing"
	})
	script := miseScript(r.System)
	if at < 0 || script == "" {
		return
	}
	item := &r.Items[at]
	source := item.Detail
	if !o.sudo {
		item.State = "failed"
		item.Detail = fmt.Sprintf("needs sudo on the device (%s); then `lmice setup apply --device %s` again", source, r.Device)
		return
	}
	done, output := s.runMarked(r.Device, script)
	if done["mise"] {
		item.State, item.Detail = "added", source
	} else {
		item.State, item.Detail = "failed", failReason(output, "fail=mise|")
	}
}

// runtimesScript installs each missing language version with mise and
// names the ones its installs folder then has.
func runtimesScript(runtimes []string) string {
	script := "PATH=\"$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH\"\ncommand -v mise >/dev/null 2>&1 || { echo 'no mise here'; exit 0; }\n"
	for _, rt := range runtimes {
		script += fmt.Sprintf("mise install --yes '%s' </dev/null >/dev/null 2>&1 || echo 'failed: %s'\n", rt, rt)
	}
	return script + miseRuntimesProbe
}

func (r *SetupReport) missingOf(kind string, target bool) []string {
	var names []string
	for _, item := range r.Items {
		if item.Kind == kind && item.State == "missing" {
			if target {
				names = append(names, item.Target)
			} else {
				names = append(names, item.Name)
			}
		}
	}
	return names
}

func (s *setupLinux) applyRuntimes(r *SetupReport) {
	runtimes := r.missingOf("runtime", false)
	if len(runtimes) == 0 {
		return
	}
	_, output := s.runMarked(r.Device, runtimesScript(runtimes))
	why := "mise install failed"
	if strings.Contains(output, "no mise here") {
		why = "no mise here"
	}
	markSetup(r, "runtime", parseSetupObserved(output).runtimes, why)
}

func (s *setupLinux) applyRuntimeDefaults(r *SetupReport) {
	defaults := r.missingOf("default", true)
	if len(defaults) == 0 {
		return
	}
	done, output := s.runMarked(r.Device, runtimeDefaultsScript(defaults))
	why := "mise use --global failed"
	if strings.Contains(output, "no mise here") {
		why = "no mise here"
	}
	markSetup(r, "default", done, why)
}

// miseWorkbenchTools are the mise tools a move leaves out: a language,
// runtime or default the workbench names and no carried one shares a name
// with (ruby for ruby@3.4.13).
func miseWorkbenchTools(r *SetupReport, workbench []SetupItemRef) []string {
	tool := func(kind, name string) (string, bool) {
		switch kind {
		case "language", "default":
			return name, true
		case "runtime":
			t, _, ok := strings.Cut(name, "@")
			return t, ok
		}
		return "", false
	}
	left := func(kind, name string) bool {
		return slices.ContainsFunc(workbench, func(w SetupItemRef) bool { return w.Kind == kind && w.Name == name })
	}
	carried := map[string]bool{}
	for _, item := range r.Items {
		if left(item.Kind, item.Name) {
			continue
		}
		if t, ok := tool(item.Kind, item.Name); ok {
			carried[t] = true
		}
	}
	names := map[string]bool{}
	for _, w := range workbench {
		if t, ok := tool(w.Kind, w.Name); ok && miseRuntimeName(t) && !carried[t] {
			names[t] = true
		}
	}
	return setOf(names)
}

// miseTrimScript comments out each of tools in the [tools] table of
// mise's global settings, under a dated note, keeping the file as it was
// as config.toml.bak-DATE first; trimmed=NAME for each.
func miseTrimScript(tools []string) string {
	return `f="$HOME/.config/mise/config.toml"; [ -f "$f" ] || exit 0
day=$(date +%Y-%m-%d); bak="$f.bak-$day"; n=1
while [ -e "$bak" ]; do bak="$f.bak-$day-$n"; n=$((n + 1)); done
t=$(mktemp); names=$(mktemp)
awk -v names=' ` + strings.Join(tools, " ") + ` ' -v note="# lmice $day: not carried by a move (the workbench, ADR 0142); the file as it was is ${bak##*/}" -v out="$names" '
function depth(s,  i, c, d) { d = 0; for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if (c == "[") d++; else if (c == "]") d-- }; return d }
open > 0 { print "# " $0; open += depth($0); next }
/^[ \t]*\[/ { table = $0; sub(/^[ \t]*\[[ \t]*/, "", table); sub(/[ \t]*\].*$/, "", table); print; next }
table == "tools" && /^[ \t]*"?[A-Za-z0-9_-]+"?[ \t]*=/ {
  key = $0; sub(/^[ \t]*"?/, "", key); sub(/"?[ \t]*=.*$/, "", key)
  if (index(names, " " key " ")) { print note; print "# " $0; print key > out; v = $0; sub(/^[^=]*=/, "", v); open = depth(v); next }
}
{ print }' "$f" > "$t" || { rm -f "$t" "$names"; echo 'failed: could not read mise settings'; exit 0; }
if [ -s "$names" ]; then cp -p "$f" "$bak" && cat "$t" > "$f" && sed 's/^/trimmed=/' "$names"; fi
rm -f "$t" "$names"
`
}

// applyMiseSettings leaves the workbench's languages out of mise's global
// settings a move put back (ADR 0142): commented out, never removed, the
// file kept as it was.
func (s *setupLinux) applyMiseSettings(r *SetupReport, workbench []SetupItemRef) {
	tools := miseWorkbenchTools(r, workbench)
	if len(tools) == 0 {
		return
	}
	_, output := s.runMarked(r.Device, miseTrimScript(tools))
	trimmed := map[string]bool{}
	for _, line := range rustLines(output) {
		if name, ok := strings.CutPrefix(line, "trimmed="); ok {
			trimmed[name] = true
		}
	}
	if len(trimmed) == 0 {
		return
	}
	for i := range r.Items {
		item := &r.Items[i]
		base, _, _ := strings.Cut(item.Name, "@")
		if slices.ContainsFunc(workbench, func(w SetupItemRef) bool { return w.Kind == item.Kind && w.Name == item.Name }) && trimmed[base] {
			item.Detail += "; commented out in ~/.config/mise/config.toml (the original kept as .bak)"
		}
	}
}

// applyLanguages: on Omarchy with omarchy-install-dev-env, elsewhere with
// the device's own mise.
func (s *setupLinux) applyLanguages(r *SetupReport, o setupObserved) {
	languages := r.missingOf("language", false)
	if len(languages) == 0 {
		return
	}
	if !o.omarchy {
		script := "PATH=\"$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH\"; log=$(mktemp)\ncommand -v mise >/dev/null 2>&1 || { echo 'no mise here'; exit 0; }\nmise install --yes </dev/null >>\"$log\" 2>&1 || true\n"
		for _, l := range languages {
			if command, ok := setupLanguageCommand(l); ok {
				script += fmt.Sprintf("{ command -v %s || mise which %s; } >/dev/null 2>&1 && echo 'done=%s'\n", command, command, l)
			}
		}
		script += "tail -n 5 \"$log\"; rm -f \"$log\"\n"
		done, output := s.runMarked(r.Device, script)
		markSetup(r, "language", done, "not installed by mise: "+lastNotDone(output))
		return
	}
	if !o.sudo {
		for _, l := range languages {
			r.Next = append(r.Next, "omarchy-install-dev-env "+l)
		}
		markSetup(r, "language", map[string]bool{}, "needs sudo on the device; see the command below")
		return
	}
	script := "export PATH=\"$HOME/.local/share/omarchy/bin:$PATH\"; log=$(mktemp)\n"
	for _, l := range languages {
		script += fmt.Sprintf("omarchy-install-dev-env %s </dev/null >>\"$log\" 2>&1\n", l)
	}
	script += "lp=$(bash -lc 'printf %s \"$PATH\"' 2>/dev/null || true)\nPATH=\"$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.local/share/mise/shims:${lp:-$PATH}\"\n"
	for _, l := range languages {
		if command, ok := setupLanguageCommand(l); ok {
			script += fmt.Sprintf("command -v %s >/dev/null 2>&1 && echo 'done=%s'\n", command, l)
		}
	}
	script += "tail -n 5 \"$log\"; rm -f \"$log\"\n"
	done, output := s.runMarked(r.Device, script)
	markSetup(r, "language", done, "install failed: "+lastNotDone(output))
}

// miseActivationScript adds each missing way to find mise's programs: its
// line at the end of its file (the file kept first as .bak-DATE), then the
// probe's own test, so done=NAME means a shell started now finds it.
func miseActivationScript(shells []string) string {
	script := "stamp=$(date +%Y%m%d-%H%M%S)\n"
	for _, a := range miseActivations {
		if !slices.Contains(shells, a.name) {
			continue
		}
		file := fmt.Sprintf("\"$HOME/%s\"", trimHome(a.path))
		script += fmt.Sprintf("f=%s; mkdir -p \"$(dirname \"$f\")\"\n"+
			"[ -f \"$f\" ] && cp -p \"$f\" \"$f.bak-$stamp\"\n"+
			"cat >> \"$f\" <<'LMICE_MISE'\n\n# >>> lmice setup: mise >>>\n%s\n# <<< lmice setup: mise <<<\nLMICE_MISE\n"+
			"%s && echo 'done=%s'\n", file, a.line, a.test, a.name)
	}
	return script
}

func (s *setupLinux) applyShell(r *SetupReport) {
	shells := r.missingOf("shell", false)
	if len(shells) == 0 {
		return
	}
	done, _ := s.runMarked(r.Device, miseActivationScript(shells))
	markSetup(r, "shell", done, "the line could not be added")
}

// publicSource is a checkout's public https URL in the fleet file's
// [fleet.sources] (by its folder's name), which a new machine clones
// without keys: one with a user or token in it is none.
func publicSource(dir string, sources map[string]string) (string, bool) {
	name := dir[strings.LastIndex(dir, "/")+1:]
	url, ok := sources[name]
	if !ok {
		return "", false
	}
	rest, ok := strings.CutPrefix(url, "https://")
	if !ok {
		return "", false
	}
	host, _, _ := strings.Cut(rest, "/")
	if host == "" || strings.Contains(host, "@") {
		return "", false
	}
	return url, true
}

// reposScript clones each missing checkout: from its public https URL
// when [fleet.sources] has one, pushing to the setup file's own URL, else
// from the setup file's URL.
func reposScript(root string, repos [][2]string, sources map[string]string) string {
	script := fmt.Sprintf("export GIT_TERMINAL_PROMPT=0; c=%s; mkdir -p \"$c\"\n", root)
	for _, repo := range repos {
		dir, url := repo[0], repo[1]
		clone := fmt.Sprintf("git clone -q -- %s \"$d\" >/dev/null 2>&1", shellPath(url))
		if public, ok := publicSource(dir, sources); ok && public != url {
			clone = fmt.Sprintf("{ git clone -q -- %s \"$d\" >/dev/null 2>&1 && git -C \"$d\" remote set-url --push origin %s; }", shellPath(public), shellPath(url))
		}
		script += fmt.Sprintf("d=\"$c/%s\"; [ -e \"$d\" ] || %s; [ -e \"$d/.git\" ] && echo 'done=%s'\n", dir, clone, dir)
	}
	return script
}

func (s *setupLinux) applyRepos(r *SetupReport) {
	var repos [][2]string
	for _, item := range r.Items {
		if item.Kind == "repo" && item.State == "missing" {
			repos = append(repos, [2]string{item.Name, item.Target})
		}
	}
	if len(repos) == 0 {
		return
	}
	done, _ := s.runMarked(r.Device, reposScript(s.root, repos, s.sources))
	markSetup(r, "repo", done, fmt.Sprintf("clone failed, after sign-in (no access from this device yet): sign in to its git host here, then `%s` again", r.againLine()))
}

func (s *setupLinux) applyTools(r *SetupReport) {
	for i := range r.Items {
		item := &r.Items[i]
		if item.Kind != "tool" || item.State != "missing" {
			continue
		}
		var ok bool
		var detail string
		recipe, err := setupRecipe(item.Name)
		switch {
		case err != nil:
		case recipe.Release != "":
			var report InstallReport
			report, err = installTool(s.fleet, r.Device, item.Name, s.installVersion(item.Name), true)
			ok, detail = report.Success != nil && *report.Success, report.Detail
		case recipe.Update != "":
			var report ToolUpdateReport
			report, err = updateTool(s.fleet, r.Device, item.Name, true)
			lines := rustLines(report.Output)
			ok = report.Success != nil && *report.Success
			if len(lines) > 0 {
				detail = lines[len(lines)-1]
			}
		default:
			detail = "no release and no build recipe"
		}
		switch {
		case err != nil:
			item.State, item.Detail = "failed", err.Error()
		case ok:
			item.State, item.Detail = "added", ""
		default:
			item.State, item.Detail = "failed", detail
		}
	}
}

// applyFiles streams the missing files from the source device as one tar
// archive; the device keeps every file it already has.
func (s *setupLinux) applyFiles(r *SetupReport) {
	var files []string
	for _, item := range r.Items {
		if item.Kind == "file" && item.State == "missing" {
			files = append(files, trimHome(item.Name))
		}
	}
	if len(files) == 0 || r.Source == r.Device {
		return
	}
	quoted := make([]string, len(files))
	var check strings.Builder
	for i, f := range files {
		quoted[i] = "'" + f + "'"
		fmt.Fprintf(&check, "[ -e \"$HOME\"/'%s' ] && echo 'done=~/%s'\n", f, f)
	}
	pack := "cd \"$HOME\" && COPYFILE_DISABLE=1 tar -cf - -- " + strings.Join(quoted, " ")
	unpack := "cd \"$HOME\" && if tar --version 2>/dev/null | grep -q GNU; then tar --skip-old-files -xf -; else tar -xkf -; fi"
	failure := "not copied from " + r.Source
	if err := s.copyFiles(r.Source, r.Device, pack, unpack); err != nil {
		failure = err.Error()
	}
	done, _ := s.runMarked(r.Device, check.String())
	markSetup(r, "file", done, failure)
}

func (s *setupLinux) copyFiles(source, device, pack, unpack string) error {
	producer, err := s.fleet.shellOn(source, pack)
	if err != nil {
		return err
	}
	consumer, err := s.fleet.shellOn(device, unpack)
	if err != nil {
		return err
	}
	if _, _, _, err := pipeThrough(producer, consumer); err != nil {
		return fmt.Errorf("copy the files: %v", err)
	}
	return nil
}

// refreshPackageLists reads the package sources again before anything is
// judged available, so a package from a source a rebuild just put in
// place is installed. Debian only, and only with sudo.
func (s *setupLinux) refreshPackageLists(r *SetupReport, o setupObserved) {
	missing := slices.ContainsFunc(r.Items, func(i SetupItem) bool { return i.Kind == "package" && i.State == "missing" })
	if r.System != "debian" || !o.sudo || !missing {
		return
	}
	s.run(r.Device, "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null 2>&1 || true\n", setupInstallTime)
}

// leaveWorkbench marks the items a move leaves out as skipped, so apply
// installs none of them; one already there stays ok.
func leaveWorkbench(r *SetupReport, workbench []SetupItemRef) {
	for i := range r.Items {
		item := &r.Items[i]
		if item.State == "ok" {
			continue
		}
		if slices.ContainsFunc(workbench, func(w SetupItemRef) bool { return w.Kind == item.Kind && w.Name == item.Name }) {
			item.State = "skipped"
			item.Detail = fmt.Sprintf("%s; carry = [\"%s\"] in its entry brings it", setupNotCarried, item.Name)
		}
	}
}

// applyLeaving adds everything check lists as missing, leaving out what
// workbench names (a rebuild: a move carries the device's job, not its
// workbench).
func (s *setupLinux) applyLeaving(device, like string, workbench []SetupItemRef) (*SetupReport, error) {
	source := cmpOr(like, device)
	file, path, err := s.load(source)
	if err != nil {
		return nil, err
	}
	o, err := s.observe(device, file.Files, setupPrograms(file))
	if err != nil {
		return nil, err
	}
	r := setupPlan(device, source, path, file, o)
	leaveWorkbench(r, workbench)
	s.refreshPackageLists(r, o)
	s.resolve(r, true)
	r.Executed = true
	// Before the package sources' installs, so those see only their own.
	s.applyDownloaded(r, o)
	s.applyPackages(r, o)
	s.applyMise(r, o)
	// Before mise installs anything: the fleet file's files may have put
	// its settings back already.
	s.applyMiseSettings(r, workbench)
	s.applyLanguages(r, o)
	s.applyRuntimes(r)
	s.applyShell(r)
	s.applyRepos(r)
	s.applyTools(r)
	s.applyFiles(r)
	if slices.ContainsFunc(r.Items, func(i SetupItem) bool {
		return i.Kind == "file" && i.Name == "~/.config/mise/config.toml" && i.State == "added"
	}) {
		s.applyMiseSettings(r, workbench)
	}
	// After the files: a mise settings file put back may set the defaults.
	s.applyRuntimeDefaults(r)
	finishSetup(r)
	return r, nil
}

// ---------------------------------------------------------------- command line

// setupLinuxArgs are lmice setup's words on Linux: the subcommand, --like,
// confirm's names and --for, and the hidden --leave-workbench of a
// rebuild's setup step.
type setupLinuxArgs struct {
	sub, like, system string
	forGiven          bool
	names             []string
	workbench         bool
}

func parseSetupLinux(rest []string) (setupLinuxArgs, error) {
	var a setupLinuxArgs
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		value := func(flag string) (string, error) {
			if v, ok := strings.CutPrefix(w, flag+"="); ok {
				return v, nil
			}
			if i+1 >= len(rest) {
				return "", cli.UsageError(fmt.Sprintf("lmice setup: %s needs a value", flag))
			}
			i++
			return rest[i], nil
		}
		var err error
		switch {
		case w == "--like" || strings.HasPrefix(w, "--like="):
			a.like, err = value("--like")
		case a.sub == "confirm" && (w == "--for" || strings.HasPrefix(w, "--for=")):
			a.system, err = value("--for")
			a.forGiven = true
		case w == "--leave-workbench":
			a.workbench = true
		case a.sub == "" && (w == "save" || w == "apply" || w == "confirm"):
			a.sub = w
		case a.sub == "confirm" && (!strings.HasPrefix(w, "-") || w == "-"):
			a.names = append(a.names, w)
		default:
			return a, cli.UsageError(fmt.Sprintf("lmice setup: unexpected %q; lmice setup [save|apply|confirm NAME... --for SYSTEM|windows DIR] [-d DEVICE] [--like DEVICE]", w))
		}
		if err != nil {
			return a, err
		}
	}
	switch {
	case a.sub == "confirm" && len(a.names) == 0:
		return a, cli.UsageError("lmice setup confirm NAME[=OTHER]... --for SYSTEM: name the packages to confirm")
	case a.sub == "confirm" && !a.forGiven:
		return a, cli.UsageError("lmice setup confirm NAME[=OTHER]... --for SYSTEM: --for (arch or debian) is required")
	case a.workbench && (a.sub != "apply" || a.like == ""):
		return a, cli.UsageError("lmice setup apply --leave-workbench takes --like ROLE (a rebuild's setup step)")
	}
	return a, nil
}

// runSetupLinux is lmice setup on Linux.
func runSetupLinux(opts cli.Options, out io.Writer) error {
	a, err := parseSetupLinux(opts.Rest)
	if err != nil {
		return err
	}
	if opts.Fleet {
		return cli.UsageError("lmice setup reads one device: -d DEVICE (this device when left out)")
	}
	s := newSetupLinux(opts.Config)
	this := s.fleet.this
	device := this
	if n := len(opts.Devices); n > 0 {
		device = opts.Devices[n-1]
	}
	switch a.sub {
	case "":
		r, err := s.check(device, a.like)
		if err != nil {
			return bareError{err}
		}
		return setupEmit(opts, out, r, textSetup(r, this))
	case "save":
		return s.runSave(opts, out, device)
	case "confirm":
		return s.runConfirm(opts, out, device, a)
	}
	if a.workbench {
		return s.runRebuildStep(opts, out, device, a.like)
	}
	return s.runApply(opts, out, device, a.like, this)
}

// setupAsk asks question: execute, or the error the command ends with
// after it shows its plan (nil under -n).
func setupAsk(opts cli.Options, question string) (bool, error) {
	switch err := cli.Approve(opts, question); {
	case err == nil:
		return true, nil
	case errors.Is(err, cli.ErrPlanned):
		return false, nil
	case errors.Is(err, cli.ErrNeedsApproval), errors.Is(err, cli.ErrDeclined):
		return false, cli.Answered{Err: err}
	default:
		return false, err
	}
}

func (s *setupLinux) runSave(opts cli.Options, out io.Writer, device string) error {
	plan, err := s.save(device, false)
	if err != nil {
		return bareError{err}
	}
	question := fmt.Sprintf("Save the setup of %s (%d packages, %d flatpaks, %d tools, %d repositories, %d files)? The old file is kept as a backup.", plan.Device, plan.Packages, plan.Flatpaks, plan.Tools, plan.Repos, plan.Files)
	execute, unanswered := setupAsk(opts, question)
	report := plan
	if execute {
		defer func() { changes.RecordApproved("setup.save", question, err) }()
		if report, err = s.save(device, true); err != nil {
			return bareError{err}
		}
	}
	if err = setupEmit(opts, out, report, textSetupSave(report)); err != nil {
		return err
	}
	if report.Success != nil && !*report.Success {
		err = bareError{errors.New("saving the setup file failed")}
		return err
	}
	return unanswered
}

func (s *setupLinux) runConfirm(opts cli.Options, out io.Writer, device string, a setupLinuxArgs) error {
	plan, err := s.confirm(device, a.system, a.names, false)
	if err != nil {
		return bareError{err}
	}
	report, unanswered := plan, error(nil)
	if plan.Success == nil {
		question := fmt.Sprintf("Confirm for %s: %s?", a.system, plan.Detail)
		var execute bool
		execute, unanswered = setupAsk(opts, question)
		if execute {
			defer func() { changes.RecordApproved("setup.confirm", question, err) }()
			if report, err = s.confirm(device, a.system, a.names, true); err != nil {
				return bareError{err}
			}
		}
	}
	if err = setupEmit(opts, out, report, textSetupConfirm(report)); err != nil {
		return err
	}
	if report.Success != nil && !*report.Success {
		err = bareError{errors.New("confirming the names failed")}
		return err
	}
	return unanswered
}

func (s *setupLinux) runApply(opts cli.Options, out io.Writer, device, like, this string) error {
	plan, err := s.check(device, like)
	if err != nil {
		return bareError{err}
	}
	if plan.Counts.Missing == 0 {
		return setupEmit(opts, out, plan, textSetup(plan, this))
	}
	whose := "its own setup"
	if plan.Source != plan.Device {
		whose = "the setup of " + plan.Source
	}
	question := fmt.Sprintf("Add %d missing item(s) to %s from %s? Nothing is removed or overwritten.", plan.Counts.Missing, plan.Device, whose)
	execute, unanswered := setupAsk(opts, question)
	if !execute {
		if err := setupEmit(opts, out, plan, textSetup(plan, this)); err != nil {
			return err
		}
		return unanswered
	}
	defer func() { changes.RecordApproved("setup.apply", question, err) }()
	fmt.Fprintf(os.Stderr, "Applying the setup to %s…\n", plan.Device)
	report, err := s.applyLeaving(device, like, nil)
	if err != nil {
		return bareError{err}
	}
	if err = setupEmit(opts, out, report, textSetup(report, this)); err != nil {
		return err
	}
	if report.Counts.Failed > 0 {
		err = bareError{errors.New("some items could not be added; the rest are in place")}
	}
	return err
}

// runRebuildStep is a rebuild's setup step (the Rust part's fleet
// rebuild, run from the controller): apply from role's setup file, the
// parts a move leaves out (lmice inventory carried ROLE's workbench)
// skipped. The rebuild was approved; this asks again only without -y.
func (s *setupLinux) runRebuildStep(opts cli.Options, out io.Writer, device, role string) error {
	question := fmt.Sprintf("Add what %s lacks of the setup of %s, leaving out its workbench? Nothing is removed or overwritten.", device, role)
	execute, unanswered := setupAsk(opts, question)
	if !execute {
		return cmpErr(unanswered, cli.ErrPlanned)
	}
	workbench := carriedSetup(role, loadMoveContext(role)).Workbench
	report, err := s.applyLeaving(device, role, workbench)
	if err != nil {
		return bareError{err}
	}
	return setupEmit(opts, out, report, textSetup(report, s.fleet.this))
}

// trimHome is Rust's trim_start_matches("~/").
func trimHome(path string) string {
	for strings.HasPrefix(path, "~/") {
		path = path[2:]
	}
	return path
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// setupLinuxHere: lmice setup is the Linux one here (not lmice.exe's, not
// a Mac's).
func setupLinuxHere() bool { return !platform.GoOnly() }
