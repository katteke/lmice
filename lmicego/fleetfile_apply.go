package main

// `lmice fleet apply`: stage and install declared files (leaving foreign-OS
// paths out, regenerating boot menu / initramfs when needed), converge
// integrations, apps, user/system units, folders, compose stacks, HTTPS,
// tailscale serve, WireGuard, firewall rules, and timers.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

const fleetInstallScript = `set -eu
t=$(mktemp -d); c=$(mktemp); trap 'rm -rf "$t" "$c"' 0
tar -xf - -C "$t"
stamp=$(date +%Y%m%d-%H%M%S)
cd "$t"
find . -type f | sort | while IFS= read -r f; do
  dst="/${f#./}"
  if why=$(foreign "$dst"); then echo "foreign=$dst|$why"; continue; fi
  case "$dst" in "$HOME"/*) s= ;; *) s='sudo -n' ;; esac
  if [ -f "$dst" ]; then
    $s cmp -s "$f" "$dst" && continue
    $s cp -p "$dst" "$dst.bak-fleet-$stamp"
    $s sh -c 'cat "$1" > "$2"' _ "$f" "$dst"
  else
    $s mkdir -p "$(dirname "$dst")"
    $s install -m "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" "$f" "$dst"
  fi
  echo "changed=$dst"
  echo "$dst" >> "$c"
done
`

type fleetForeignRule struct {
	paths    []string
	programs []string
	whose    string
}

var fleetForeignRules = []fleetForeignRule{
	{
		paths: []string{
			"/etc/apt/",
			"/usr/share/keyrings/",
			"/var/lib/extrepo/",
			"/etc/initramfs-tools/",
			"/etc/cryptsetup-initramfs/",
			"/etc/network/",
			"/etc/timezone",
		},
		programs: []string{"dpkg"},
		whose:    "Debian's",
	},
	{paths: []string{"/etc/netplan/"}, programs: []string{"netplan"}, whose: "netplan's"},
	{paths: []string{"/etc/apparmor.d/"}, programs: []string{"apparmor_parser"}, whose: "AppArmor's"},
	{
		paths:    []string{"/etc/pacman.conf", "/etc/pacman.d/", "/etc/mkinitcpio.conf", "/etc/mkinitcpio.d/"},
		programs: []string{"pacman"},
		whose:    "Arch's",
	},
	{
		paths:    []string{"/etc/default/grub", "/etc/default/grub.d/"},
		programs: []string{"update-grub", "grub-mkconfig", "grub2-mkconfig"},
		whose:    "GRUB's",
	},
}

func fleetForeignScript() string {
	var b strings.Builder
	b.WriteString("foreign() {\n  case \"$1\" in\n")
	for _, r := range fleetForeignRules {
		pats := make([]string, len(r.paths))
		for i, p := range r.paths {
			if strings.HasSuffix(p, "/") {
				pats[i] = p + "*"
			} else {
				pats[i] = p
			}
		}
		haves := make([]string, len(r.programs))
		for i, prog := range r.programs {
			haves[i] = fmt.Sprintf("command -v %s >/dev/null 2>&1", prog)
		}
		fmt.Fprintf(&b, "    %s) %s || { echo \"%s: no %s here\"; return 0; } ;;\n",
			strings.Join(pats, "|"), strings.Join(haves, " || "), r.whose, strings.Join(r.programs, ", "))
	}
	b.WriteString("  esac\n  return 1\n}\n")
	return b.String()
}

func fleetForeignSummary(output string) string {
	byWhy := map[string][]string{}
	for _, line := range splitRustLines(output) {
		rest, ok := strings.CutPrefix(line, "foreign=")
		if !ok {
			continue
		}
		p, why, ok := strings.Cut(rest, "|")
		if ok {
			byWhy[why] = append(byWhy[why], p)
		}
	}
	keys := make([]string, 0, len(byWhy))
	for k := range byWhy {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("left out (%s): %s", k, strings.Join(byWhy[k], ", "))
	}
	return strings.Join(parts, "; ")
}

type fleetRegenRule struct {
	prefixes []string
	what     string
	tools    [][2]string
}

var fleetRegenRules = []fleetRegenRule{
	{
		prefixes: []string{"/etc/default/grub"},
		what:     "the boot menu",
		tools: [][2]string{
			{"update-grub", "update-grub"},
			{"grub-mkconfig", "grub-mkconfig -o /boot/grub/grub.cfg"},
			{"grub2-mkconfig", "grub2-mkconfig -o /boot/grub2/grub.cfg"},
		},
	},
	{
		prefixes: []string{
			"/etc/initramfs-tools/",
			"/etc/cryptsetup-initramfs/",
			"/etc/crypttab",
			"/etc/modprobe.d/",
			"/etc/mkinitcpio.conf",
			"/etc/mkinitcpio.d/",
			"/etc/dracut.conf",
		},
		what: "the initramfs",
		tools: [][2]string{
			{"update-initramfs", "update-initramfs -u"},
			{"omarchy-boot-rebuild", "omarchy-boot-rebuild"},
			{"limine-mkinitcpio", "limine-mkinitcpio"},
			{"mkinitcpio", "mkinitcpio -P"},
			{"dracut", "dracut --force"},
		},
	},
}

func fleetRegenerations(paths []string) []string {
	var out []string
	for _, r := range fleetRegenRules {
		matched := false
		for _, p := range paths {
			for _, prefix := range r.prefixes {
				if strings.HasPrefix(p, prefix) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			continue
		}
		steps := make([]string, len(r.tools))
		for i, t := range r.tools {
			steps[i] = t[1]
		}
		out = append(out, fmt.Sprintf("%s (%s)", r.what, strings.Join(steps, ", or ")))
	}
	return out
}

func fleetRegenerateScript() string {
	var b strings.Builder
	for _, r := range fleetRegenRules {
		pats := make([]string, len(r.prefixes))
		for i, p := range r.prefixes {
			pats[i] = strings.ReplaceAll(p, ".", `\.`)
		}
		fmt.Fprintf(&b, "if grep -Eq '^(%s)' \"$c\"; then\n  ", strings.Join(pats, "|"))
		toolNames := make([]string, len(r.tools))
		for i, t := range r.tools {
			toolNames[i] = t[0]
			fmt.Fprintf(&b, "if command -v %s >/dev/null 2>&1; then if o=$(sudo -n %s 2>&1); then echo 'regenerated=%s'; else echo \"regenfail=%s: $(printf '%%s' \"$o\" | tail -n 1)\"; fi\n  el",
				t[0], t[1], t[1], t[1])
		}
		fmt.Fprintf(&b, "se echo 'regenfail=%s: no %s here'; fi\nfi\n", r.what, strings.Join(toolNames, ", "))
	}
	return b.String()
}

func fleetUserOf(home string) string {
	trimmed := strings.TrimRight(home, "/")
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}

func fleetRenameUser(text, from, to string) string {
	if from == "" || to == "" || from == to {
		return text
	}
	out := text
	pairs := [][2]string{
		{`"` + from + ":", `"` + to + ":"},
		{":" + from + `"`, ":" + to + `"`},
		{"User=" + from + "\n", "User=" + to + "\n"},
		{"Group=" + from + "\n", "Group=" + to + "\n"},
		{"-g " + from + " ", "-g " + to + " "},
		{"-o " + from + " ", "-o " + to + " "},
		{"root:" + from + " ", "root:" + to + " "},
		{from + ":" + from, to + ":" + to},
	}
	for _, p := range pairs {
		out = strings.ReplaceAll(out, p[0], p[1])
	}
	return out
}

func fleetStage(dir string, spec fleetfile.Device, targetHome, login, into string, drill bool) (int, []string, error) {
	count := 0
	var skipped []string
	sourceLogin, _, hasLogin := strings.Cut(spec.SSH, "@")
	preserveSSH := login == "" || !hasLogin || sourceLogin != login

	for _, it := range fleetItems(spec) {
		if drill && (strings.HasSuffix(it.InRepo, "/linuxmice/setup.toml") || strings.HasSuffix(it.InRepo, "/linuxmice/fleet.toml")) {
			continue
		}
		source := filepath.Join(dir, filepath.FromSlash(it.InRepo))
		if _, err := os.Stat(source); err != nil {
			continue
		}
		abs := it.OnDevice
		if rest, ok := strings.CutPrefix(abs, "~/"); ok {
			abs = targetHome + "/" + rest
		}
		for _, file := range fleetWalk(source) {
			rel, err := filepath.Rel(source, file)
			if err != nil {
				rel = ""
			}
			var dest string
			if rel == "." || rel == "" {
				dest = abs
			} else {
				dest = abs + "/" + filepath.ToSlash(rel)
			}
			if preserveSSH && (dest == "/etc/ssh/sshd_config" || strings.HasPrefix(dest, "/etc/ssh/sshd_config.d/") || dest == "/etc/ssh/sshd_config.d") {
				skipped = append(skipped, dest)
				continue
			}
			var target string
			if rel == "." || rel == "" {
				target = filepath.Join(into, filepath.FromSlash(strings.TrimLeft(abs, "/")))
			} else {
				target = filepath.Join(into, filepath.FromSlash(strings.TrimLeft(abs, "/")), rel)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return 0, nil, err
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return 0, nil, err
			}
			if utf8.Valid(raw) && spec.Home != "" && spec.Home != targetHome {
				text := strings.ReplaceAll(string(raw), spec.Home, targetHome)
				text = fleetRenameUser(text, fleetUserOf(spec.Home), fleetUserOf(targetHome))
				raw = []byte(text)
			}
			info, err := os.Stat(file)
			if err != nil {
				return 0, nil, err
			}
			if err := os.WriteFile(target, raw, info.Mode().Perm()); err != nil {
				return 0, nil, err
			}
			_ = os.Chmod(target, info.Mode().Perm())
			count++
		}
	}
	return count, skipped, nil
}

func fleetPutFiles(dir string, spec fleetfile.Device, target string, drill bool) (string, error) {
	idOut, err := fleetRunQuick(target, `id -un && printf '%s' "$HOME"`)
	if err != nil {
		return "", err
	}
	login, targetHome, ok := strings.Cut(strings.TrimSpace(idOut), "\n")
	if !ok {
		return "", errors.New("read target login and home")
	}
	staging, err := fleetTempDir("apply-" + target)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)

	count, skipped, err := fleetStage(dir, spec, targetHome, login, staging, drill)
	if err != nil {
		return "", err
	}
	sshNote := ""
	if len(skipped) > 0 {
		sshNote = fmt.Sprintf("; target SSH server policy preserved (different or unknown account); not installed: %s", strings.Join(skipped, ", "))
	}
	if count == 0 && len(skipped) > 0 {
		return "0 file(s) checked" + sshNote, nil
	}
	if count == 0 {
		return "", fmt.Errorf("nothing captured for %s yet: lmice fleet capture --device %s", spec.Name, spec.Name)
	}
	tarCmd := exec.Command("tar", "-cf", "-", "-C", staging, ".")
	tarCmd.Env = append(os.Environ(), "COPYFILE_DISABLE=1")
	var archive, tarErr bytes.Buffer
	tarCmd.Stdout = &archive
	tarCmd.Stderr = &tarErr
	if err := tarCmd.Run(); err != nil {
		return "", fmt.Errorf("packing: %s", strings.TrimSpace(tarErr.String()))
	}

	output, err := fleetFeed(target, fleetForeignScript()+fleetInstallScript+fleetRegenerateScript(), archive.Bytes())
	if err != nil {
		return "", err
	}
	leftOut := fleetForeignSummary(output)
	if leftOut != "" {
		leftOut = "; " + leftOut
	}
	var failed, made []string
	for _, line := range splitRustLines(output) {
		if msg, ok := strings.CutPrefix(line, "regenfail="); ok {
			failed = append(failed, msg)
		} else if step, ok := strings.CutPrefix(line, "regenerated="); ok {
			made = append(made, step)
		}
	}
	if len(failed) > 0 {
		return "", fmt.Errorf("%d file(s) checked; %s; not made again: %s%s%s",
			count, fleetSummary(output, "changed="), strings.Join(failed, "; "), sshNote, leftOut)
	}
	madeNote := ""
	if len(made) > 0 {
		madeNote = "; then " + strings.Join(made, ", ")
	}
	return fmt.Sprintf("%d file(s) checked; %s%s%s%s", count, fleetSummary(output, "changed="), madeNote, leftOut, sshNote), nil
}

func fleetFilesStep(dir string, spec fleetfile.Device, target string, drill bool, runner *fleetRunner) {
	if len(fleetItems(spec)) == 0 {
		runner.skip("files", "its entry declares no lmice settings or files")
	} else {
		runner.step("files", func() (string, error) {
			return fleetPutFiles(dir, spec, target, drill)
		})
	}
}

// --- Compose ---

const (
	fleetComposeSettled = `lm_ids() { if [ $# -eq 0 ]; then $D ps -aq; else $D compose "$@" ps -aq; fi 2>/dev/null </dev/null; }
lm_counts() { for id in $(lm_ids "$@"); do echo "$id $($D inspect -f '{{.RestartCount}}' "$id" 2>/dev/null </dev/null)"; done; }
lm_settled() {
  n=$1; shift; lm_bad=
  for id in $(lm_ids "$@"); do
    info=$($D inspect -f '{{.State.Status}} {{.RestartCount}} {{.Name}}' "$id" 2>/dev/null </dev/null) || continue
    st=${info%% *}; rest=${info#* }; count=${rest%% *}; cname=${rest#* }; cname=${cname#/}
    was=$(printf '%s\n' "$before" | grep "^$id " | cut -d' ' -f2)
    if [ "$st" = restarting ] || { [ -n "$was" ] && [ "$count" -gt "$was" ] 2>/dev/null; }; then
      why=$($D logs --tail 1 "$id" 2>&1 </dev/null | tr -d '\r' | grep -v '^[[:space:]]*$' | tail -n 1)
      echo "failed=$n: container $cname keeps restarting (state $st, $((count - ${was:-0})) restart(s) ${lm_span:-in ${LMICE_COMPOSE_SETTLE:-10} s})${why:+; its last log line: $why}"
      lm_bad=1
    fi
  done
  [ -n "$lm_bad" ] || echo "up=$n"
}
before=
`
	fleetFixImages = `lm_fix_images() {
  for f in "$@"; do sed -n "s/^[[:space:]]*image:[[:space:]]*\"\{0,1\}\(lmice-fix\/[a-z0-9._-]*:[A-Za-z0-9._-]*\).*/\1/p" "$f"; done | sort -u | while read -r i; do
    $D image inspect "$i" >/dev/null 2>&1 </dev/null && continue
    n=${i#lmice-fix/}; n=${n%%:*}; d="$HOME/.local/share/linuxmice/deps-fix/$n"
    if [ -f "$d/Dockerfile" ] && $D build -q -t "$i" "$d" >/dev/null 2>&1 </dev/null; then echo "built=$i"; else echo "nofix=$i"; fi
  done
}
`
)

func fleetComposeScript(entries []string) string {
	var b strings.Builder
	b.WriteString("D=\nif docker info >/dev/null 2>&1; then D=docker; elif sudo -n docker info >/dev/null 2>&1; then D=\"sudo -n docker\"; else echo \"error=docker does not answer here\"; exit 3; fi\n")
	b.WriteString(fleetFixImages)
	b.WriteString(fleetComposeSettled)
	var settled []string
	for i, entry := range entries {
		name, files, ok := fleetfile.ComposeEntry(entry)
		if !ok {
			continue
		}
		var checks, args, paths []string
		for _, f := range files {
			p := fleetDevicePath(f)
			checks = append(checks, fmt.Sprintf("{ [ -f %s ] || { echo %s; false; }; }", p, fleetShellPath(fmt.Sprintf("missing=%s: %s", name, f))))
			args = append(args, "-f "+p)
			paths = append(paths, p)
		}
		argStr := fmt.Sprintf("-p %s %s", name, strings.Join(args, " "))
		fmt.Fprintf(&b, "if %s; then lm_fix_images %s; if o=$($D compose %s up -d 2>&1 </dev/null); then ok_%d=1; before=\"$before\n$(lm_counts %s)\"; else echo \"failed=%s: $(printf '%%s\\n' \"$o\" | tr -d '\\r' | grep -v '^[[:space:]]*$' | tail -n 1)\"; fi; fi\n",
			strings.Join(checks, " && "), strings.Join(paths, " "), argStr, i, argStr, name)
		settled = append(settled, fmt.Sprintf("[ -n \"${ok_%d:-}\" ] && lm_settled %s %s\n", i, name, argStr))
	}
	b.WriteString("[ -n \"$(printf '%s' \"$before\" | tr -d '[:space:]')\" ] && sleep \"${LMICE_COMPOSE_SETTLE:-10}\"\n")
	for _, s := range settled {
		b.WriteString(s)
	}
	b.WriteString("true\n")
	return b.String()
}

func fleetComposeOutcome(entries []string, output string) (string, error) {
	rawLines := splitRustLines(output)
	lines := make([]string, len(rawLines))
	for i, l := range rawLines {
		lines[i] = strings.TrimSpace(l)
	}
	var notUp []string
	for _, entry := range entries {
		name, _, ok := fleetfile.ComposeEntry(entry)
		if !ok {
			notUp = append(notUp, fmt.Sprintf("%s: not NAME:FILE[,FILE]", entry))
			continue
		}
		if slices.Contains(lines, "up="+name) {
			continue
		}
		ours := func(key string) []string {
			prefix := key + name + ":"
			var vals []string
			for _, l := range lines {
				if rest, ok := strings.CutPrefix(l, prefix); ok {
					vals = append(vals, strings.TrimSpace(rest))
				}
			}
			return vals
		}
		missing := ours("missing=")
		failed := ours("failed=")
		switch {
		case len(missing) > 0:
			notUp = append(notUp, fmt.Sprintf("%s: %s is missing", name, strings.Join(missing, ", ")))
		case len(failed) > 0:
			if failed[0] == "" {
				notUp = append(notUp, name+": docker compose up failed")
			} else {
				notUp = append(notUp, fmt.Sprintf("%s: %s", name, failed[0]))
			}
		default:
			notUp = append(notUp, name+": the step gave no answer for it")
		}
	}
	hasBuilt := false
	for _, l := range lines {
		if img, ok := strings.CutPrefix(l, "nofix="); ok {
			notUp = append(notUp, img+": no Dockerfile kept to build it again")
		}
		if strings.HasPrefix(l, "built=") {
			hasBuilt = true
		}
	}
	said := "up: " + fleetSummary(output, "up=")
	if hasBuilt {
		said += "; built again from its kept Dockerfile: " + fleetSummary(output, "built=")
	}
	if len(notUp) > 0 {
		return "", fmt.Errorf("%s; not up: %s", said, strings.Join(notUp, "; "))
	}
	return said, nil
}

// --- Units, user mapping, and folders ---

const (
	fleetUnitsSettleSeconds = 60

	fleetUnitHere = `lm_files() { if command -v pacman >/dev/null 2>&1; then pacman -Qlq "$1"; elif command -v dpkg >/dev/null 2>&1; then dpkg -L "$1"; else false; fi 2>/dev/null </dev/null; }
lm_here() {
  if [ "$(sc show -p LoadState --value "$1")" != not-found ]; then units="$units $1"; return 0; fi
  p=${1%.*}; p=${p%%@*}; t=${1##*.}
  if ! f=$(lm_files "$p"); then echo "off=$1"; echo "result=$1|no such unit here, and no installed package $p ships one"; return 0; fi
  all=$(printf '%s\n' "$f" | grep "/systemd/$2/[^/@]*\.$t\$" | sed 's#.*/##' | sort -u)
  progs=$(printf '%s\n' "$f" | grep -E '/s?bin/[^/]+$' | sed 's#.*/##')
  same=
  for c in $all; do printf '%s\n' "$progs" | grep -qxF "${c%.*}" && same="$same $c"; done
  [ "$(echo $same | wc -w)" -eq 1 ] || same=$all
  if [ "$(echo $same | wc -w)" -eq 1 ]; then same=$(echo $same); echo "renamed=$1|$same|$p"; units="$units $same"; return 0; fi
  echo "off=$1"
  if [ -z "$all" ]; then echo "result=$1|no such unit here, and package $p ships none"
  else echo "result=$1|no such unit here, and package $p ships several: $(echo $all | sed 's/ /, /g')"; fi
}
`

	fleetUserHere = `lm_owner() { if command -v pacman >/dev/null 2>&1; then pacman -Qoq -- "$1"; elif command -v dpkg >/dev/null 2>&1; then dpkg -S "$1" | head -n 1 | cut -d: -f1; else false; fi 2>/dev/null </dev/null; }
lm_user() {
  usr=$(sc show -p User --value "$1") || usr=; grp=$(sc show -p Group --value "$1") || grp=
  nu=; ng=
  [ -n "$usr" ] && ! getent passwd "$usr" >/dev/null 2>&1 && nu=$usr
  [ -n "$grp" ] && ! getent group "$grp" >/dev/null 2>&1 && ng=$grp
  [ -n "$nu$ng" ] || return 0
  who=${nu:-$ng}; [ -n "$nu" ] && w="User=$nu" || w="Group=$ng"
  x=$(sc show -p ExecStart --value "$1" 2>/dev/null | sed -n 's/^{ path=\([^ ;]*\).*/\1/p' | head -n 1)
  pkg=; [ -n "$x" ] && { pkg=$(lm_owner "$x") || pkg=; }
  if [ -z "$pkg" ]; then echo "user=$1|$1 runs as $who ($w), which does not exist here; no installed package owns its program ${x:-(none)}"; return 0; fi
  made=$(lm_files "$pkg" | grep '/sysusers\.d/[^/]*\.conf$' | while IFS= read -r f; do awk '$1 == "u" || $1 == "u!" { print $2 }' "${LMICE_ROOT:-}$f"; done | sort -u)
  case $(echo $made | wc -w) in
    0) echo "user=$1|$1 runs as $who ($w), which does not exist here; package $pkg makes no user"; return 0 ;;
    1) ;;
    *) echo "user=$1|$1 runs as $who ($w), which does not exist here; package $pkg makes several: $(echo $made | sed 's/ /, /g')"; return 0 ;;
  esac
  new=$(echo $made)
  gid=$(getent passwd "$new" | cut -d: -f4); newg=$(getent group "$gid" | cut -d: -f1)
  if [ -z "$newg" ]; then echo "user=$1|$1 runs as $who ($w), which does not exist here; package $pkg makes $new, which is not made yet (systemd-sysusers)"; return 0; fi
  d="${LMICE_ROOT:-}/etc/systemd/system/$1.d"; f="$d/50-lmice-user.conf"
  body="[Service]"; [ -n "$nu" ] && body="$body
User=$new"; [ -n "$ng" ] && body="$body
Group=$newg"
  if [ -e "$f" ] && ! printf '%s\n' "$body" | cmp -s - "$f"; then $lr cp -p "$f" "$f.bak-$(date +%Y%m%d-%H%M%S)"; fi
  if ! { $lr mkdir -p "$d" && printf '%s\n' "$body" | $lr tee "$f" >/dev/null; }; then echo "user=$1|$1 runs as $who ($w), which does not exist here; package $pkg makes $new, but $f could not be written"; return 0; fi
  sc daemon-reload || true
  [ -n "$nu" ] && { lm_umap="${lm_umap:-} $nu=$new"; lm_gmap="${lm_gmap:-} $nu=$newg"; }
  [ -n "$ng" ] && lm_gmap="${lm_gmap:-} $ng=$newg"
  echo "usermap=$1|$1 runs as $new here: its unit says $w, which does not exist here, and package $pkg makes $new (${f#"${LMICE_ROOT:-}"})"
  seen=
  for p in $(sc show -p ReadWritePaths --value "$1" || true) $(sc show -p WorkingDirectory --value "$1" || true); do
    p=${p#-}; p=${p#+}; p=${p#!}
    case "$p" in *..*|/proc/*|/sys/*|/dev/*|/usr/*|/etc/*|/boot/*|/run/*) continue ;; /*/*) ;; *) continue ;; esac
    case " $seen " in *" $p "*) continue ;; esac; seen="$seen $p"
    [ -e "${LMICE_ROOT:-}$p" ] || continue
    n=0
    if [ -n "$nu" ]; then
      c=$($lr find "${LMICE_ROOT:-}$p" -xdev -nouser | wc -l)
      [ "$c" -gt 0 ] && $lr find "${LMICE_ROOT:-}$p" -xdev -nouser -print0 | $lr xargs -0 -r chown -h "$new" && n=$((n + c))
    fi
    if [ -n "$ng" ]; then
      c=$($lr find "${LMICE_ROOT:-}$p" -xdev -nogroup | wc -l)
      [ "$c" -gt 0 ] && $lr find "${LMICE_ROOT:-}$p" -xdev -nogroup -print0 | $lr xargs -0 -r chgrp -h "$newg" && n=$((n + c))
    fi
    echo "owned=$1|$p|$n"
  done
}
`

	fleetDirsHere = `lm_mapped() { for m in $2; do [ "${m%%=*}" = "$1" ] && { echo "${m#*=}"; return 0; }; done; echo "$1"; }
lm_dirs() {
  while read -r p mode usr grp; do
    [ -n "$p" ] || continue
    d="${LMICE_ROOT:-}$p"
    $lr test -e "$d" </dev/null && continue
    nu=$usr; getent passwd "$nu" >/dev/null 2>&1 || nu=$(lm_mapped "$usr" "${lm_umap:-}")
    ng=$grp; getent group "$ng" >/dev/null 2>&1 || ng=$(lm_mapped "$grp" "${lm_gmap:-}")
    if ! getent passwd "$nu" >/dev/null 2>&1; then echo "dirfail=$p|its owner $usr has no user here, and no unit's user became another"; continue; fi
    getent group "$ng" >/dev/null 2>&1 || ng=$(id -gn "$nu" 2>/dev/null) || ng=$grp
    if $lr mkdir -p "$d" </dev/null && $lr chown "$nu:$ng" "$d" </dev/null && $lr chmod "$mode" "$d" </dev/null; then
      echo "made=$p|$mode|$nu:$ng"
    else
      echo "dirfail=$p|mkdir, chown or chmod failed"
    fi
  done
}
`
)

func fleetUserServices(spec fleetfile.Device, drill bool, gui string) []string {
	var services []string
	for _, svc := range spec.Services {
		if drill && slices.Contains(spec.NotInDrill, svc) {
			continue
		}
		services = append(services, svc)
	}
	if gui != "" && spec.Name == gui && !slices.Contains(services, "micedale") {
		services = append(services, "micedale")
	}
	return services
}

func fleetUserServicesScript(services []string, drill bool) string {
	var b strings.Builder
	b.WriteString("set -eu\nexport XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	if slices.Contains(services, "micedale") {
		fmt.Fprintf(&b, "u=\"$HOME/.config/systemd/user/micedale.service\"\nif [ ! -e \"$u\" ] && [ ! -e /usr/lib/systemd/user/micedale.service ]; then\n  mkdir -p \"${u%%/*}\"\n  cat > \"$u\" <<'LMICE_UNIT'\n%sLMICE_UNIT\nfi\n", micedaleUnit)
	}
	units := make([]string, len(services))
	for i, svc := range services {
		units[i] = svc + ".service"
	}
	b.WriteString("systemctl --user daemon-reload\n")
	b.WriteString(fleetStartUnitsScript("systemctl --user", strings.Join(units, " "), drill, nil))
	return b.String()
}

func fleetStartUnitsScript(systemctl, units string, drill bool, dirs []fleetfile.DirSpec) string {
	journalctl := strings.ReplaceAll(systemctl, "systemctl", "journalctl")
	testCmd := "test"
	if strings.HasPrefix(systemctl, "sudo -n ") {
		testCmd = "sudo -n test"
	}
	scope := "system"
	if strings.Contains(systemctl, "--user") {
		scope = "user"
	}
	lrVal := ""
	if strings.HasPrefix(systemctl, "sudo -n ") {
		lrVal = "sudo -n"
	}
	userHere := ""
	if scope == "system" {
		userHere = fmt.Sprintf("lr='%s'\n%sfor u in $units; do lm_user \"$u\" || true; done\n", lrVal, fleetUserHere)
	}
	dirsPart := ""
	if len(dirs) > 0 {
		dirLines := make([]string, len(dirs))
		for i, d := range dirs {
			dirLines[i] = fmt.Sprintf("%s %s %s %s", d.Path, d.Mode, d.User, d.Group)
		}
		lrLine := ""
		if userHere == "" {
			lrLine = fmt.Sprintf("lr='%s'\n", lrVal)
		}
		dirsPart = fmt.Sprintf("%s%slm_dirs <<'LMICE_DIRS'\n%s\nLMICE_DIRS\n", lrLine, fleetDirsHere, strings.Join(dirLines, "\n"))
	}
	recordPart := "rec=\n"
	if drill {
		recordPart = fmt.Sprintf("rec=\"$HOME/.local/state/linuxmice/drill.enabled\"\nlm_rec() { mkdir -p \"${rec%%/*}\" && { grep -qxF \"%s|$1\" \"$rec\" 2>/dev/null || echo \"%s|$1\" >> \"$rec\"; }; }\n", scope, scope)
	}
	return fmt.Sprintf(`sc() { %s "$@" </dev/null 2>/dev/null; }
%sunits=
for u in %s; do lm_here "$u" %s; done
%s%s%sbad=
lm_enabled() { sc list-unit-files --no-legend --no-pager --state=enabled | while read -r n _; do echo "$n"; done; }
before=; [ -z "$rec" ] || before=$(lm_enabled || true)
for u in $units; do
  if sc enable "$u" >/dev/null; then
    sc start --no-block "$u" >/dev/null || bad="$bad $u"
  else
    bad="$bad $u"
  fi
done
if [ -n "$rec" ]; then
  for n in $(lm_enabled || true); do
    printf '%%s\n' "$before" | grep -qxF -- "$n" || lm_rec "$n" || true
  done
fi
state() { sc show -p ActiveState -p SubState -p Result -p Job -p InactiveExitTimestampMonotonic "$1" | tr '\n' ' '; }
failed_dep() {
  ds=$(sc show -p Requires -p BindsTo -p Requisite --value "$1" | tr ' ' '\n' | grep .) || true
  for d in $ds; do [ "$(sc show -p ActiveState --value "$d")" = failed ] && { echo "$d"; return 0; }; done
  [ "${2:-0}" -lt 1 ] || return 1
  for d in $ds; do failed_dep "$d" 1 && return 0; done
  return 1
}
get() { v=${2#* $1=}; [ "$v" = "$2" ] && v=; printf '%%s' "${v%%%% *}"; }
why() {
  echo "off=$1"
  r=$(sc show -p Result --value "$1" || true); echo "result=$1|$r"
  sc show -p EnvironmentFiles "$1" | sed -n 's/^EnvironmentFiles=\(.*\) (ignore_errors=no)$/\1/p' | while IFS= read -r f; do
    %s -e "$f" </dev/null 2>/dev/null && continue
    case "$f" in "$HOME"/*) f="~${f#"$HOME"}" ;; esac
    echo "envfile=$1|$f"
  done
  lines=$(%s -u "$1" -n 50 -o cat --no-pager </dev/null 2>/dev/null) || true
  own=
  while IFS= read -r l; do
    case "$l" in
      ""|"$1: "*|'Starting '*|'Started '*|'Stopping '*|'Stopped '*|'Finished '*|'Reloading '*|'Reloaded '*|'Failed to start '*|'Dependency failed for '*|'Start request repeated'*|'Failed with result'*|'Failed to load environment files'*|'Failed to run '*|'Failed to spawn'*|'Main process exited'*|'Scheduled restart job'*|'Consumed '*|'Deactivated successfully'*) ;;
      *) own=$l ;;
    esac
  done <<LMICE_LOG
$lines
LMICE_LOG
  [ -z "$own" ] || echo "log=$1|$own"
  printf '%%s\n' "$lines" | grep . | tail -n 3 | while IFS= read -r l; do [ "$l" = "$own" ] || echo "log=$1|$l"; done
}
i=0
while [ "$i" -lt %d ]; do
  busy=
  for u in $units; do case "$(state "$u")" in *ActiveState=activating*|*Job=[0-9]*) busy=1 ;; esac; done
  [ -z "$busy" ] && break
  sleep 1; i=$((i+1))
done
for u in $units; do
  case " $bad " in *" $u "*) echo "off=$u"; echo "result=$u|could not be enabled"; continue ;; esac
  s=" $(state "$u") "
  a=$(get ActiveState "$s"); sub=$(get SubState "$s"); r=$(get Result "$s"); j=$(get Job "$s"); ran=$(get InactiveExitTimestampMonotonic "$s")
  case "$a" in
    active|reloading) echo "on=$u" ;;
    inactive)
      if [ -n "$j" ]; then echo "waiting=$u"
      elif [ "$r" != success ]; then why "$u"
      elif d=$(failed_dep "$u"); then echo "off=$u"; echo "result=$u|failed because $d failed"
      elif [ "$ran" = 0 ] && [ "$(sc show -p ConditionResult --value "$u")" = no ]; then echo "skipped=$u"
      elif [ "$ran" = 0 ]; then echo "off=$u"; echo "result=$u|never started"
      else echo "on=$u"; fi ;;
    activating) if [ "$sub" = auto-restart ] || [ "$r" != success ]; then why "$u"; else echo "starting=$u"; fi ;;
    *) why "$u" ;;
  esac
done
`, systemctl, fleetUnitHere, units, scope, userHere, dirsPart, recordPart, testCmd, journalctl, fleetUnitsSettleSeconds)
}

func fleetUnitsStarted(output string, missing func(path string) string) (string, error) {
	lines := splitRustLines(output)
	said := "on: " + fleetSummary(output, "on=")

	ofUnit := func(unit, key string) []string {
		prefix := key + unit + "|"
		var vals []string
		for _, l := range lines {
			if rest, ok := strings.CutPrefix(l, prefix); ok {
				if v := strings.TrimSpace(rest); v != "" {
					vals = append(vals, v)
				}
			}
		}
		return vals
	}

	var offUnits []string
	var offSaid []string
	for _, l := range lines {
		unit, ok := strings.CutPrefix(l, "off=")
		if !ok {
			continue
		}
		offUnits = append(offUnits, unit)
		var why []string
		for _, res := range ofUnit(unit, "result=") {
			if strings.Contains(res, " ") {
				why = append(why, res)
			} else {
				why = append(why, "failed, Result="+res)
			}
		}
		why = append(why, ofUnit(unit, "user=")...)
		for _, p := range ofUnit(unit, "envfile=") {
			why = append(why, fmt.Sprintf("its EnvironmentFile %s is %s", p, missing(p)))
		}
		if logs := ofUnit(unit, "log="); len(logs) > 0 {
			why = append(why, "log: "+strings.Join(logs, " / "))
		}
		if len(why) == 0 {
			offSaid = append(offSaid, unit)
		} else {
			offSaid = append(offSaid, fmt.Sprintf("%s (%s)", unit, strings.Join(why, "; ")))
		}
	}

	var renamed []string
	for _, l := range lines {
		if rest, ok := strings.CutPrefix(l, "renamed="); ok {
			parts := strings.SplitN(rest, "|", 3)
			if len(parts) == 3 {
				renamed = append(renamed, fmt.Sprintf("%s is %s here (package %s)", parts[0], parts[1], parts[2]))
			}
		}
	}
	if len(renamed) > 0 {
		said += "; named differently: " + strings.Join(renamed, ", ")
	}

	var mapped []string
	for _, l := range lines {
		rest, ok := strings.CutPrefix(l, "usermap=")
		if !ok {
			continue
		}
		unit, desc, ok := strings.Cut(rest, "|")
		if !ok {
			continue
		}
		var owned []string
		for _, ol := range ofUnit(unit, "owned=") {
			if p, count, ok := strings.Cut(ol, "|"); ok {
				owned = append(owned, fmt.Sprintf("%s (%s file(s) given its user)", p, count))
			}
		}
		if len(owned) == 0 {
			mapped = append(mapped, desc)
		} else {
			mapped = append(mapped, fmt.Sprintf("%s; its data: %s", desc, strings.Join(owned, ", ")))
		}
	}
	if len(mapped) > 0 {
		said += "; user here: " + strings.Join(mapped, "; ")
	}

	var unmapped []string
	for _, l := range lines {
		rest, ok := strings.CutPrefix(l, "user=")
		if !ok {
			continue
		}
		unit, why, ok := strings.Cut(rest, "|")
		if ok && !slices.Contains(offUnits, unit) {
			unmapped = append(unmapped, why)
		}
	}
	if len(unmapped) > 0 {
		said += "; user missing: " + strings.Join(unmapped, "; ")
	}

	var made []string
	for _, l := range lines {
		if rest, ok := strings.CutPrefix(l, "made="); ok {
			parts := strings.SplitN(rest, "|", 3)
			if len(parts) == 3 {
				made = append(made, fmt.Sprintf("%s (%s, %s)", parts[0], parts[1], parts[2]))
			}
		}
	}
	if len(made) > 0 {
		said += "; folders made empty (their contents are not carried): " + strings.Join(made, ", ")
	}

	var unmade []string
	for _, l := range lines {
		if rest, ok := strings.CutPrefix(l, "dirfail="); ok {
			if p, why, ok := strings.Cut(rest, "|"); ok {
				unmade = append(unmade, fmt.Sprintf("%s (%s)", p, why))
			}
		}
	}
	if len(unmade) > 0 {
		said += "; folders not made: " + strings.Join(unmade, ", ")
	}

	hasPrefix := func(prefix string) bool {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return true
			}
		}
		return false
	}
	if hasPrefix("skipped=") {
		said += "; skipped by a condition in its unit file: " + fleetSummary(output, "skipped=")
	}
	if len(offSaid) > 0 {
		said += "; not starting: " + strings.Join(offSaid, ", ")
	}
	if hasPrefix("starting=") {
		said += "; still starting: " + fleetSummary(output, "starting=")
	}
	if hasPrefix("waiting=") {
		said += "; waiting for what they are ordered after (such as the tailnet, after tailscale up): " + fleetSummary(output, "waiting=")
	}
	if len(offUnits) > 0 || len(unmade) > 0 {
		return "", errors.New(said)
	}
	return said, nil
}

func fleetEnvFileMissing(spec fleetfile.Device, drill bool, path string) string {
	if slices.Contains(spec.Files, path) {
		return "missing"
	}
	if spec.Restore {
		return "missing: it comes from the backup"
	}
	who := "this rebuild"
	if drill {
		who = "a drill"
	}
	return fmt.Sprintf("missing: it comes from the backup, which %s does not restore (restore = false)", who)
}

// --- Firewall & Tailscale serve ---

const (
	fleetDockerNetworksScript = `dk=docker; docker info >/dev/null 2>&1 || dk='sudo -n docker'
$dk network ls -q 2>/dev/null | xargs -r $dk network inspect -f '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | sed 's/^/dnet=/'
`
	fleetDockerSubnetRule = `dk=docker; docker info >/dev/null 2>&1 || dk='sudo -n docker'
addnet() {
  n=$($dk network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$1" 2>/dev/null | tr ' ' '\n' | grep -m 1 '^[0-9.]*/[0-9]*$' || true)
  if [ -z "$n" ]; then echo "held=$(printf '%s' "$3" | sed "s#DOCKERNET#(Docker network $1)#g") ($(hostname) has no Docker network $1 yet: its compose project makes it)"; return 0; fi
  [ "$n" = "$2" ] || echo "docker=$1 is $n here, $2 on the source"
  add "$(printf '%s' "$3" | sed "s#DOCKERNET#$n#g")" "$4"
}
`
	fleetUFWDockerTailnet = "ufw route allow in on tailscale0 comment 'lmice-tailnet-to-containers'"
)

func fleetFirewallRule(line string) bool {
	rule := line
	if rest, ok := strings.CutPrefix(line, "ufw route "); ok {
		rule = "ufw " + rest
	}
	if !(strings.HasPrefix(rule, "ufw allow ") || strings.HasPrefix(rule, "ufw limit ") || strings.HasPrefix(rule, "ufw deny ")) {
		return false
	}
	return !strings.ContainsAny(line, "`$;|&><()\\\n")
}

func fleetBringUp(iface, target string, wireguard []string, netIface string) (string, bool) {
	isPrivate := iface == netIface || slices.Contains(wireguard, iface)
	if !isPrivate && (strings.HasPrefix(iface, "en") || strings.HasPrefix(iface, "eth") || strings.HasPrefix(iface, "wl")) {
		return "", false
	}
	switch {
	case iface == netIface || iface == "lmice0":
		return fmt.Sprintf("lmice net join --device %s", target), true
	case iface == "tailscale0":
		return "sudo tailscale up", true
	case isPrivate:
		return fmt.Sprintf("sudo systemctl enable --now wg-quick@%s", iface), true
	default:
		return fmt.Sprintf("bring up %s on %s", iface, target), true
	}
}

func fleetDockerNetworkName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	first := name[0]
	if !(first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= '0' && first <= '9') {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-", c) >= 0) {
			return false
		}
	}
	return true
}

func fleetIPv4Subnet(text string) bool {
	p, err := netip.ParsePrefix(text)
	return err == nil && p.Addr().Is4() && p.Bits() <= 32
}

func fleetDockerNetworksNamed(output string, rules []string) [][2]string {
	var named [][2]string
	for _, line := range splitRustLines(output) {
		rest, ok := strings.CutPrefix(line, "dnet=")
		if !ok {
			continue
		}
		words := strings.Fields(rest)
		if len(words) < 2 || !fleetDockerNetworkName(words[0]) {
			continue
		}
		name := words[0]
		for _, subnet := range words[1:] {
			if !fleetIPv4Subnet(subnet) {
				continue
			}
			for _, rule := range rules {
				if slices.Contains(strings.Split(rule, " "), subnet) {
					named = append(named, [2]string{name, subnet})
					break
				}
			}
		}
	}
	return named
}

func fleetFirewallScript(text, target string, wireguard []string, netIface string) (string, error) {
	lines := splitRustLines(text)
	sourceTailnet := ""
	for _, l := range lines {
		if tn, ok := strings.CutPrefix(l, "# tailnet "); ok {
			sourceTailnet = strings.TrimSpace(tn)
			break
		}
	}
	var b strings.Builder
	b.WriteString("set -eu\n" +
		"tn=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)\n" +
		"lan=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')\n" +
		"command -v ufw >/dev/null || if command -v apt-get >/dev/null; then sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw >/dev/null; else sudo -n pacman -S --needed --noconfirm ufw >/dev/null; fi\n" +
		"add() { r=\"$1\"\n" +
		"  [ -n \"$tn\" ] && r=$(printf '%s' \"$r\" | sed \"s#SOURCE_TAILNET#$tn#g\")\n" +
		"  case \"$r\" in *SOURCE_TAILNET*) echo \"held=$(printf '%s' \"$r\" | sed 's#SOURCE_TAILNET#(its tailnet address)#g') ($(hostname) has no tailnet address yet: sudo tailscale up)\"; return 0 ;; esac\n" +
		"  i=$(printf '%s' \"$r\" | sed -n 's/.* in on \\([^ ]*\\).*/\\1/p')\n" +
		"  if [ -n \"$i\" ] && [ ! -e \"/sys/class/net/$i\" ]; then\n" +
		"    if [ -n \"$2\" ]; then echo \"held=$r ($(hostname) has no $i yet: $2)\"; return 0; fi\n" +
		"    [ -n \"$lan\" ] && r=$(printf '%s' \"$r\" | sed \"s# in on $i # in on $lan #\")\n" +
		"  fi\n" +
		"  eval \"sudo -n $r\" >/dev/null 2>&1 && echo \"firewall=ok\" || echo \"firewall=refused: $r\"\n" +
		"}\n")

	var networks [][2]string
	for _, l := range lines {
		if rest, ok := strings.CutPrefix(l, "# docker "); ok {
			if name, subnet, ok := strings.Cut(rest, " "); ok {
				name, subnet = strings.TrimSpace(name), strings.TrimSpace(subnet)
				if fleetDockerNetworkName(name) && fleetIPv4Subnet(subnet) {
					networks = append(networks, [2]string{name, subnet})
				}
			}
		}
	}
	if len(networks) > 0 {
		b.WriteString(fleetDockerSubnetRule)
	}
	count := 0
	for _, line := range lines {
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		if !fleetFirewallRule(line) {
			return "", fmt.Errorf("firewall.rules: refused an unexpected line: %s", line)
		}
		if sourceTailnet != "" {
			line = strings.ReplaceAll(line, sourceTailnet, "SOURCE_TAILNET")
		}
		hint := ""
		if _, after, ok := strings.Cut(line, " in on "); ok {
			iface, _, _ := strings.Cut(after, " ")
			if h, private := fleetBringUp(iface, target, wireguard, netIface); private {
				hint = h
			}
		}
		var matchedNet [2]string
		hasNet := false
		for _, netPair := range networks {
			if slices.Contains(strings.Split(line, " "), netPair[1]) {
				matchedNet, hasNet = netPair, true
				break
			}
		}
		if hasNet {
			words := strings.Split(line, " ")
			for i, w := range words {
				if w == matchedNet[1] {
					words[i] = "DOCKERNET"
				}
			}
			fmt.Fprintf(&b, "addnet %s %s %s %s\n",
				fleetShellPath(matchedNet[0]), fleetShellPath(matchedNet[1]), fleetShellPath(strings.Join(words, " ")), fleetShellPath(hint))
		} else {
			fmt.Fprintf(&b, "add %s %s\n", fleetShellPath(line), fleetShellPath(hint))
		}
		count++
	}
	if sourceTailnet != "" {
		fmt.Fprintf(&b, "if sudo -n grep -qs ufw-docker-logging-deny /etc/ufw/after.rules; then add %s %s; fi\n",
			fleetShellPath(fleetUFWDockerTailnet), fleetShellPath("sudo tailscale up"))
	}
	fmt.Fprintf(&b, "sudo -n ufw status | grep -q '^Status: active' || echo 'firewall=ufw is not on yet: sudo ufw enable'\necho \"firewall=%d rules checked\"\n", count)
	return b.String(), nil
}

func fleetFirewallSummary(output string) string {
	var held, moved []string
	for _, line := range splitRustLines(output) {
		if h, ok := strings.CutPrefix(line, "held="); ok {
			held = append(held, h)
		} else if d, ok := strings.CutPrefix(line, "docker="); ok {
			moved = append(moved, d)
		}
	}
	said := fleetSummary(output, "firewall=")
	if len(moved) > 0 {
		said += "; rules follow their Docker network's subnet: " + strings.Join(moved, "; ")
	}
	if len(held) > 0 {
		said += "; held back, not opened on the LAN: " + strings.Join(held, "; ")
	}
	return said
}

func fleetServeScript(text string) (string, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return "", fmt.Errorf("tailscale-serve.json: %w", err)
	}
	if strings.Contains(text, "AllowFunnel") {
		return "", errors.New("tailscale-serve.json turns on Funnel (public internet); refused")
	}
	var b strings.Builder
	b.WriteString("set -eu\ns=; sudo -n true 2>/dev/null && s='sudo -n'\n")
	count := 0
	if web, ok := doc["Web"].(map[string]any); ok {
		keys := make([]string, 0, len(web))
		for k := range web {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, hostPort := range keys {
			idx := strings.LastIndex(hostPort, ":")
			if idx < 0 {
				continue
			}
			port, err := strconv.ParseUint(hostPort[idx+1:], 10, 16)
			if err != nil {
				continue
			}
			handlersMap, _ := web[hostPort].(map[string]any)
			handlers, _ := handlersMap["Handlers"].(map[string]any)
			root, _ := handlers["/"].(map[string]any)
			proxy, _ := root["Proxy"].(string)
			if proxy == "" {
				continue
			}
			if !strings.HasPrefix(proxy, "http://") || strings.ContainsAny(proxy, "' `$;") {
				return "", fmt.Errorf("tailscale-serve.json: refused target %s", proxy)
			}
			fmt.Fprintf(&b, "$s tailscale serve --bg --https=%d %s >/dev/null 2>&1 && echo serve=ok || echo 'serve=refused: %d'\n",
				port, fleetShellPath(proxy), port)
			count++
		}
	}
	fmt.Fprintf(&b, "echo \"serve=%d addresses checked\"\n", count)
	return b.String(), nil
}

// --- Drill timer / setting notices ---

func fleetDrillLeavesOffTimers(spec fleetfile.Device) string {
	var would []string
	for _, u := range spec.SystemServices {
		if strings.HasSuffix(u, ".timer") {
			would = append(would, u)
		}
	}
	for _, s := range spec.Schedules {
		would = append(would, fmt.Sprintf("lmice-%s (lmice %s schedule on)", s, s))
	}
	said := "a drill turns on no timers (no backups, notices or renewals from the copy)"
	if len(would) > 0 {
		said += "; a rebuild would turn on: " + strings.Join(would, ", ")
	}
	return said
}

func fleetDrillLeavesOffSettings(spec fleetfile.Device) string {
	var would []string
	for _, s := range spec.Settings {
		for _, o := range fleetfile.OwnSettings {
			if o.Name == s {
				would = append(would, fmt.Sprintf("%s (lmice %s)", o.Name, o.Command))
				break
			}
		}
	}
	return "a drill turns on none of lmice's own settings; a rebuild would turn on: " + strings.Join(would, ", ")
}

// --- Converge & Apply ---

func fleetConverge(dir string, fleet fleetfile.Fleet, spec fleetfile.Device, target string, drill bool, runner *fleetRunner) {
	for _, run := range fleetDeviceRuns(spec) {
		if run.Steps.Converge == "" {
			continue
		}
		prod, steps := run.Product, run.Steps
		runner.step(prod.Name+" services", func() (string, error) {
			out, err := fleetRunLong(target, fleetWithEnv(nil, steps.Converge))
			if err != nil {
				return "", err
			}
			return fleetSummary(out, "done="), nil
		})
	}
	if len(spec.Apps) > 0 {
		apps := slices.Clone(spec.Apps)
		runner.step("apps", func() (string, error) {
			var done []string
			for _, app := range apps {
				q := fleetShellPath(app)
				if _, err := fleetRunLong(target, fmt.Sprintf("%s --yes app plan %s >/dev/null && %s --yes app apply %s 2>&1 | tail -n 1", fleetLMICE, q, fleetLMICE, q)); err != nil {
					return "", err
				}
				done = append(done, app)
			}
			return strings.Join(done, ", "), nil
		})
	}

	missingFn := func(p string) string { return fleetEnvFileMissing(spec, drill, p) }
	gui := fleet.GUIDevice
	if gui == "" {
		gui = fleet.ReleaseHost
	}
	services := fleetUserServices(spec, drill, gui)
	if len(services) > 0 {
		runner.step("user services", func() (string, error) {
			out, err := fleetRunLong(target, fleetUserServicesScript(services, drill))
			if err != nil {
				return "", err
			}
			return fleetUnitsStarted(out, missingFn)
		})
	}

	var sysUnits []string
	for _, u := range spec.SystemServices {
		if !fleetfile.UnitName(u) {
			continue
		}
		if drill && (strings.HasSuffix(u, ".timer") || slices.Contains(spec.NotInDrill, u)) {
			continue
		}
		sysUnits = append(sysUnits, u)
	}
	var dirs []fleetfile.DirSpec
	for _, entry := range spec.Dirs {
		if d, ok := fleetfile.ParseDirSpec(entry); ok {
			dirs = append(dirs, d)
		}
	}
	if len(sysUnits) > 0 || len(dirs) > 0 {
		stepName := "system services"
		if len(sysUnits) == 0 {
			stepName = "folders"
		}
		unitStr := strings.Join(sysUnits, " ")
		runner.step(stepName, func() (string, error) {
			script := "set -eu\nsudo -n true 2>/dev/null || { echo \"error=system services need passwordless sudo\"; exit 3; }\nsudo -n systemctl daemon-reload\n" +
				fleetStartUnitsScript("sudo -n systemctl", unitStr, drill, dirs)
			out, err := fleetRunLong(target, script)
			if err != nil {
				return "", err
			}
			return fleetUnitsStarted(out, missingFn)
		})
	}

	if len(spec.Settings) > 0 {
		if drill {
			runner.skip("lmice settings", fleetDrillLeavesOffSettings(spec))
		} else {
			settingsList := slices.Clone(spec.Settings)
			runner.step("lmice settings", func() (string, error) {
				var done []string
				for _, s := range settingsList {
					for _, o := range fleetfile.OwnSettings {
						if o.Name == s {
							if _, err := fleetRunLong(target, fmt.Sprintf("%s --yes %s", fleetLMICE, o.Command)); err != nil {
								return "", fmt.Errorf("%s (lmice %s): %w", s, o.Command, err)
							}
							done = append(done, s)
							break
						}
					}
				}
				return strings.Join(done, ", "), nil
			})
		}
	}

	if len(spec.Compose) > 0 {
		entries := slices.Clone(spec.Compose)
		runner.step("compose", func() (string, error) {
			out, err := fleetRunLong(target, fleetComposeScript(entries))
			if err != nil {
				return "", err
			}
			return fleetComposeOutcome(entries, out)
		})
	}

	if slices.Contains(spec.Linuxmice, "https") {
		runner.step("https", func() (string, error) {
			out, err := fleetRunLong(target, fleetLMICE+" --yes https apply")
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(out), nil
		})
	}

	serveFile := filepath.Join(dir, "devices", spec.Name, "tailscale-serve.json")
	if spec.TailscaleServe {
		if _, err := os.Stat(serveFile); err == nil {
			runner.step("tailscale serve", func() (string, error) {
				raw, err := os.ReadFile(serveFile)
				if err != nil {
					return "", err
				}
				script, err := fleetServeScript(string(raw))
				if err != nil {
					return "", err
				}
				out, err := fleetRunLong(target, script)
				if err != nil {
					return "", err
				}
				return fleetSummary(out, "serve="), nil
			})
		}
	}

	if len(spec.Wireguard) > 0 {
		if drill {
			runner.skip("wireguard", "a drill never brings up the real device's network keys")
		} else {
			ifaces := strings.Join(spec.Wireguard, " ")
			runner.step("wireguard", func() (string, error) {
				script := fmt.Sprintf("set -eu\nfor i in %s; do\n  sudo -n test -f \"/etc/wireguard/$i.conf\" || { echo \"error=/etc/wireguard/$i.conf is missing (it comes from the backup)\"; exit 3; }\n  sudo -n systemctl enable --now \"wg-quick@$i\" >/dev/null 2>&1 && echo \"wg=$i\"\ndone\n", ifaces)
				out, err := fleetRunLong(target, script)
				if err != nil {
					return "", err
				}
				return fleetSummary(out, "wg="), nil
			})
		}
	}

	rulesFile := filepath.Join(dir, "devices", spec.Name, "firewall.rules")
	if spec.Firewall {
		if _, err := os.Stat(rulesFile); err == nil {
			runner.step("firewall", func() (string, error) {
				raw, err := os.ReadFile(rulesFile)
				if err != nil {
					return "", err
				}
				script, err := fleetFirewallScript(string(raw), target, spec.Wireguard, fleetNetInterface())
				if err != nil {
					return "", err
				}
				out, err := fleetRunLong(target, script)
				if err != nil {
					return "", err
				}
				return fleetFirewallSummary(out), nil
			})
		}
	}

	if drill {
		runner.skip("timers", fleetDrillLeavesOffTimers(spec))
	} else if len(spec.Schedules) > 0 {
		moving := fleetMovingSchedules()
		var schedules, leftOut []string
		for _, s := range spec.Schedules {
			if fleetFilesKept(spec) || !slices.Contains(moving, s) {
				schedules = append(schedules, s)
			} else {
				leftOut = append(leftOut, s)
			}
		}
		if len(leftOut) > 0 {
			runner.skip("timers that move data", fmt.Sprintf(`%s not turned on: %s's data stays on it (data = "local")`, strings.Join(leftOut, ", "), spec.Name))
		}
		if len(schedules) > 0 {
			runner.step("timers", func() (string, error) {
				var done []string
				for _, s := range schedules {
					if _, err := fleetRunLong(target, fmt.Sprintf("%s --yes %s schedule on", fleetLMICE, s)); err != nil {
						return "", err
					}
					done = append(done, s)
				}
				return strings.Join(done, ", "), nil
			})
		}
	}
}

func fleetApply(opts cli.Options, target, roleOf string, drill bool) (FleetRunReport, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return FleetRunReport{}, err
	}
	dir := fleetfile.Dir()
	role := roleOf
	if role == "" {
		role = target
	}
	spec, err := fleetFindDevice(loaded.File, role)
	if err != nil {
		return FleetRunReport{}, err
	}
	local := !fleetFilesKept(spec)
	ends := false
	if !local && !drill {
		if c := fleetDataCarried(target); c != nil && *c {
			ends = true
		}
	}
	pinned := fleetHostKeyPinned(target)
	diffText := ""
	if !opts.Yes && role == target && !drill {
		if d, err := fleetDrift(dir, spec); err == nil {
			diffText = fleetDiffers(d)
		}
	}
	var question string
	if ends {
		question = fmt.Sprintf("Make %s match %s's entry in the fleet file%s, and end %s's data boundary (its ~/.config/linuxmice/data.toml is moved aside, so its data may leave it again)%s%s?",
			target, role, diffText, target, fleetFirstContact(target, pinned), fleetRemade(spec))
	} else {
		question = fmt.Sprintf("Make %s match %s's entry in the fleet file%s%s%s?",
			target, role, diffText, fleetFirstContact(target, pinned), fleetRemade(spec))
	}
	if err := cli.Approve(opts, question); err != nil {
		return FleetRunReport{}, err
	}
	var retErr error
	defer func() { changes.RecordApproved("fleet.apply", question, retErr) }()

	runner := newFleetRunner()
	fleetHostKeyStep(target, false, runner)
	if local {
		runner.gate("data boundary", func() (string, error) { return fleetDataMark(target) })
	} else if ends {
		runner.gate("data boundary", func() (string, error) { return fleetDataUnmark(target) })
	}
	elsewhere := drill && role != target
	if elsewhere {
		runner.gate("drill record", func() (string, error) { return fleetDrillStep("begin", target, "--as", role) })
	}
	fleetFilesStep(dir, spec, target, drill, runner)
	fleetConverge(dir, loaded.File.Fleet, spec, target, drill, runner)
	if elsewhere {
		runner.skip("teardown", fmt.Sprintf("a drill's parts stay up after fleet apply: lmice drill end -d %s -y takes them down (fleet rebuild --drill does it on its own)", target))
	}
	report := runner.finish(target, role, drill)
	if report.Status != "ok" {
		retErr = errors.New("fleet apply failed")
	}
	return report, nil
}

// --- Formatting RunReport & by_hand notes ---

func textFleetRun(report FleetRunReport) string {
	prefix := ""
	if report.Drill {
		prefix = "drill: "
	}
	lines := []string{fmt.Sprintf("%s%s as %s: %s", prefix, report.Target, report.RoleOf, report.Status)}
	for _, s := range report.Steps {
		sec := ""
		if s.Seconds > 0 {
			sec = fmt.Sprintf(" (%ds)", s.Seconds)
		}
		lines = append(lines, fmt.Sprintf("  %-8s %-18s %s%s", s.State, s.Name, s.Detail, sec))
	}
	var failed []FleetStep
	for _, s := range report.Steps {
		if s.State == "failed" {
			failed = append(failed, s)
		}
	}
	if len(failed) > 0 {
		lines = append(lines, fmt.Sprintf("failed (%d):", len(failed)))
		for _, s := range failed {
			lines = append(lines, fmt.Sprintf("  %s: %s", s.Name, s.Detail))
		}
	}
	if len(report.ByHand) > 0 {
		lines = append(lines, fmt.Sprintf("by hand (%d, the entry's by_hand; lmice installs none of them):", len(report.ByHand)))
		for _, item := range report.ByHand {
			if item.Note == "" {
				lines = append(lines, fmt.Sprintf("  %s: no note in the fleet file (write how to install it as a comment after it in by_hand)", item.Name))
			} else {
				lines = append(lines, fmt.Sprintf("  %s: %s", item.Name, item.Note))
			}
		}
	}
	return strings.Join(lines, "\n")
}

// fleetByHandNotes extracts each by_hand item's inline or preceding comment
// note from the fleet file's text.
func fleetByHandNotes(text, device string, items []string) []FleetByHand {
	view := splitRustLines(text)
	hasSpan := false
	var blkStart, from, to int
	for _, blk := range fleetDeviceBlocks(view) {
		if blk.Name == device {
			if f, t, ok := fleetKeySpan(view, blk.Start, blk.End, "by_hand"); ok {
				blkStart, from, to, hasSpan = blk.Start, f, t, true
			}
			break
		}
	}
	above := func(start, at int) string {
		var notes []string
		for i := at - 1; i >= start; i-- {
			trimmed := strings.TrimSpace(view[i])
			if !strings.HasPrefix(trimmed, "#") {
				break
			}
			notes = append(notes, strings.TrimSpace(strings.TrimPrefix(trimmed, "#")))
		}
		slices.Reverse(notes)
		return strings.Join(notes, " ")
	}
	out := make([]FleetByHand, len(items))
	for i, item := range items {
		note := ""
		if hasSpan {
			q := toml.Quote(item)
			at := -1
			for idx := from; idx < to; idx++ {
				if strings.Contains(view[idx], q) {
					at = idx
					break
				}
			}
			if at >= 0 {
				line := view[at]
				matches := 0
				for _, other := range items {
					if strings.Contains(line, toml.Quote(other)) {
						matches++
					}
				}
				if matches == 1 {
					if lastQ := strings.LastIndex(line, `"`); lastQ >= 0 {
						if _, afterHash, ok := strings.Cut(line[lastQ+1:], "#"); ok {
							note = strings.TrimSpace(afterHash)
						}
					}
					if note == "" {
						note = above(blkStart, at)
						if note == "" && len(items) == 1 && at != from {
							note = above(blkStart, from)
						}
					}
				}
			}
		}
		out[i] = FleetByHand{Name: item, Note: note}
	}
	return out
}
