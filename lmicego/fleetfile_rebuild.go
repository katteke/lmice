package main

// `lmice fleet restore` and `lmice fleet rebuild`: backup restore map and
// streaming decrypt/unpack, git-bundle source transfer, tool install, setup
// workbench/review reporting, global tools, security updates, container
// stability verification, drill timer suppression and teardown.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

// --- Backup restore ---

func fleetBridgeBackupData() [][2]string {
	var out [][2]string
	for _, p := range bridgeProducts() {
		for _, pair := range p.Bridge.BackupData {
			if len(pair) >= 2 {
				out = append(out, [2]string{pair[0], pair[1]})
			}
		}
	}
	return out
}

func fleetRestoreMap(fleet fleetfile.Fleet, drill bool) [][2]string {
	var out [][2]string
	for _, part := range fleet.Restore {
		if !drill || part.Drill {
			out = append(out, [2]string{part.Part, part.To})
		}
	}
	for _, pair := range fleetBridgeBackupData() {
		already := false
		for _, existing := range out {
			if existing[0] == pair[0] {
				already = true
				break
			}
		}
		if !already {
			out = append(out, pair)
		}
	}
	if !drill {
		out = append(out,
			[2]string{"wireguard", "/etc/wireguard"},
			[2]string{"linuxmice/config", "~/.config/linuxmice"},
			[2]string{"linuxmice/share", "~/.local/share/linuxmice"},
			[2]string{"linuxmice/state", "~/.local/state/linuxmice"},
		)
	}
	return out
}

func fleetRestoreScript(restoreMap [][2]string, sourceHome string, drill bool, marker string, rehome []string) string {
	rec := "''"
	if drill {
		rec = `"$HOME/.local/state/linuxmice/drill.record"`
	}
	check := ""
	if marker != "" {
		check = fmt.Sprintf("sudo -n test -d \"$t/%s\" || { echo \"error=this backup has no %s/ folder (the fleet file's backup_marker), so it is not this fleet's\"; exit 3; }\n", marker, marker)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `set -eu
sudo -n true 2>/dev/null || { echo "error=restore needs passwordless sudo on $(hostname)"; exit 3; }
t=$(sudo -n mktemp -d /var/tmp/lmice-restore.XXXXXX); trap 'sudo -n rm -rf "$t"' 0
sudo -n tar --numeric-owner -xpf - -C "$t"
%sstamp=$(date +%%Y%%m%%d-%%H%%M%%S)
me=$(id -u):$(id -g)
rec=%s
place() {
  src="$t/$1"; dst="$2"; aside=
  sudo -n test -e "$src" || { echo "absent=$1"; return 0; }
  if sudo -n test -e "$dst"; then aside="$dst.pre-restore-$stamp"; sudo -n mv "$dst" "$aside"; fi
  if [ -n "$rec" ] && [ -f "$rec" ]; then printf 'restored=%%s|%%s\n' "$dst" "$aside" >>"$rec"; fi
  sudo -n mkdir -p "$(dirname "$dst")"
  sudo -n mv "$src" "$dst"
  case "$dst" in "$HOME"/*) sudo -n chown -R "$me" "$dst" ;; esac
  echo "placed=$1"
}
`, check, rec)
	for _, pair := range restoreMap {
		fmt.Fprintf(&b, "place %s %s\n", fleetShellPath(pair[0]), fleetDevicePath(pair[1]))
	}
	fmt.Fprintf(&b, `# This device's home in place of the backed-up device's in lmice's own
# settings for the sign-in service, then each integration's own steps
# (its component's rebuild.rehome) with SRC_HOME set.
src_home=%s
if [ "$src_home" != "$HOME" ]; then
  f="$HOME/.config/linuxmice-identity/identity.env"
  sudo -n test -f "$f" && sudo -n sed -i "s#$src_home#$HOME#g" "$f"
  echo "rehomed=$src_home"
fi
SRC_HOME=$src_home; export SRC_HOME
`, fleetShellPath(sourceHome))
	for _, step := range rehome {
		fmt.Fprintf(&b, "(\n%s\n)\n", step)
	}
	return b.String()
}

func fleetRestoreFor(file fleetfile.File, spec fleetfile.Device, drill bool) string {
	var rehome []string
	for _, run := range fleetDeviceRuns(spec) {
		if run.Steps.Rehome != "" {
			rehome = append(rehome, run.Steps.Rehome)
		}
	}
	return fleetRestoreScript(fleetRestoreMap(file.Fleet, drill), spec.Home, drill, file.Fleet.BackupMarker, rehome)
}

func fleetNewestBackup(file fleetfile.File) (string, error) {
	folder := file.Fleet.Backups
	if rest, ok := strings.CutPrefix(folder, "~/"); ok {
		folder = filepath.Join(fleetfile.Home(), filepath.FromSlash(rest))
	}
	pattern := file.Fleet.BackupPattern
	if pattern == "" {
		pattern = fleetfile.DefaultBackupPattern
	}
	prefix, suffix, _ := strings.Cut(pattern, "*")
	entries, err := os.ReadDir(folder)
	if err != nil {
		return "", fmt.Errorf("no backup copies at %s on this device: %w", folder, err)
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			found = append(found, filepath.Join(folder, name))
		}
	}
	sort.Strings(found)
	if len(found) == 0 {
		return "", fmt.Errorf("no %s in %s", pattern, folder)
	}
	return found[len(found)-1], nil
}

func fleetRestoreTo(file fleetfile.File, spec fleetfile.Device, target string, drill bool) (string, error) {
	local := ""
	if !fleetFilesKept(spec) {
		local = spec.Name
	} else if fleetDeviceStays(target) {
		local = target
	}
	if local != "" {
		return "", fmt.Errorf(`%s keeps its data on it (data = "local" in the fleet file): no backup is restored onto it or for its role; nothing was copied`, local)
	}
	key := filepath.Join(fleetfile.Home(), filepath.FromSlash(verifyKey))
	if _, err := os.Stat(key); err != nil {
		return "", errors.New("the backup key is not on this device; run this on the device that holds it")
	}
	archive, err := fleetNewestBackup(file)
	if err != nil {
		return "", err
	}
	age := exec.Command(ageCommand(), "-d", "-i", key, archive)
	var ageStderr bytes.Buffer
	age.Stderr = &ageStderr
	stream, err := age.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := age.Start(); err != nil {
		return "", fmt.Errorf("start age (install it: brew install age / apt install age / pacman -S age): %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fleetStepTimeout)
	defer cancel()
	sshCmd, err := fleetShellCommand(ctx, target, fleetRestoreFor(file, spec, drill))
	if err != nil {
		_ = age.Process.Kill()
		_ = age.Wait()
		return "", err
	}
	sshCmd.Stdin = stream
	var stdout, stderr bytes.Buffer
	sshCmd.Stdout = &stdout
	sshCmd.Stderr = &stderr
	sshErr := runSSHClient(sshCmd)
	ageErr := age.Wait()
	if ageErr != nil {
		return "", fmt.Errorf("age could not open %s: %s", archive, strings.TrimSpace(ageStderr.String()))
	}
	text := stdout.String() + stderr.String()
	for _, line := range splitRustLines(text) {
		if msg, ok := strings.CutPrefix(line, "error="); ok {
			return "", errors.New(msg)
		}
	}
	if sshErr != nil {
		return "", errors.New(lastNonEmptyOr(text, "restore failed"))
	}
	placed := 0
	for _, line := range splitRustLines(text) {
		if strings.HasPrefix(line, "placed=") {
			placed++
		}
	}
	return fmt.Sprintf("%s restored (%d part(s); what was there is kept as .pre-restore-*)", filepath.Base(archive), placed), nil
}

func fleetRestoreScriptFor(roleOf string, drill bool) (string, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return "", err
	}
	spec, err := fleetFindDevice(loaded.File, roleOf)
	if err != nil {
		return "", err
	}
	return fleetRestoreFor(loaded.File, spec, drill), nil
}

func fleetRestore(opts cli.Options, target, roleOf string, drill bool) (string, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return "", err
	}
	spec, err := fleetFindDevice(loaded.File, roleOf)
	if err != nil {
		return "", err
	}
	question := fmt.Sprintf("Restore %s's newest backup onto %s? Anything already in those places is moved aside, not deleted.", roleOf, target)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	var retErr error
	defer func() { changes.RecordApproved("fleet.restore", question, retErr) }()

	if !drill || target == roleOf {
		res, err := fleetRestoreTo(loaded.File, spec, target, drill)
		retErr = err
		return res, err
	}
	if _, err := fleetDrillStep("begin", target, "--as", roleOf); err != nil {
		retErr = err
		return "", err
	}
	res, err := fleetRestoreTo(loaded.File, spec, target, drill)
	retErr = err
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s; lmice drill end -d %s -y removes the copies and puts back what was there", res, target), nil
}

// --- Sources & Tools ---

func fleetCarriedRepos(repos, carried []string) (kept, left []string) {
	for _, repo := range repos {
		name := repo
		if idx := strings.LastIndex(repo, "/"); idx >= 0 {
			name = repo[idx+1:]
		}
		if slices.Contains(carried, name) {
			kept = append(kept, repo)
		} else {
			left = append(left, name)
		}
	}
	return kept, left
}

func fleetSendSources(tools, carried []string, target string) (string, error) {
	var repos []string
	for _, tool := range tools {
		recipe, err := findToolRecipe(tool)
		if err != nil {
			return "", err
		}
		if recipe.Repo != "" && !slices.Contains(repos, recipe.Repo) {
			repos = append(repos, recipe.Repo)
		}
	}
	repos, workbench := fleetCarriedRepos(repos, carried)
	var done []string
	for _, repo := range repos {
		local := repo
		if rest, ok := strings.CutPrefix(repo, "~/"); ok {
			local = filepath.Join(fleetfile.Home(), filepath.FromSlash(rest))
		}
		if _, err := os.Stat(filepath.Join(local, ".git")); err != nil {
			done = append(done, repo+": not here")
			continue
		}
		branch, err := fleetGit(local, "rev-parse", "--abbrev-ref", "HEAD")
		if err != nil {
			return "", err
		}
		origin, _ := fleetGit(local, "remote", "get-url", "origin")
		bundleCmd := exec.Command("git", "-C", local, "bundle", "create", "-", branch)
		var bundleOut, bundleErr bytes.Buffer
		bundleCmd.Stdout = &bundleOut
		bundleCmd.Stderr = &bundleErr
		if err := bundleCmd.Run(); err != nil {
			return "", fmt.Errorf("bundling %s: %s", repo, strings.TrimSpace(bundleErr.String()))
		}
		script := fmt.Sprintf(`set -eu
dir=%s; branch=%s; origin=%s
b=$(mktemp); trap 'rm -f "$b"' 0; cat > "$b"
if [ ! -d "$dir/.git" ]; then
  mkdir -p "$(dirname "$dir")"; git clone -q -b "$branch" "$b" "$dir"
  [ -n "$origin" ] && git -C "$dir" remote set-url origin "$origin"
  echo "source=cloned"
else
  git -C "$dir" fetch -q "$b" "$branch:refs/remotes/fleet/$branch"
  if git -C "$dir" merge-base --is-ancestor HEAD "fleet/$branch" && [ -z "$(git -C "$dir" status --porcelain --untracked-files=no)" ]; then
    git -C "$dir" checkout -q "$branch" 2>/dev/null || true
    git -C "$dir" merge -q --ff-only "fleet/$branch" && echo "source=updated"
  else
    echo "source=kept (it has its own changes)"
  fi
fi
`, fleetDevicePath(repo), fleetShellPath(branch), fleetShellPath(origin))
		out, err := fleetFeed(target, script, bundleOut.Bytes())
		if err != nil {
			return "", err
		}
		short := repo
		if idx := strings.LastIndex(repo, "/"); idx >= 0 {
			short = repo[idx+1:]
		}
		done = append(done, fmt.Sprintf("%s: %s", short, fleetSummary(out, "source=")))
	}
	said := strings.Join(done, ", ")
	if len(workbench) > 0 {
		sep := ""
		if said != "" {
			sep = "; "
		}
		said += fmt.Sprintf("%snot carried (workbench, ADR 0142; carry in its entry brings one): %s", sep, strings.Join(workbench, ", "))
	}
	return said, nil
}

func fleetInstallTools(tools []string, target string) (string, error) {
	this := platform.DeviceName("")
	var done []string
	for _, tool := range tools {
		recipe, err := findToolRecipe(tool)
		if err != nil {
			return "", err
		}
		released := false
		if recipe.Release != "" {
			ok, _, err := fleetRunOn(this, fmt.Sprintf("lmice --yes tools install %s --device %s", fleetShellPath(tool), fleetShellPath(target)), fleetStepTimeout)
			if err != nil {
				return "", err
			}
			released = ok
		}
		if released {
			done = append(done, tool+" (release)")
			continue
		}
		ok, out, err := fleetRunOn(this, fmt.Sprintf("lmice --yes tools update %s --device %s", fleetShellPath(tool), fleetShellPath(target)), fleetStepTimeout)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("%s: %s", tool, lastNonEmptyOr(out, "build failed"))
		}
		done = append(done, tool+" (built)")
	}
	return strings.Join(done, ", "), nil
}

// --- Rebuild question, host key, containers, timers, workbench, setup ---

func fleetRebuildQuestion(target string, spec fleetfile.Device, drill, keep, pinned bool) string {
	roleOf := spec.Name
	var how, ends string
	switch {
	case !drill:
	case !keep:
		how = " (without its network keys, vault or timers), then take down everything it started (lmice drill end)"
		ends = " The teardown stops the services integrations' stacks and turns off their boot and backup timers, takes away the units, HTTPS sites, firewall rules and serve ports the drill added, and removes the restored copies (what was there before is put back), whether the drill passed or not."
	default:
		how = " (without its network keys, vault or timers) and keep it up afterwards as a standby on purpose (--keep, recorded as the tweak rebuild-drill)"
		ends = fmt.Sprintf(" lmice drill end -d %s -y takes it down later.", target)
	}
	verb := "Rebuild"
	if drill {
		verb = "Drill: rebuild"
	}
	backupPart := " and restores the newest backup"
	if !spec.Restore {
		backupPart = fmt.Sprintf(". %s has no backup to restore (the fleet file does not say restore = true): only its files list, tools and settings come back, nothing else that was on it (lmice space data -d %s lists its data no rebuild brings back; lmice space data save -d %s -y backs it up before a wipe)", roleOf, roleOf, roleOf)
	}
	return fmt.Sprintf("%s %s as %s%s%s%s? It installs packages and services%s; what is there is moved aside.%s",
		verb, target, roleOf, how, fleetFirstContact(target, pinned), fleetRemade(spec), backupPart, ends)
}

func fleetFirstContact(target string, pinned bool) string {
	if pinned {
		return ""
	}
	return fmt.Sprintf("; first it pins %s's host key in the fleet's known_hosts (read through its jump host where it has one), as a join does", target)
}

func fleetRemade(spec fleetfile.Device) string {
	items := fleetItems(spec)
	paths := make([]string, len(items))
	for i, it := range items {
		paths[i] = it.OnDevice
	}
	made := fleetRegenerations(paths)
	if len(made) == 0 {
		return ""
	}
	return "; after its files are put back it makes " + strings.Join(made, " and ") + " again"
}

func fleetHostKeyStep(target string, drill bool, runner *fleetRunner) {
	var (
		line   string
		pinned bool
		err    error
	)
	if drill {
		line, pinned, err = fleetPinForDrill(target)
	} else {
		line, pinned, err = fleetPinOnFirstContact(target)
	}
	if err != nil {
		runner.gate("host key", func() (string, error) { return "", err })
	} else if pinned {
		runner.gate("host key", func() (string, error) { return line, nil })
	}
}

func fleetRebuild(opts cli.Options, target, roleOf string, drill, keep bool) (FleetRunReport, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return FleetRunReport{}, err
	}
	dir := fleetfile.Dir()
	spec, err := fleetFindDevice(loaded.File, roleOf)
	if err != nil {
		return FleetRunReport{}, err
	}
	if target == roleOf && drill {
		return FleetRunReport{}, fmt.Errorf("a drill proves a rebuild on another machine: -d %s --as %s --drill would take %s's own services down when it ends; pick a spare machine", target, roleOf, target)
	}
	if target == roleOf {
		var live strings.Builder
		for _, run := range fleetDeviceRuns(spec) {
			if run.Steps.Live == "" {
				continue
			}
			if out, err := fleetRunQuick(target, run.Steps.Live); err == nil {
				live.WriteString(out)
			}
		}
		if strings.Contains(live.String(), "live") && !opts.Yes {
			return FleetRunReport{}, fmt.Errorf("%s already has its services; rebuild it only after a reinstall (add --yes if you are sure)", target)
		}
	}
	pinned := fleetHostKeyPinned(target) && !(drill && fleetPinnedByDrill(target))
	question := fleetRebuildQuestion(target, spec, drill, keep, pinned)
	if err := cli.Approve(opts, question); err != nil {
		return FleetRunReport{}, err
	}
	var retErr error
	defer func() { changes.RecordApproved("fleet.rebuild", question, retErr) }()

	runner := newFleetRunner()
	fleetHostKeyStep(target, drill, runner)

	restartsBefore := ""
	runner.gate("prerequisites", func() (string, error) {
		script := `set -eu
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo"; exit 3; }
need=""
for c in docker:docker.io tar:tar rsync:rsync sqlite3:sqlite3 curl:curl age:age zstd:zstd; do
  command -v "${c%%:*}" >/dev/null || need="$need ${c#*:}"
done
if [ -n "$need" ]; then
  if command -v apt-get >/dev/null; then sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $need >/dev/null
  elif command -v pacman >/dev/null; then need=$(echo $need | sed "s/docker.io/docker/"); sudo -n pacman -S --needed --noconfirm $need >/dev/null
  else echo "error=install:$need"; exit 3; fi
fi
sudo -n systemctl enable --now docker >/dev/null 2>&1 || true
echo "ready=$(hostname)${need:+, installed$need}"
D=docker; docker info >/dev/null 2>&1 || D="sudo -n docker"
` + fleetComposeSettled + "lm_counts | sed 's/^/restarts=/'\n"
		out, err := fleetRunLong(target, script)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		for _, line := range splitRustLines(out) {
			if rest, ok := strings.CutPrefix(line, "restarts="); ok {
				b.WriteString(rest + "\n")
			}
		}
		restartsBefore = b.String()
		return fleetSummary(out, "ready="), nil
	})

	if drill {
		runner.step("timers off", func() (string, error) {
			out, err := fleetRunLong(target, fleetDrillTimersOffScript(spec))
			if err != nil {
				return "", err
			}
			return fleetDrillTimersOff(out)
		})
		runner.gate("drill record", func() (string, error) {
			return fleetDrillStep("begin", target, "--as", roleOf)
		})
	}
	if !fleetFilesKept(spec) {
		runner.gate("data boundary", func() (string, error) {
			return fleetDataMark(target)
		})
	}

	for _, run := range fleetDeviceRuns(spec) {
		prod, steps := run.Product, run.Steps
		if steps.Install != "" {
			rawCommit, _ := os.ReadFile(filepath.Join(dir, "devices", spec.Name, prod.ID, "commit"))
			commit := strings.TrimSpace(string(rawCommit))
			source := loaded.File.Fleet.Sources[prod.ID]
			runner.step(prod.Name, func() (string, error) {
				if !isHex40(commit) {
					return "", fmt.Errorf("no %s version captured for %s: lmice fleet capture --device %s", prod.Name, roleOf, roleOf)
				}
				out, err := fleetRunLong(target, fleetWithEnv([][2]string{{"SOURCE", source}, {"COMMIT", commit}}, steps.Install))
				if err != nil {
					return "", err
				}
				return fleetSummary(out, "done="), nil
			})
		}
		if steps.Stop != "" {
			runner.step("stop old "+prod.Name+" services", func() (string, error) {
				out, err := fleetRunLong(target, fleetWithEnv(nil, steps.Stop))
				if err != nil {
					return "", err
				}
				return fleetSummary(out, "done="), nil
			})
		}
	}

	if spec.Restore {
		runner.step("restore backup", func() (string, error) {
			return fleetRestoreTo(loaded.File, spec, target, drill)
		})
	} else {
		runner.skip("restore backup", "the fleet file does not restore this device")
	}

	fleetFilesStep(dir, spec, target, drill, runner)

	if len(spec.Tools) > 0 {
		tools := slices.Clone(spec.Tools)
		sort.SliceStable(tools, func(i, j int) bool {
			return tools[i] == "lmice" && tools[j] != "lmice"
		})
		runner.step("sources", func() (string, error) {
			carried, err := fleetCarriedCheckouts(roleOf)
			if err != nil {
				return "", err
			}
			return fleetSendSources(tools, carried, target)
		})
		runner.step("tools", func() (string, error) {
			return fleetInstallTools(tools, target)
		})
	}

	if slices.Contains(spec.Linuxmice, "setup") {
		runner.step("setup", func() (string, error) {
			var report fleetSetupAnswer
			if err := fleetSelfJSON([]string{"setup", "apply", "-d", target, "--like", roleOf, "--leave-workbench", "-y", "--format", "json"}, fleetSetupTimeout, &report); err != nil {
				return "", err
			}
			return fleetSetupOutcome(report.Counts, report.Items, fleetToReview(dir, spec, report.Items, report.confirmCommand()), report.confirmedLine())
		})
		fleetGlobalToolsStep(dir, roleOf, target, runner)
	}

	fleetSecurityUpdatesStep(spec, target, drill, runner)
	fleetConverge(dir, loaded.File.Fleet, spec, target, drill, runner)

	if len(spec.Checks) > 0 {
		checks := slices.Clone(spec.Checks)
		runner.step("checks", func() (string, error) {
			var script strings.Builder
			script.WriteString("tn=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)\nsleep 20\n")
			for _, u := range checks {
				fmt.Fprintf(&script, "u=$(printf '%%s' %s | sed \"s#{tailnet}#$tn#\"); c=$(curl -sk -o /dev/null -w '%%{http_code}' --max-time 20 \"$u\"); echo \"check=$u $c\"\n", fleetShellPath(u))
			}
			out, err := fleetRunLong(target, script.String())
			if err != nil {
				return "", err
			}
			var results, bad []string
			for _, line := range splitRustLines(out) {
				if rest, ok := strings.CutPrefix(line, "check="); ok {
					results = append(results, rest)
					code := rest
					if idx := strings.LastIndex(rest, " "); idx >= 0 {
						code = rest[idx+1:]
					}
					if !fleetAnswered(code) {
						bad = append(bad, rest)
					}
				}
			}
			if len(bad) == 0 {
				return fmt.Sprintf("%d answered", len(results)), nil
			}
			return "", fmt.Errorf("%d of %d did not answer: %s", len(bad), len(results), strings.Join(bad, ", "))
		})
	}

	runner.step("containers", func() (string, error) {
		out, err := fleetRunLong(target, fleetContainersScript(restartsBefore))
		if err != nil {
			return "", err
		}
		return fleetContainersOutcome(out)
	})

	if drill && keep {
		runner.always("keep", func() (string, error) { return fleetDrillStep("keep", target) })
	} else if drill {
		runner.always("teardown", func() (string, error) { return fleetDrillStep("end", target) })
	}

	report := runner.finish(target, roleOf, drill)
	report.ByHand = fleetByHandNotes(fleetWrittenText(), roleOf, spec.ByHand)
	if report.Status != "ok" {
		retErr = errors.New("fleet rebuild failed")
	}
	return report, nil
}

// --- Containers, drill timers, security updates ---

func fleetContainersScript(before string) string {
	var clean strings.Builder
	for _, line := range splitRustLines(before) {
		id, count, ok := strings.Cut(line, " ")
		if !ok || id == "" || count == "" {
			continue
		}
		valid := true
		for i := 0; i < len(id); i++ {
			c := id[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				valid = false
				break
			}
		}
		for i := 0; i < len(count) && valid; i++ {
			if count[i] < '0' || count[i] > '9' {
				valid = false
			}
		}
		if valid {
			clean.WriteString(line + "\n")
		}
	}
	return fmt.Sprintf(`D=
if docker info >/dev/null 2>&1; then D=docker; elif sudo -n docker info >/dev/null 2>&1; then D="sudo -n docker"; else echo checked=0; exit 0; fi
%sstart='%s'
before=$(for id in $(lm_ids); do c=$(printf '%%s\n' "$start" | grep "^$id " | cut -d' ' -f2); echo "$id ${c:-0}"; done)
lm_span='during the run'
lm_settled all
echo "checked=$(lm_ids | wc -l)"
`, fleetComposeSettled, clean.String())
}

func fleetContainersOutcome(output string) (string, error) {
	var looping []string
	checked := "0"
	for _, line := range splitRustLines(output) {
		t := strings.TrimSpace(line)
		if msg, ok := strings.CutPrefix(t, "failed=all: "); ok {
			looping = append(looping, msg)
		} else if c, ok := strings.CutPrefix(t, "checked="); ok {
			checked = c
		}
	}
	if len(looping) > 0 {
		return "", errors.New(strings.Join(looping, "; "))
	}
	return fmt.Sprintf("%s checked, none restarting", checked), nil
}

func fleetDrillTimersOffScript(spec fleetfile.Device) string {
	var declared []string
	for _, u := range spec.SystemServices {
		if strings.HasSuffix(u, ".timer") && fleetfile.UnitName(u) {
			declared = append(declared, u)
		}
	}
	return fmt.Sprintf(`export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
tf="$HOME/.local/state/linuxmice/drill.timers-off"; mkdir -p "${tf%%/*}"
for scope in system user; do
  if [ "$scope" = user ]; then sc="systemctl --user"; w=; else sc="sudo -n systemctl"; w=" %s "; fi
  for t in $($sc list-unit-files --type=timer --state=enabled --no-legend --no-pager 2>/dev/null </dev/null | awk '{print $1}'); do
    case "$t" in lmice-*) ;; *) case "$w" in *" $t "*) ;; *) continue ;; esac ;; esac
    if $sc disable --now "$t" >/dev/null 2>&1 </dev/null; then
      if [ "$scope" = user ]; then echo "off=$t (user)"; else echo "off=$t"; fi
      grep -qxF "$scope|$t" "$tf" 2>/dev/null || echo "$scope|$t" >> "$tf"
    else
      echo "stuck=$t"
    fi
  done
done
true
`, strings.Join(declared, " "))
}

func fleetDrillTimersOff(output string) (string, error) {
	var off, stuck []string
	for _, line := range splitRustLines(output) {
		t := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(t, "off="); ok {
			off = append(off, v)
		} else if v, ok := strings.CutPrefix(t, "stuck="); ok {
			stuck = append(stuck, v)
		}
	}
	said := "none was on (a drill turns on no timers)"
	if len(off) > 0 {
		said = "stopped and turned off, so none fires during the drill: " + strings.Join(off, ", ")
	}
	if len(stuck) > 0 {
		return "", fmt.Errorf("could not turn off: %s; %s", strings.Join(stuck, ", "), said)
	}
	return said, nil
}

func fleetSecurityUpdatesStep(spec fleetfile.Device, target string, drill bool, runner *fleetRunner) {
	script := orgSecurityUpdatesFor(spec.Name)
	if script == "" {
		return
	}
	if drill {
		script = "LMICE_TIMERS_OFF=1\n" + script
	}
	runner.step("security updates", func() (string, error) {
		out, err := fleetRunLong(target, script)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	})
}

// --- Workbench, setup review & global tools ---

const fleetNotCarriedDetail = "not carried by a move (the workbench, ADR 0142)"

type fleetSetupItem struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Target string `json:"target"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type fleetSetupCounts struct {
	Ok          int `json:"ok"`
	Unavailable int `json:"unavailable"`
	Review      int `json:"review"`
	Added       int `json:"added"`
	Failed      int `json:"failed"`
}

type fleetOfficialName struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	Repo     string `json:"repo"`
	Packager string `json:"packager"`
}

type fleetSetupAnswer struct {
	Source    string              `json:"source"`
	System    string              `json:"system"`
	Counts    fleetSetupCounts    `json:"counts"`
	Items     []fleetSetupItem    `json:"items"`
	Confirmed []fleetOfficialName `json:"confirmed"`
	Notes     []string            `json:"notes"`
}

func (a fleetSetupAnswer) confirmCommand() string {
	var names []string
	for _, it := range a.Items {
		if it.State != "review" {
			continue
		}
		if it.Target == "" || it.Target == it.Name {
			names = append(names, it.Name)
		} else {
			names = append(names, fmt.Sprintf("%s=%s", it.Name, it.Target))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("lmice setup confirm %s --for %s -d %s", strings.Join(names, " "), a.System, a.Source)
}

func (a fleetSetupAnswer) confirmedLine() string {
	var parts []string
	if len(a.Confirmed) > 0 {
		shown := make([]string, len(a.Confirmed))
		for i, c := range a.Confirmed {
			shown[i] = fmt.Sprintf("%s → %s (%s, %s)", c.Name, c.Target, c.Repo, c.Packager)
		}
		parts = append(parts, "confirmed by lmice in the official repositories: "+strings.Join(shown, "; "))
	}
	parts = append(parts, a.Notes...)
	return strings.Join(parts, "; ")
}

// fleetProgramsOf returns extra program names shipped by pkg so a unit running
// one is known to need pkg. Product packages are read from components/*.toml
// (ADR 0114) rather than named in Go code.
func fleetProgramsOf(pkg string) []string {
	var out []string
	add := func(name string) {
		if name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	switch pkg {
	case "wireguard-tools":
		add("wg")
		add("wg-quick")
	case "libnatpmp":
		add("natpmpc")
	}
	for _, path := range toolComponentFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			continue
		}
		inst, _ := doc["installation"].(map[string]any)
		instPkg, _ := inst["package"].(string)
		instSvc, _ := inst["service"].(string)
		svcStem := strings.TrimSuffix(instSvc, ".service")
		if instPkg == pkg {
			if iface, ok := doc["interfaces"].(map[string]any); ok {
				if cmds, ok := iface["commands"].([]any); ok {
					for _, c := range cmds {
						if s, ok := c.(string); ok {
							if fields := strings.Fields(s); len(fields) > 0 {
								add(filepath.Base(fields[0]))
							}
						}
					}
				}
			}
			if health, ok := doc["health"].(map[string]any); ok {
				if hc, ok := health["command"].(map[string]any); ok {
					if exe, ok := hc["executable"].(string); ok {
						add(filepath.Base(exe))
					}
				}
			}
		}
		if (instPkg == pkg || svcStem == pkg) && svcStem != "" {
			if idx := strings.LastIndex(svcStem, "-"); idx >= 0 {
				add(svcStem[idx+1:])
			}
		}
	}
	return out
}

func fleetCarriedCheckouts(role string) ([]string, error) {
	var answer struct {
		Carried []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"carried"`
	}
	if err := fleetSelfJSON([]string{"inventory", "carried", role, "--format", "json"}, fleetStepTimeout, &answer); err != nil {
		return nil, err
	}
	var out []string
	for _, it := range answer.Carried {
		if it.Kind == "repo" {
			out = append(out, it.Name)
		}
	}
	return out, nil
}

func fleetUnitsNaming(dir string, spec fleetfile.Device, words []string) []string {
	kept := filepath.Join(dir, "devices", spec.Name, "files")
	type unitLoc struct {
		unit   string
		folder string
	}
	withType := func(u string) string {
		if strings.Contains(u, ".") {
			return u
		}
		return u + ".service"
	}
	var units []unitLoc
	for _, u := range spec.SystemServices {
		units = append(units, unitLoc{unit: withType(u), folder: "root/etc/systemd/system"})
	}
	for _, s := range spec.Services {
		units = append(units, unitLoc{unit: withType(s), folder: "home/.config/systemd/user"})
	}
	isSep := func(r rune) bool {
		return !(r < unicode.MaxASCII && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-@", r)))
	}
	var out []string
	for _, ul := range units {
		stem := ul.unit
		if idx := strings.LastIndex(stem, "."); idx >= 0 {
			stem = stem[:idx]
		}
		if before, _, ok := strings.Cut(stem, "@"); ok {
			stem = before
		}
		if slices.Contains(words, stem) {
			out = append(out, ul.unit)
			continue
		}
		raw, err := os.ReadFile(filepath.Join(kept, filepath.FromSlash(ul.folder), ul.unit))
		if err != nil {
			continue
		}
		texts := []string{string(raw)}
		for _, line := range splitRustLines(string(raw)) {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || !strings.HasPrefix(k, "Exec") {
				continue
			}
			for _, w := range strings.Fields(v) {
				prog := strings.TrimLeft(w, "-@+!:")
				if strings.HasPrefix(prog, "/") && !strings.Contains(prog, "..") {
					if scriptRaw, err := os.ReadFile(filepath.Join(kept, "root", filepath.FromSlash(prog[1:]))); err == nil {
						texts = append(texts, string(scriptRaw))
					}
				}
			}
		}
		matched := false
		for _, t := range texts {
			for _, w := range strings.FieldsFunc(t, isSep) {
				if slices.Contains(words, w) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			out = append(out, ul.unit)
		}
	}
	return out
}

func fleetToReview(dir string, spec fleetfile.Device, items []fleetSetupItem, command string) string {
	if command == "" {
		return ""
	}
	var named []string
	for _, it := range items {
		if it.State != "review" {
			continue
		}
		target := strings.TrimPrefix(it.Target, "aur/")
		words := []string{it.Name, target}
		words = append(words, fleetProgramsOf(it.Name)...)
		words = append(words, fleetProgramsOf(target)...)
		units := fleetUnitsNaming(dir, spec, words)
		needed := ""
		if len(units) > 0 {
			needed = fmt.Sprintf(" (needed by %s)", strings.Join(units, ", "))
		}
		named = append(named, fmt.Sprintf("%s as %s%s", it.Name, it.Target, needed))
	}
	return fmt.Sprintf("to review, not installed until confirmed: %s; confirm them once: %s", strings.Join(named, ", "), command)
}

func fleetSetupOutcome(counts fleetSetupCounts, items []fleetSetupItem, review, confirmed string) (string, error) {
	detail := fmt.Sprintf("%d added, %d there already, %d failed, %d not available, %d to review",
		counts.Added, counts.Ok, counts.Failed, counts.Unavailable, counts.Review)
	if review != "" {
		detail += fmt.Sprintf(" (%s)", review)
	}
	if confirmed != "" {
		detail += fmt.Sprintf(" (%s)", confirmed)
	}
	type failGroup struct {
		why   string
		names []string
	}
	var failed []failGroup
	for _, it := range items {
		if it.State != "failed" {
			continue
		}
		why := it.Detail
		if why == "" {
			why = "failed"
		}
		idx := -1
		for i := range failed {
			if failed[i].why == why {
				idx = i
				break
			}
		}
		if idx >= 0 {
			failed[idx].names = append(failed[idx].names, it.Name)
		} else {
			failed = append(failed, failGroup{why: why, names: []string{it.Name}})
		}
	}
	if len(failed) > 0 {
		parts := make([]string, len(failed))
		for i, fg := range failed {
			parts[i] = fmt.Sprintf("%s: %s", strings.Join(fg.names, ", "), fg.why)
		}
		detail += fmt.Sprintf(" (failed: %s)", strings.Join(parts, "; "))
	}
	var unavailable []string
	for _, it := range items {
		if it.State != "unavailable" {
			continue
		}
		if strings.Contains(it.Detail, "downloaded package file") {
			unavailable = append(unavailable, fmt.Sprintf("%s: %s", it.Name, it.Detail))
		} else {
			unavailable = append(unavailable, it.Name)
		}
	}
	if len(unavailable) > 0 {
		detail += fmt.Sprintf(" (not available: %s)", strings.Join(unavailable, "; "))
	}
	var workbench []string
	for _, it := range items {
		if strings.HasPrefix(it.Detail, fleetNotCarriedDetail) {
			workbench = append(workbench, fmt.Sprintf("%s %s", it.Kind, it.Name))
		}
	}
	if len(workbench) > 0 {
		detail += "; not carried (workbench, ADR 0142; carry in its entry brings one): " + strings.Join(workbench, ", ")
	}
	if counts.Failed > 0 {
		return "", errors.New(detail)
	}
	return detail, nil
}

func fleetGlobalToolsStep(dir, roleOf, target string, runner *fleetRunner) {
	if _, err := os.Stat(filepath.Join(dir, "devices", roleOf, "globals.toml")); err != nil {
		runner.skip("global tools", fmt.Sprintf("%s has no saved list of global tools (lmice fleet capture -d %s saves it)", roleOf, roleOf))
		return
	}
	runner.step("global tools", func() (string, error) {
		var ans struct {
			Tools []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			} `json:"tools"`
		}
		if err := fleetSelfJSON([]string{"deps", "globals", "apply", "--device", target, "--as", roleOf, "--yes", "--format", "json"}, fleetStepTimeout, &ans); err != nil {
			return "", err
		}
		byState := map[string][]string{}
		for _, t := range ans.Tools {
			st := t.State
			if st == "" {
				st = "unknown"
			}
			byState[st] = append(byState[st], t.Name)
		}
		states := make([]string, 0, len(byState))
		for st := range byState {
			states = append(states, st)
		}
		sort.Strings(states)
		parts := make([]string, len(states))
		for i, st := range states {
			parts[i] = fmt.Sprintf("%s: %s", st, strings.Join(byState[st], ", "))
		}
		said := strings.Join(parts, "; ")
		if _, hasFailed := byState["failed"]; hasFailed {
			return "", errors.New(said)
		}
		if said == "" {
			return "none saved", nil
		}
		return said, nil
	})
}

func fleetAnswered(code string) bool {
	return len(code) == 3 && (code[0] == '2' || code[0] == '3' || code[0] == '4')
}
