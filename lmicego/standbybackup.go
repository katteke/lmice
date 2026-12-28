package main

// lmice standby take-over --from-backup: the controller's repositories back
// within minutes on the device the person is at, from the newest nightly
// backup, with nothing running beforehand (no second machine kept on, as
// electricity is not free; the warm copy of standby.go is
// kept as an option for a Linux device that is on anyway, off unless set).
//
// What it brings back, and why only that (measured):
//   - The repositories, as plain bare git repositories: Forgejo publishes
//     builds for Linux only (forgejo-15.0.10-linux-amd64, -arm-6, -arm64),
//     and its program needs cgo and sqlite, so it does not run on a Mac.
//     git does, everywhere: the device's own SSH serves the copies (push and
//     fetch with ssh://USER@DEVICE/~/.local/state/linuxmice/standby/backup/
//     repositories/OWNER/REPO.git), on Linux and on a Mac alike, with
//     nothing to start and nothing listening that was not already. 13
//     repositories, 507 MB on the controller when measured (the GitHub mirrors are not
//     in the backup).
//   - Not Forgejo's web pages, issues or database, and not the GUI: lmice
//     itself is the management on every device already (recovery.md,
//     "Working without it").
//
// Where the backup comes from: the newest copy in this device's own
// [[verify]] folders of backups.toml, decrypted here with the backup key,
// where this device holds it; else on the device that holds it
// (--key-on DEVICE), which decrypts and sends only the repositories over
// the fleet's SSH. The key never leaves the device it is on, the plaintext
// archive is never written to disk, and Forgejo's generated hooks are left
// out (they call the Forgejo program).
//
// The fence: refused while the controller answers over the fleet's SSH or
// its own Tailscale says it is online; --force names the risk.
//
// Hand back: `lmice standby hand-back` pushes, repository by repository,
// only the refs that changed in the copy since it was restored, into the
// returning controller's Forgejo over Forgejo's own SSH with the person's
// own key, so Forgejo's hooks run as for any push. Nothing is forced: a
// branch that moved on both sides is refused and named, for the person to
// merge. A ref deleted in the copy is named and not deleted there. When
// every push was taken, the copy is removed: it is a second copy of private
// repositories on a device, and the controller holds all of it again.

import (
	"archive/tar"
	"bufio"
	"cmp"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// standbyRepoDir is the folder Forgejo (and Gitea) keep their
	// repositories in, inside their data folder (the image's /data): found
	// wherever the backup put that data folder, so no backup's layout is
	// lmice's to know.
	standbyRepoDir = "git/repositories/"
	// standbyBackupMeta is the first entry of the stream a key holder sends:
	// which archive it opened.
	standbyBackupMeta = ".lmice-backup"
)

var (
	// standbyDecrypt starts `age -d` on an archive with the backup key (a
	// variable: tests decrypt nothing).
	standbyDecrypt = func(key, archive string) (io.ReadCloser, func() error, error) {
		cmd := exec.Command(ageCommand(), "-d", "-i", key, archive)
		r, err := cmd.StdoutPipe()
		if err != nil {
			return nil, nil, err
		}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			return nil, nil, err
		}
		return r, func() error {
			if err := cmd.Wait(); err != nil {
				return fmt.Errorf("age: %s", cmp.Or(firstLine(stderr.String()), err.Error()))
			}
			return nil
		}, nil
	}
	// standbyStream runs a command on a machine over the fleet's SSH and
	// hands over its output as it comes (a variable: tests reach no device).
	standbyStream = func(m Machine, script string) (io.ReadCloser, func() error, error) {
		if len(m.SSH) == 0 {
			return nil, nil, errors.New("lmice fleet list gives no SSH command for " + m.ID)
		}
		cmd := exec.Command(m.SSH[0], append(append([]string{}, m.SSH[1:]...), "sh", "-c", shellQuote(script))...)
		r, err := cmd.StdoutPipe()
		if err != nil {
			return nil, nil, err
		}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			return nil, nil, err
		}
		return r, func() error {
			if err := cmd.Wait(); err != nil {
				return fmt.Errorf("%s: %s", m.ID, cmp.Or(firstLine(stderr.String()), err.Error()))
			}
			return nil
		}, nil
	}
	// standbyGit runs git in a repository (a variable: tests run their own).
	standbyGit = func(dir string, args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		return string(out), err
	}
	// standbyOnline says whether this machine's Tailscale sees a device
	// online (a variable: tests run no Tailscale).
	standbyOnline = func(name string) bool {
		raw, err := watchTailnet()
		if err != nil {
			return false
		}
		var st struct {
			Peer map[string]struct {
				HostName, DNSName string
				Online            bool
			}
		}
		if json.Unmarshal(raw, &st) != nil {
			return false
		}
		for _, p := range st.Peer {
			label, _, _ := strings.Cut(strings.TrimSuffix(p.DNSName, "."), ".")
			if strings.EqualFold(p.HostName, name) || strings.EqualFold(label, name) {
				return p.Online
			}
		}
		return false
	}
)

// standbyRestoreDir is where a takeover from a backup keeps the repositories.
func standbyRestoreDir(home string) string { return filepath.Join(standbyDir(home), "backup") }

func standbyBackupRepos(home string) string {
	return filepath.Join(standbyRestoreDir(home), "repositories")
}

func standbyBackupRefsPath(home string) string {
	return filepath.Join(standbyRestoreDir(home), "refs.json")
}

// newestOwnBackup is the newest copy, by each entry's own pattern and a
// tar inside age (*.tar.age), in this device's own [[verify]] folders of
// backups.toml.
func newestOwnBackup(home, this string) (string, error) {
	raw, err := settingsFile("backups", filepath.Join(home, ".config", "linuxmice", "backups.toml"))
	if err != nil {
		return "", fmt.Errorf("no backups.toml here (%v): this device keeps no copies of the backups", err)
	}
	entries, err := parseVerify(string(raw))
	if err != nil {
		return "", err
	}
	var best string
	var bestTime time.Time
	for _, e := range entries {
		if e.Device != "" && e.Device != this {
			continue
		}
		dir := e.Path
		if rest, ok := strings.CutPrefix(dir, "~/"); ok {
			dir = filepath.Join(home, rest)
		}
		matches, _ := filepath.Glob(filepath.Join(dir, cmp.Or(e.Pattern, "*.tar.age")))
		for _, f := range matches {
			if !strings.HasSuffix(f, ".tar.age") {
				continue
			}
			if info, err := os.Stat(f); err == nil && info.Mode().IsRegular() && info.ModTime().After(bestTime) {
				best, bestTime = f, info.ModTime()
			}
		}
	}
	if best == "" {
		return "", errors.New("no backup copy (*.tar.age) in this device's own [[verify]] folders of backups.toml")
	}
	return best, nil
}

// standbyBackupSend is the key holder's part (`lmice standby backup-repos`,
// asked over the fleet's SSH): the newest backup decrypted and filtered to
// the repositories, written to out as a tar stream, its first entry naming
// the archive. Nothing is written to disk.
func standbyBackupSend(this string, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	key := filepath.Join(home, verifyKey)
	if _, err := os.Stat(key); err != nil {
		return fmt.Errorf("%s holds no backup key (%s)", this, key)
	}
	archive, err := newestOwnBackup(home, this)
	if err != nil {
		return err
	}
	return standbyFilter(key, archive, out)
}

// standbyFilter decrypts an archive and writes its repositories (without
// their hooks) as a tar stream, the archive's name and time first.
func standbyFilter(key, archive string, out io.Writer) error {
	info, err := os.Stat(archive)
	if err != nil {
		return err
	}
	plain, wait, err := standbyDecrypt(key, archive)
	if err != nil {
		return err
	}
	defer plain.Close()
	tw := tar.NewWriter(out)
	meta := fmt.Sprintf("archive=%s\ntaken=%d\n", filepath.Base(archive), info.ModTime().Unix())
	if err := tw.WriteHeader(&tar.Header{Name: standbyBackupMeta, Mode: 0o600, Size: int64(len(meta)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := io.WriteString(tw, meta); err != nil {
		return err
	}
	br := bufio.NewReaderSize(plain, 1<<20)
	var stream io.Reader = br
	if hdr, _ := br.Peek(2); len(hdr) == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			wait()
			return fmt.Errorf("%s: %v", filepath.Base(archive), err)
		}
		defer gz.Close()
		stream = gz
	}
	tr := tar.NewReader(stream)
	repos := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			wait()
			return fmt.Errorf("%s: %v", filepath.Base(archive), err)
		}
		rel, ok := standbyRepoEntry(h.Name)
		if !ok || h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg {
			continue
		}
		if strings.Count(rel, "/") == 1 && h.Typeflag == tar.TypeDir {
			repos++
		}
		out := &tar.Header{Name: rel, Typeflag: h.Typeflag, Mode: h.Mode & 0o755, Size: h.Size, ModTime: h.ModTime}
		if h.Typeflag == tar.TypeDir {
			out.Size = 0
		}
		if err := tw.WriteHeader(out); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
	}
	if err := wait(); err != nil {
		return err
	}
	if repos == 0 {
		return fmt.Errorf("%s holds no Forgejo repositories (no .../%s in it)", filepath.Base(archive), standbyRepoDir)
	}
	return tw.Close()
}

// standbyRepoEntry is an archive entry's path below the repositories (the
// first git/repositories/ folder in its path), or false for one that is not
// a repository's or is a hook (Forgejo's generated hooks call its program).
func standbyRepoEntry(name string) (string, bool) {
	name = "/" + strings.TrimPrefix(name, "./")
	i := strings.Index(name, "/"+standbyRepoDir)
	if i < 0 {
		return "", false
	}
	rel := strings.TrimSuffix(name[i+1+len(standbyRepoDir):], "/")
	if rel == "" {
		return "", false
	}
	parts := strings.Split(rel, "/")
	if len(parts) >= 3 && parts[2] == "hooks" {
		return "", false
	}
	return rel, true
}

// standbyRestore writes the stream into dir: directories and plain files
// only, every path inside dir, the owner's alone. It answers the archive's
// name and time and the repositories (OWNER/REPO.git).
func standbyRestore(r io.Reader, dir string) (map[string]string, []string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	meta := map[string]string{}
	seen := map[string]bool{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if h.Name == standbyBackupMeta {
			raw, _ := io.ReadAll(io.LimitReader(tr, 4096))
			meta = lineValues(string(raw))
			continue
		}
		clean := path.Clean(h.Name)
		if path.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, nil, fmt.Errorf("refused a path outside the copy: %q", h.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(clean))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return nil, nil, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return nil, nil, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode&0o700|0o600))
			if err != nil {
				return nil, nil, err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return nil, nil, err
			}
			if err := f.Close(); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, fmt.Errorf("refused %q: only folders and plain files", h.Name)
		}
		if parts := strings.Split(clean, "/"); len(parts) >= 2 && strings.HasSuffix(parts[1], ".git") {
			seen[parts[0]+"/"+parts[1]] = true
		}
	}
	var repos []string
	for repo := range seen {
		repos = append(repos, repo)
	}
	sort.Strings(repos)
	return meta, repos, nil
}

// standbyRefs is a repository's refs: name to object.
func standbyRefs(repo string) (map[string]string, error) {
	raw, err := standbyGit(repo, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref in %s: %s", repo, firstLine(cmp.Or(raw, err.Error())))
	}
	refs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if obj, ref, ok := strings.Cut(line, " "); ok {
			refs[ref] = obj
		}
	}
	return refs, nil
}

// standbyTakeOverFromBackup is `lmice standby take-over --from-backup`.
func standbyTakeOverFromBackup(opts cli.Options, force bool, controller, keyOn string, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	rec := loadStandbyRecord(home)
	if controller == "" {
		controller = cmp.Or(rec.For, fleetSettings()["release_host"])
	}
	if !cli.PlainName(controller) {
		return cli.UsageError("name the controller whose repositories come back: --for CONTROLLER")
	}
	if controller == this {
		return cli.UsageError(fmt.Sprintf("%s is the controller itself: a takeover runs on another device", this))
	}
	if rec.TookOver != 0 {
		return fmt.Errorf("%s has taken over from %s since %s already: lmice standby says where things are", this, cmp.Or(rec.For, controller), time.Unix(rec.TookOver, 0).Format("2006-01-02 15:04"))
	}
	if cfg, ok, _ := loadStandbyConfig(home); ok && cfg.For == controller && rec.Copied != 0 {
		return fmt.Errorf("%s keeps a warm copy of %s from %s, newer than any backup: lmice standby take-over -y uses it", this, controller, time.Unix(rec.Copied, 0).Format("2006-01-02 15:04"))
	}
	// The fence: the controller must not answer over SSH nor be online on
	// the tailnet, or two copies would take pushes.
	forced := ""
	if c, ferr := findMachine(machines, controller); ferr == nil && c.leftAlone() == "" && standbyAnswers(c, this) == nil {
		forced = controller + " answers over the fleet's SSH"
	} else if standbyOnline(controller) {
		forced = controller + "'s Tailscale is online though its SSH does not answer"
	}
	if forced != "" && !force {
		return fmt.Errorf("refused: %s, so it runs and its Forgejo may still take pushes (a second copy would split the work). If it really is broken: lmice standby take-over --from-backup --force -y", forced)
	}
	// Where the backup is opened: here, with this device's key, or on the
	// device that holds it.
	key := filepath.Join(home, verifyKey)
	var holder Machine
	from := this
	if keyOn != "" && keyOn != this {
		if holder, err = findMachine(machines, keyOn); err != nil {
			return err
		}
		if holder.Windows || holder.leftAlone() != "" {
			return fmt.Errorf("%s cannot open the backup: %s", keyOn, cmp.Or(holder.leftAlone(), "a Windows PC holds no backup key"))
		}
		from = keyOn
	} else if _, serr := os.Stat(key); serr != nil {
		return cli.UsageError(fmt.Sprintf("%s holds no backup key: name the device that does, which opens the newest backup and sends only the repositories (the key stays there): --key-on DEVICE", this))
	}
	dir := standbyRestoreDir(home)
	unencrypted := ""
	if platform.NativeMac {
		unencrypted = " (FileVault keeps it encrypted on disk)"
	} else {
		unencrypted = " (on this disk as it is: encrypted only if the disk is)"
	}
	question := fmt.Sprintf("Take over %s's repositories on %s from the newest nightly backup, opened on %s? They land in %s%s, as plain git repositories served by this device's own SSH; nothing starts and nothing listens. %s The hand-back pushes what changed into %s's Forgejo and removes the copy.",
		controller, this, from, standbyBackupRepos(home), unencrypted, map[bool]string{true: "FORCED: " + forced + ".", false: controller + " does not answer."}[forced != ""], controller)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("standby.take-over", question, err) }()
	if _, serr := os.Stat(dir); serr == nil {
		// A copy left from an earlier attempt is kept aside, never mixed in.
		aside := dir + ".pre-" + standbyNow().Format("20060102T150405")
		if err := os.Rename(dir, aside); err != nil {
			return err
		}
		fmt.Fprintf(out, "an earlier copy was set aside: %s\n", aside)
	}
	var stream io.ReadCloser
	var wait func() error
	if from == this {
		archive, aerr := newestOwnBackup(home, this)
		if aerr != nil {
			return aerr
		}
		pr, pw := io.Pipe()
		done := make(chan error, 1)
		go func() {
			ferr := standbyFilter(key, archive, pw)
			pw.CloseWithError(ferr)
			done <- ferr
		}()
		stream, wait = pr, func() error { return <-done }
	} else {
		script := `g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || g=$(command -v lmice 2>/dev/null) || { echo "no lmice-go here" >&2; exit 1; }
exec "$g" standby backup-repos`
		if stream, wait, err = standbyStream(holder, script); err != nil {
			return err
		}
	}
	meta, repos, rerr := standbyRestore(stream, standbyBackupRepos(home))
	stream.Close()
	if werr := wait(); rerr == nil {
		rerr = werr
	}
	if rerr != nil {
		return fmt.Errorf("the repositories did not come back whole (%v); what arrived is in %s and nothing was taken over", rerr, dir)
	}
	if len(repos) == 0 {
		return fmt.Errorf("the backup held no repositories; nothing was taken over (%s)", dir)
	}
	snapshot := map[string]map[string]string{}
	for _, repo := range repos {
		refs, ferr := standbyRefs(filepath.Join(standbyBackupRepos(home), repo))
		if ferr != nil {
			return ferr
		}
		snapshot[repo] = refs
	}
	raw, _ := json.Marshal(snapshot)
	if err := writeWhole0600(standbyBackupRefsPath(home), append(raw, '\n')); err != nil {
		return err
	}
	now := standbyNow()
	rec = standbyRecord{TookOver: now.Unix(), TookBy: "person", Forced: forced, For: controller, From: meta["archive"], Repos: len(repos)}
	if t, perr := parseUnix(meta["taken"]); perr == nil {
		rec.FromTaken = t
	}
	user := cmp.Or(os.Getenv("USER"), "USER")
	rec.Where = []string{fmt.Sprintf("git over %s's SSH: ssh://%s@%s/~/%s/OWNER/REPO.git", this, user, this, standbyRelHome(home, standbyBackupRepos(home)))}
	if err := saveStandbyRecord(home, rec); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": standbySchema, "device": this, "for": controller, "from": rec.From, "repositories": repos, "where": rec.Where})
	}
	fmt.Fprintf(out, "%s has %d of %s's repositories from %s (taken %s), in %s.\n", this, len(repos), controller, rec.From, time.Unix(rec.FromTaken, 0).Format("2006-01-02 15:04"), standbyBackupRepos(home))
	fmt.Fprintf(out, "Push and fetch with git, from any device that reaches %s: %s\n", this, rec.Where[0])
	if len(repos) > 0 {
		fmt.Fprintf(out, "  for instance: git remote add standby ssh://%s@%s/~/%s/%s\n", user, this, standbyRelHome(home, standbyBackupRepos(home)), repos[0])
	}
	fmt.Fprintf(out, "Once %s is back: lmice standby hand-back -y (it pushes what changed into %s's Forgejo).\n", controller, controller)
	return nil
}

// standbyRelHome is a path relative to home, for an ssh:// address's ~/.
func standbyRelHome(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return p
}

func parseUnix(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscan(strings.TrimSpace(s), &n)
	return n, err
}

//go:embed standby-forgejo-ssh.sh
var standbyForgejoSSHFile string

// standbyForgejoSSHScript prints the controller's Forgejo SSH address lines
// (SSH_DOMAIN, SSH_PORT) from its app.ini, nothing else of it.
// It is standby-forgejo-ssh.sh without its last new line.
var standbyForgejoSSHScript = strings.TrimSuffix(standbyForgejoSSHFile, "\n")

// standbyHandBackFromBackup is `lmice standby hand-back` after a takeover
// from a backup: the changed refs pushed into the controller's Forgejo.
func standbyHandBackFromBackup(opts cli.Options, rec standbyRecord, to string, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	c, err := findMachine(machines, rec.For)
	if err != nil {
		return err
	}
	if c.leftAlone() != "" || standbyAnswers(c, this) != nil {
		return fmt.Errorf("%s does not answer yet: the hand-back pushes into its Forgejo, so it waits until it is back", rec.For)
	}
	if to == "" {
		raw, rerr := standbyRemote(c, this, standbyForgejoSSHScript, time.Minute)
		if rerr != nil {
			return rerr
		}
		f := lineValues(raw)
		if f["nothing"] != "" || f["ssh_domain"] == "" {
			return fmt.Errorf("%s's Forgejo SSH address could not be read (%s): name it, --to ssh://git@HOST:PORT/ (or an SSH alias with a colon, such as forgejo:)", rec.For, cmp.Or(f["nothing"], "no SSH_DOMAIN"))
		}
		to = "ssh://git@" + f["ssh_domain"] + ":" + cmp.Or(f["ssh_port"], "22") + "/"
	}
	if !strings.HasSuffix(to, "/") && !strings.HasSuffix(to, ":") {
		to += "/"
	}
	var snapshot map[string]map[string]string
	if raw, rerr := os.ReadFile(standbyBackupRefsPath(home)); rerr != nil || json.Unmarshal(raw, &snapshot) != nil {
		return fmt.Errorf("the refs as restored are missing (%s): nothing can be told apart, so nothing is pushed", standbyBackupRefsPath(home))
	}
	type plan struct {
		repo    string
		push    []string
		deleted []string
	}
	var plans []plan
	repos := make([]string, 0, len(snapshot))
	for repo := range snapshot {
		repos = append(repos, repo)
	}
	sort.Strings(repos)
	pushes := 0
	for _, repo := range repos {
		now, ferr := standbyRefs(filepath.Join(standbyBackupRepos(home), repo))
		if ferr != nil {
			return ferr
		}
		p := plan{repo: repo}
		for ref, obj := range now {
			if snapshot[repo][ref] != obj {
				p.push = append(p.push, ref)
			}
		}
		for ref := range snapshot[repo] {
			if _, ok := now[ref]; !ok {
				p.deleted = append(p.deleted, ref)
			}
		}
		sort.Strings(p.push)
		sort.Strings(p.deleted)
		pushes += len(p.push)
		if len(p.push)+len(p.deleted) > 0 {
			plans = append(plans, p)
		}
	}
	question := fmt.Sprintf("Hand %s's repositories back from %s: push %d changed ref(s) in %d repositories into its Forgejo at %s (nothing forced; a branch that moved on both sides is refused and named), then remove the copy in %s?", rec.For, this, pushes, len(plans), to, standbyRestoreDir(home))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("standby.hand-back", question, err) }()
	var failed []string
	for _, p := range plans {
		for _, ref := range p.deleted {
			fmt.Fprintf(out, "%s: %s was deleted here; not deleted on %s (delete it there by hand if meant)\n", p.repo, ref, rec.For)
		}
		if len(p.push) == 0 {
			continue
		}
		args := []string{"push", "--porcelain", to + p.repo}
		for _, ref := range p.push {
			args = append(args, ref+":"+ref)
		}
		raw, perr := standbyGit(filepath.Join(standbyBackupRepos(home), p.repo), args...)
		if perr != nil {
			failed = append(failed, fmt.Sprintf("%s: %s", p.repo, firstLine(cmp.Or(standbyRejected(raw), perr.Error()))))
			continue
		}
		fmt.Fprintf(out, "%s: pushed %s\n", p.repo, strings.Join(p.push, ", "))
	}
	if len(failed) > 0 {
		rec.PushError = ""
		saveStandbyRecord(home, rec)
		return fmt.Errorf("not handed back, the copy and the takeover stay: %s; merge those on a checkout, push to %s, then lmice standby hand-back -y again", strings.Join(failed, "; "), rec.For)
	}
	if err := os.RemoveAll(standbyRestoreDir(home)); err != nil {
		return fmt.Errorf("everything was pushed, but the copy could not be removed: %v", err)
	}
	rec = standbyRecord{HandedBack: standbyNow().Unix()}
	if err := saveStandbyRecord(home, rec); err != nil {
		return err
	}
	fmt.Fprintf(out, "Handed back: %d ref(s) pushed into %s's Forgejo; the copy on %s is removed.\n", pushes, c.ID, this)
	return nil
}

// standbyRejected is the refused lines of `git push --porcelain`.
func standbyRejected(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "!") {
			lines = append(lines, strings.TrimSpace(strings.TrimPrefix(line, "!")))
		}
	}
	return strings.Join(lines, "; ")
}
