package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeKitSources stands in for what the kit is made of on a machine: no
// lmice is run and nothing under /opt is read. The restore script it gives
// is a small one that puts the backup's services/ in place under
// $LMICE_RESTORE_ROOT and links the fleet folder as a restore does.
func fakeKitSources(t *testing.T, home, root string) {
	t.Helper()
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	site := defaultSiteDir(home)
	v := "2026.11.13-abcdef0123"
	write(filepath.Join(site, "install.sh"), `set -eu
mkdir -p "$HOME/.local/bin"
printf '#!/bin/sh\necho "lmice $*" >>"$RESTORE_LOG"\n' >"$HOME/.local/bin/lmice"
chmod 755 "$HOME/.local/bin/lmice"
echo "install from $LMICE_BASE" >>"$RESTORE_LOG"
`, 0o644)
	write(filepath.Join(site, "lmice", "latest"), v+"\ndarwin-arm64\nlinux-x86_64\nwindows-x86_64\n", 0o644)
	for _, target := range []string{"linux-x86_64", "darwin-arm64"} {
		for _, part := range []string{"", ".sha256", ".sha256.minisig"} {
			write(filepath.Join(site, "lmice", v, "lmice-"+v+"-"+target+".tar.gz"+part), target+part, 0o644)
		}
	}
	for _, tool := range []string{"micedale", "lmidentityd"} {
		dir := filepath.Join(home, ".local", "opt", tool, "2026.11.12-0123456789")
		write(filepath.Join(dir, "bin", tool), "#!/bin/sh\necho "+tool+"\n", 0o755)
		symlink(t, filepath.Join(dir, "bin", tool), filepath.Join(home, ".local", "bin", tool))
	}
	write(filepath.Join(home, ".config", "systemd", "user", "micedale.service"), "[Service]\nExecStart=%h/.local/bin/micedale serve\n", 0o644)
	write(filepath.Join(home, ".config", "systemd", "user", "linuxmice-identity.service"), "[Service]\nExecStart=%h/.local/bin/lmidentityd serve\n", 0o644)
	code, wrapper := filepath.Join(root, "opt", "plugroot"), filepath.Join(root, "usr", "local", "bin", "plugroot")
	write(filepath.Join(code, "bin", "plugroot"), "#!/bin/sh\necho \"plugroot $*\" >>\"$RESTORE_LOG\"\n", 0o755)
	write(filepath.Join(code, "plugroot.toml"), "# the manifest\n", 0o644)
	write(filepath.Join(code, "target", "debug", "big"), "a build that stays behind", 0o644)
	for _, path := range []string{".git/config", "web/node_modules/file", ".cache/file", ".env", "app/.env.local"} {
		write(filepath.Join(code, path), "local only", 0o600)
	}
	write(wrapper, "#!/bin/sh\nexec /opt/plugroot/bin/plugroot \"$@\"\n", 0o755)
	oldRoot, oldFleet, oldScript, oldAge := usbRoot, usbFleet, usbRestoreScript, usbAgePath
	usbRoot = root
	usbFleet = func() map[string]string {
		return map[string]string{"restore_first": "forgejo", "backup_marker": "host"}
	}
	usbRestoreScript = func(role string) ([]byte, error) {
		return []byte(`set -eu
t=$(mktemp -d)
tar -xf - -C "$t"
test -d "$t/host" || { echo "error=this is not a Plugroot critical backup"; exit 3; }
s=$LMICE_RESTORE_ROOT/opt/plugroot-state
mkdir -p "$s"
if [ -e "$s/services" ]; then mv "$s/services" "$s/services.pre-restore-$(date +%s%N)"; fi
mv "$t/services" "$s/services"
echo placed=services
mkdir -p "$HOME/.config/linuxmice"
ln -sfn "` + home + `/Documents/github/fleet" "$HOME/.config/linuxmice/fleet"
echo placed=linuxmice/config
echo absent=wireguard
echo "restore ` + role + `" >>"$RESTORE_LOG"
rm -rf "$t"
`), nil
	}
	// age is a stand-in of the test's own: the kit carries whatever program
	// it names, and a test that decrypts with it names the real one.
	age := filepath.Join(root, "usr", "bin", "age")
	write(age, "#!/bin/sh\necho age\n", 0o755)
	usbAgePath = func() (string, error) { return age, nil }
	t.Cleanup(func() {
		usbRoot, usbFleet, usbRestoreScript, usbAgePath = oldRoot, oldFleet, oldScript, oldAge
	})
}

// kitFixture is a machine with the kit's sources and a marked drive.
func kitFixture(t *testing.T) (home, root, folder string) {
	t.Helper()
	shippedComponents(t)
	root = t.TempDir()
	home = filepath.Join(root, "home", "src")
	folder = filepath.Join(root, "media", "STICK", usbFolder)
	os.MkdirAll(folder, 0o755)
	fakeKitSources(t, home, root)
	free := usbFree
	usbFree = func(string) (int64, error) { return 1 << 40, nil }
	t.Cleanup(func() { usbFree = free })
	return home, root, folder
}

// The kit: what a fresh machine needs, checked by its own SHA256SUMS,
// written once, written again only when it changed or was damaged, and
// never the key; Linux builds of lmice only, the services integration's code without its
// build output.
func TestTheRestoreKitIsWrittenWhenItChanged(t *testing.T) {
	needsPOSIXShell(t)
	home, _, folder := kitFixture(t)
	kit, top, info, err := buildKit(home, "server1", "backup-*.tar.age")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeKit(folder, kit, top, &info); err != nil || !info.Written {
		t.Fatalf("%v %+v", err, info)
	}
	var paths []string
	for _, f := range kit {
		paths = append(paths, f.Path)
	}
	want := "SHA256SUMS age install/install.sh install/lmice/2026.11.13-abcdef0123/lmice-2026.11.13-abcdef0123-linux-x86_64.tar.gz install/lmice/2026.11.13-abcdef0123/lmice-2026.11.13-abcdef0123-linux-x86_64.tar.gz.sha256 install/lmice/2026.11.13-abcdef0123/lmice-2026.11.13-abcdef0123-linux-x86_64.tar.gz.sha256.minisig install/lmice/latest programs/lmidentityd-2026.11.12-0123456789.tar.gz programs/micedale-2026.11.12-0123456789.tar.gz restore-backup.sh services/code.tar.gz services/command units/linuxmice-identity.service units/micedale.service"
	got := strings.Join(sortedCopy(paths), " ")
	if got != want {
		t.Fatalf("the kit holds\n%s\nwant\n%s", got, want)
	}
	if latest, _ := os.ReadFile(filepath.Join(folder, usbKitDir, "install", "lmice", "latest")); string(latest) != "2026.11.13-abcdef0123\nlinux-x86_64\n" {
		t.Fatalf("latest: %q", latest)
	}
	sums := func() error {
		cmd := exec.Command("sha256sum", "-c", "--status", usbKitSums)
		cmd.Dir = filepath.Join(folder, usbKitDir)
		return cmd.Run()
	}
	if err := sums(); err != nil {
		t.Fatalf("SHA256SUMS does not check: %v", err)
	}
	script, _ := os.ReadFile(filepath.Join(folder, usbRestoreSh))
	if strings.Contains(string(script), "@ROLE@") || !strings.Contains(string(script), "role='server1'") || !strings.Contains(string(script), "source_home='"+home+"'") || !strings.Contains(string(script), `"$here"/backup-*.tar.age`) {
		t.Fatalf("RESTORE.sh is not filled in:\n%s", script)
	}
	// The services integration's facts come from its component, the first
	// service from the fleet file.
	for _, want := range []string{"name='Plugroot'", "program='bin/plugroot'", "start='up'", "stop='down'", "first='forgejo'", "marker='host'", "code=$root'/opt/plugroot'", "state=$root'/opt/plugroot-state'", "wrapper='/usr/local/bin/plugroot'"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("RESTORE.sh lacks %s", want)
		}
	}
	if strings.Contains(string(script), "'@") {
		t.Error("RESTORE.sh keeps a value not filled in")
	}
	if out, err := exec.Command("sh", "-n", filepath.Join(folder, usbRestoreSh)).CombinedOutput(); err != nil {
		t.Fatalf("RESTORE.sh does not parse: %v %s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err == nil {
		if out, err := exec.Command("shellcheck", "-s", "sh", filepath.Join(folder, usbRestoreSh)).CombinedOutput(); err != nil {
			t.Fatalf("shellcheck on RESTORE.sh: %v\n%s", err, out)
		}
	}
	readme, _ := os.ReadFile(filepath.Join(folder, usbReadme))
	if !strings.Contains(string(readme), "sh RESTORE.sh --check") || !strings.Contains(string(readme), "server1") {
		t.Fatalf("README.txt:\n%s", readme)
	}
	// The integration's build output stays behind; its code goes.
	list, err := exec.Command("tar", "-tzf", filepath.Join(folder, usbKitDir, "services", "code.tar.gz")).Output()
	if err != nil || !strings.Contains(string(list), "plugroot/plugroot.toml") || strings.Contains(string(list), "target") {
		t.Fatalf("the integration's code: %v\n%s", err, list)
	}
	for _, excluded := range []string{".git/", "node_modules/", ".cache/", ".env"} {
		if strings.Contains(string(list), excluded) {
			t.Errorf("restore kit includes %s", excluded)
		}
	}
	// Unchanged: not written again.
	kit, top, info, _ = buildKit(home, "server1", "backup-*.tar.age")
	if err := writeKit(folder, kit, top, &info); err != nil || info.Written || !strings.Contains(info.Detail, "up to date") {
		t.Fatalf("an unchanged kit: %v %+v", err, info)
	}
	// A damaged file under unchanged sums: written again.
	os.WriteFile(filepath.Join(folder, usbKitDir, "units", "micedale.service"), []byte("damaged"), 0o644)
	os.MkdirAll(filepath.Join(folder, ".restore-kit.new", "x"), 0o755)
	kit, top, info, _ = buildKit(home, "server1", "backup-*.tar.age")
	if err := writeKit(folder, kit, top, &info); err != nil || !info.Written {
		t.Fatalf("a damaged kit: %v %+v", err, info)
	}
	if err := sums(); err != nil {
		t.Fatalf("after rewriting: %v", err)
	}
	for _, leftover := range []string{".restore-kit.new", ".restore-kit.old"} {
		if _, err := os.Stat(filepath.Join(folder, leftover)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind", leftover)
		}
	}
	// No room: refused, the kit there stays.
	usbFree = func(string) (int64, error) { return 10, nil }
	os.WriteFile(filepath.Join(home, ".config", "systemd", "user", "micedale.service"), []byte("[Service]\nchanged\n"), 0o644)
	kit, top, info, _ = buildKit(home, "server1", "backup-*.tar.age")
	if err := writeKit(folder, kit, top, &info); err == nil || !strings.Contains(err.Error(), "does not fit on the drive") || !strings.Contains(err.Error(), "the backup's copy stands") {
		t.Fatalf("no room: %v", err)
	}
	if err := sums(); err != nil {
		t.Fatalf("a refused kit damaged the old one: %v", err)
	}
	// Nothing of the kit is secret: no key, no token.
	for _, f := range append(kit, top...) {
		// RESTORE.sh and README.txt name the key's form; age's program holds
		// the prefix it looks for.
		if bytes.Contains(f.Data, []byte("AGE-SECRET-KEY-1")) && f.Path != usbRestoreSh && f.Path != usbReadme && f.Path != "age" {
			t.Errorf("%s holds an age key", f.Path)
		}
	}
}

func TestTheRestoreKitSaysWhatItLacks(t *testing.T) {
	needsPOSIXShell(t)
	home, _, _ := kitFixture(t)
	os.RemoveAll(defaultSiteDir(home))
	if _, _, _, err := buildKit(home, "server1", "backup-*.tar.age"); err == nil || !strings.Contains(err.Error(), "lmice tools installer build -y") {
		t.Fatalf("no install site: %v", err)
	}
	home, _, _ = kitFixture(t)
	usbRestoreScript = func(string) ([]byte, error) {
		return nil, errors.New("lmice fleet restore --as server1 --script: no device called server1")
	}
	if _, _, _, err := buildKit(home, "server1", "backup-*.tar.age"); err == nil || !strings.Contains(err.Error(), "no device called server1") {
		t.Fatalf("no restore script: %v", err)
	}
	home, _, _ = kitFixture(t)
	os.Remove(filepath.Join(home, ".local", "bin", "micedale"))
	_, _, info, err := buildKit(home, "server1", "backup-*.tar.age")
	if err != nil || strings.Join(info.Missing, ",") != "micedale" {
		t.Fatalf("a machine without the GUI: %v %+v", err, info)
	}
	home, _, _ = kitFixture(t)
	usbAgePath = func() (string, error) { return "", exec.ErrNotFound }
	kit, _, info, err := buildKit(home, "server1", "backup-*.tar.age")
	if err != nil || strings.Join(info.Missing, ",") != "age" || slices.ContainsFunc(kit, func(f kitFile) bool { return f.Path == "age" }) {
		t.Fatalf("a machine without age: %v %+v", err, info)
	}
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
