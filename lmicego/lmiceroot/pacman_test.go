//go:build !windows

package lmiceroot

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pacmanCall runs one function of pacman.sh with its arguments.
func pacmanCall(t *testing.T, call string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", "export LC_ALL=C\n" + PacmanLib + "\n" + call + ` "$@"`, "sh"}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v %s", call, err, out)
	}
	return string(out)
}

func TestPacmanBackupFilesAreReadAsMd5sumReadsThem(t *testing.T) {
	got := pacmanCall(t, "lm_pacman_backup", "testdata/pacman/local")
	want := "0123456789abcdef0123456789abcdef  /etc/ssh/sshd_config\n" +
		"fedcba9876543210fedcba9876543210  /etc/ssh/ssh_config\n" +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  /etc/makepkg.conf\n"
	// Sorted: the shell's glob order is the locale's.
	if sorted(got) != sorted(want) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestPacmanOwnedFilesLeaveFoldersOut(t *testing.T) {
	got := sorted(pacmanCall(t, "lm_pacman_owned", "testdata/pacman/local"))
	want := sorted("/etc/ssh/sshd_config\n/etc/ssh/ssh_config\n/usr/bin/ssh\n/etc/pacman.conf\n/usr/bin/pacman\n")
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// What the installer asked for before the machine was made is the stock
// machine; options, their values, files and repository prefixes are no
// package names.
func TestPacmanAskedNamesOnlySyncLinesAfterSince(t *testing.T) {
	got := pacmanCall(t, "lm_pacman_asked", "testdata/pacman/pacman.log", "2026-10-02T09:00")
	if want := "nginx\njq\nhtop\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	all := pacmanCall(t, "lm_pacman_asked", "testdata/pacman/pacman.log", "0000")
	if want := "base\nlinux\nlinux-firmware\nnginx\njq\nhtop\n"; all != want {
		t.Errorf("from the start: got %q, want %q", all, want)
	}
	// Before UNTIL: what the installer asked for, the stock machine.
	stock := pacmanCall(t, "lm_pacman_asked", "testdata/pacman/pacman.log", "0000", "2026-10-02T09:00")
	if want := "base\nlinux\nlinux-firmware\n"; stock != want {
		t.Errorf("until: got %q, want %q", stock, want)
	}
}

func TestPacmanRunsCountEachTransaction(t *testing.T) {
	got := pacmanCall(t, "lm_pacman_runs", "testdata/pacman/pacman.log")
	want := strings.Join([]string{
		"2026-10-01 09:00\tpacman -r /mnt -Sy --cachedir=/mnt/var/cache/pacman/pkg --noconfirm base linux linux-firmware\tinstall 2",
		"2026-11-02 10:15\tpacman -S --needed --noconfirm nginx extra/jq\tinstall 2",
		"2026-11-03 08:00\tpacman -Syu\tupgrade 2, remove 1",
		"2026-11-04 12:00\tpacman -U /tmp/build/tool-1.0-1-x86_64.pkg.tar.zst\tinstall 1",
		"2026-11-05 12:01\tpacman -S htop\tinstall 1",
	}, "\n") + "\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestPacmanTimesAreDpkgLogsShape(t *testing.T) {
	got := strings.Split(strings.TrimSpace(pacmanCall(t, "lm_pacman_times", "testdata/pacman/pacman.log")), "\n")
	if len(got) != 9 || got[0] != "2026-10-01 09:00:06" || got[len(got)-1] != "2026-11-05 12:01:00" {
		t.Errorf("got %q", got)
	}
}

func TestPacmanIgnoredAndReposReadPacmanConf(t *testing.T) {
	if got, want := pacmanCall(t, "lm_pacman_ignored", "testdata/pacman/pacman.conf"), "linux-lts\nnginx\n@gnome\ndocker\n"; got != want {
		t.Errorf("ignored: got %q, want %q", got, want)
	}
	if got, want := pacmanCall(t, "lm_pacman_repos", "testdata/pacman/pacman.conf"), "omarchy\nown-repo\n"; got != want {
		t.Errorf("repos: got %q, want %q", got, want)
	}
}

func TestArchRebootIsDueWhenTheRunningKernelsModulesAreGone(t *testing.T) {
	dir := t.TempDir()
	for name, when := range map[string]string{"7.2.14-arch1-1": "2026-11-03T08:00:00Z", "6.18.60-1-lts": "2026-10-01T09:00:00Z"} {
		path := filepath.Join(dir, name, "modules.builtin")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(path, nil, 0o644)
		at, _ := time.Parse(time.RFC3339, when)
		os.Chtimes(path, at, at)
	}
	if got := pacmanCall(t, "lm_arch_reboot", dir, "6.18.60-1-lts"); got != "" {
		t.Errorf("the running kernel is installed, got %q", got)
	}
	if got, want := pacmanCall(t, "lm_arch_reboot", dir, "7.2.10-arch1-1"), filepath.Join(dir, "7.2.14-arch1-1", "modules.builtin")+"\n"; got != want {
		t.Errorf("got %q, want the newest kernel %q", got, want)
	}
}

func TestPacmanMismatchKeepsChangedProgramsOnly(t *testing.T) {
	answer := strings.Join([]string{
		"warning: openssh: /usr/bin/ssh (SHA256 checksum mismatch)",
		"warning: openssh: /usr/bin/sshd (Size mismatch)",
		"warning: openssh: /usr/bin/scp (Modification time mismatch)",
		"backup file: openssh: /etc/ssh/sshd_config (Modification time mismatch)",
		"backup file: openssh: /etc/ssh/sshd_config (SHA256 checksum mismatch)",
		"warning: sudo: /etc/sudoers.d (Permissions mismatch)",
		"warning: sudo: /usr/lib/sudo/a file (MD5 checksum mismatch)",
		"warning: could not open file /etc/sudoers: Permission denied",
		"openssh: 120 total files, 0 altered files",
	}, "\n") + "\n"
	cmd := exec.Command("sh", "-c", PacmanLib+"\nlm_pacman_mismatch")
	cmd.Stdin = strings.NewReader(answer)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	want := "pkgfile=openssh|/usr/bin/ssh\npkgfile=openssh|/usr/bin/sshd\npkgfile=sudo|/usr/lib/sudo/a file\n"
	if string(out) != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestPacmanLibIsValidSh(t *testing.T) {
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(PacmanLib)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.HasPrefix(FactsScript, PacmanLib) {
		t.Error("facts.sh does not start with the pacman readers")
	}
}

func sorted(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i := 1; i < len(lines); i++ {
		for j := i; j > 0 && lines[j] < lines[j-1]; j-- {
			lines[j], lines[j-1] = lines[j-1], lines[j]
		}
	}
	return strings.Join(lines, "\n")
}
