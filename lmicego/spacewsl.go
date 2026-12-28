// WSL's disks in lmice space and clean on lmice.exe. A WSL 2 distribution
// keeps its files in one virtual disk (ext4.vhdx) that grows as it is
// written and never shrinks by itself: a file deleted inside frees nothing
// on Windows. Made sparse, the disk gives back what is trimmed inside it
// (wsl --manage DISTRO --set-sparse true, learn.microsoft.com's WSL
// September 2023 update, read 2026-12-07, dump
// fetchedwebpages/wsl/2026-12-07-devblogs-microsoft-com-commandline-windows-subsystem-for-linux-september-2023-up.txt).
// Microsoft documents the command only in answers (learn.microsoft.com/en-us/answers/questions/1526083,
// read 2026-12-08, dump fetchedwebpages/wsl/2026-12-08-learn-microsoft-com-en-us-answers-questions-1526083-in-wsl2-with-sparse-vhd-the.txt),
// and its disk-space page gives wsl --manage as WSL 2.5 and later's (learn.microsoft.com/windows/wsl/disk-space,
// read 2026-12-08, dump fetchedwebpages/wsl/2026-12-08-learn-microsoft-com-en-us-windows-wsl-disk-space.txt).
// WSL 2.5 and later refuse it without --allow-unsafe, as sparse disks were
// found to corrupt data (github.com/microsoft/WSL/issues/13075, read
// 2026-12-07, dump fetchedwebpages/wsl/2026-12-07-github-com-microsoft-wsl-issues-13075.txt).
// Once a night's VM tests grew a distribution's disk to 117 GB while
// everything in it had been deleted.
//
// lmice space reads each disk's size (its length and what it takes on
// disk), whether it is sparse, and, in a distribution that runs, how full
// it is inside; a stopped one is not started to look. lmice clean
// --wsl-sparse DISTRO -y makes a stopped one sparse and trims it, never on
// its own: it needs every distribution stopped (wsl --shutdown), which only
// the person may decide.
package main

import (
	"context"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"strings"
	"time"
)

// WSLDisk is one WSL distribution's disk.
type WSLDisk struct {
	Distro string `json:"distro"`
	Path   string `json:"path"`
	// ApparentKiB is its length; AllocatedKiB what it takes on disk.
	ApparentKiB  uint64 `json:"apparent_kib"`
	AllocatedKiB uint64 `json:"allocated_kib"`
	Sparse       bool   `json:"sparse"`
	Running      bool   `json:"running"`
	// InsideUsedKiB and InsideFreeKiB are df's of / inside a distribution
	// that runs (0 when it does not).
	InsideUsedKiB uint64 `json:"inside_used_kib,omitempty"`
	InsideFreeKiB uint64 `json:"inside_free_kib,omitempty"`
	Fix           string `json:"fix,omitempty"`
}

// wslDistro is a distribution as WSL's registry lists it.
type wslDistro struct{ Name, Vhd string }

// What WSL is asked; a test replaces each.
var (
	spaceWSLDistros = readWSLDistros
	spaceWSLRunning = wslRunningNow
	spaceWSLRun     = wslRun
)

// wslRun runs wsl.exe with args and gives its output, read as WSL writes
// it (UTF-16 for its own messages, UTF-8 for a Linux command's).
func wslRun(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wsl.exe", args...)
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	out, err := cmd.CombinedOutput()
	return strings.ReplaceAll(string(out), "\x00", ""), err
}

// wslRunningNow are the distributions running now.
func wslRunningNow() []string {
	out, err := spaceWSLRun(30*time.Second, "--list", "--running", "--quiet")
	if err != nil {
		return nil
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(strings.TrimPrefix(line, string(rune(0xFEFF)))); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// readWSLDisks reads every distribution's disk.
func readWSLDisks() []WSLDisk {
	distros := spaceWSLDistros()
	if len(distros) == 0 {
		return nil
	}
	running := spaceWSLRunning()
	var out []WSLDisk
	for _, d := range distros {
		info, err := os.Stat(d.Vhd)
		if err != nil {
			continue
		}
		w := WSLDisk{Distro: d.Name, Path: d.Vhd, ApparentKiB: uint64(info.Size()+1023) / 1024, Sparse: sparseOf(info), Running: containsFold(running, d.Name)}
		w.AllocatedKiB = uint64(spaceAllocated(d.Vhd, info)+1023) / 1024
		if w.Running {
			// It runs already: df does not start it.
			if answer, err := spaceWSLRun(30*time.Second, "-d", d.Name, "--exec", "df", "-kP", "/"); err == nil {
				w.InsideUsedKiB, w.InsideFreeKiB = dfInside(answer)
			}
		}
		w.Fix = wslFix(w)
		out = append(out, w)
	}
	return out
}

// dfInside reads df -kP's line for /: used and available, in KiB.
func dfInside(answer string) (used, free uint64) {
	for _, line := range strings.Split(answer, "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[5] == "/" {
			u, ok1 := parseUint(f[2])
			a, ok2 := parseUint(f[3])
			if ok1 && ok2 {
				return u, a
			}
		}
	}
	return 0, 0
}

// wslTrimSlack: a sparse disk holding this much more than its files is
// worth a trim.
const wslTrimSlack = 10 * 1024 * 1024

// wslFix is what makes a distribution's disk give its room back.
func wslFix(w WSLDisk) string {
	switch {
	case !w.Sparse:
		return fmt.Sprintf("not sparse: it keeps the room of every file deleted in it. With WSL stopped (wsl --shutdown stops every distribution), lmice clean --wsl-sparse %[1]s -y runs wsl --manage %[1]s --set-sparse true --allow-unsafe and trims it (Microsoft warns that sparse disks may corrupt data: wsl --export %[1]s FILE.tar first)", w.Distro)
	case w.Running && w.InsideUsedKiB > 0 && w.AllocatedKiB > w.InsideUsedKiB+wslTrimSlack:
		return fmt.Sprintf("sparse, but holds %s more than its files: wsl -d %s -u root fstrim / gives it back", humanKiB(w.AllocatedKiB-w.InsideUsedKiB), w.Distro)
	}
	return ""
}

// wslLines are the WSL disks' lines of lmice space's text.
func wslLines(disks []WSLDisk) []string {
	if len(disks) == 0 {
		return nil
	}
	lines := []string{"  WSL disks:"}
	for _, w := range disks {
		state := "stopped (not started to look inside)"
		if w.Running {
			state = "running"
			if w.InsideUsedKiB > 0 {
				state += fmt.Sprintf(", %s used and %s free inside", humanKiB(w.InsideUsedKiB), humanKiB(w.InsideFreeKiB))
			}
		}
		sparse := "not sparse"
		if w.Sparse {
			sparse = "sparse"
		}
		lines = append(lines, fmt.Sprintf("  %9s  %s, %s on disk of %s, %s, %s", humanKiB(w.AllocatedKiB), w.Distro, humanKiB(w.AllocatedKiB), humanKiB(w.ApparentKiB), sparse, state), "             "+w.Path)
		if w.Fix != "" {
			lines = append(lines, "             fix: "+w.Fix)
		}
	}
	return lines
}

// wslSparseArgs reads clean's --wsl-sparse DISTRO.
func wslSparseArgs(rest []string) (string, []string, error) {
	var distro string
	var other []string
	for i := 0; i < len(rest); i++ {
		flag, value, inline := strings.Cut(rest[i], "=")
		if flag != "--wsl-sparse" {
			other = append(other, rest[i])
			continue
		}
		if !inline {
			if i+1 >= len(rest) {
				return "", nil, cli.UsageError("--wsl-sparse needs a distribution's name (lmice space lists them)")
			}
			i++
			value = rest[i]
		}
		if distro != "" || value == "" || strings.HasPrefix(value, "-") {
			return "", nil, cli.UsageError("--wsl-sparse takes one distribution's name")
		}
		distro = value
	}
	if distro != "" && len(other) > 0 {
		return "", nil, cli.UsageError("--wsl-sparse DISTRO goes alone (lmice clean --wsl-sparse DISTRO -y)")
	}
	return distro, other, nil
}

// wslSparseClean makes a stopped distribution's disk sparse and trims it:
// wsl --manage DISTRO --set-sparse true --allow-unsafe, then fstrim inside
// it (which starts it) and wsl --terminate DISTRO. It refuses while any
// distribution runs: setting it needs WSL stopped, and wsl --shutdown
// stops every one, the person's to decide.
func wslSparseClean(opts cli.Options, out io.Writer, name string) (approved string, err error) {
	if !platform.NativeWindows {
		return "", cli.UsageError("--wsl-sparse is lmice.exe's: WSL's disks are on the Windows PC")
	}
	var disk *WSLDisk
	disks := readWSLDisks()
	for i := range disks {
		if strings.EqualFold(disks[i].Distro, name) {
			disk = &disks[i]
		}
	}
	if disk == nil {
		var names []string
		for _, d := range disks {
			names = append(names, d.Distro)
		}
		return "", cli.UsageError(fmt.Sprintf("no WSL distribution %q here (there are: %s)", name, strings.Join(names, ", ")))
	}
	if running := spaceWSLRunning(); len(running) > 0 {
		return "", fmt.Errorf("WSL runs (%s): stop it first with wsl --shutdown, which stops every distribution and what runs in it, then run this again", strings.Join(running, ", "))
	}
	steps := []string{"wsl --manage " + disk.Distro + " --set-sparse true --allow-unsafe"}
	if disk.Sparse {
		steps = nil
	}
	steps = append(steps, "wsl -d "+disk.Distro+" -u root --exec fstrim /", "wsl --terminate "+disk.Distro)
	question := fmt.Sprintf("Make %s's disk (%s, %s on disk) give back the room of what was deleted in it: %s? Microsoft warns that a sparse disk may corrupt data; wsl --export %s FILE.tar keeps a copy first", disk.Distro, disk.Path, humanKiB(disk.AllocatedKiB), strings.Join(steps, ", then "), disk.Distro)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	before := disk.AllocatedKiB
	if !disk.Sparse {
		if answer, err := spaceWSLRun(10*time.Minute, "--manage", disk.Distro, "--set-sparse", "true", "--allow-unsafe"); err != nil {
			return question, fmt.Errorf("wsl --manage %s --set-sparse true --allow-unsafe: %v: %s", disk.Distro, err, strings.TrimSpace(answer))
		}
	}
	answer, trimErr := spaceWSLRun(10*time.Minute, "-d", disk.Distro, "-u", "root", "--exec", "fstrim", "/")
	_, _ = spaceWSLRun(time.Minute, "--terminate", disk.Distro)
	if trimErr != nil {
		return question, fmt.Errorf("%s is sparse, but fstrim inside it failed: %v: %s", disk.Distro, trimErr, strings.TrimSpace(answer))
	}
	after := before
	if info, err := os.Stat(disk.Path); err == nil {
		after = uint64(spaceAllocated(disk.Path, info)+1023) / 1024
	}
	done := fmt.Sprintf("%s's disk is sparse and trimmed: %s on disk, was %s", disk.Distro, humanKiB(after), humanKiB(before))
	if _, err := fmt.Fprintln(out, done+"."); err != nil {
		return question, err
	}
	return question + " Done: " + done + ".", nil
}
