package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What lmice space reads outside the build output (space-system.sh) and
// what lmice clean does with it: the Go module cache, superseded versions,
// disk images, Docker, the journal and agents' scratchpads. Every test has
// its own home, its own /tmp, /etc and /var (LMICE_SPACE_ROOT) and
// stand-ins for docker, journalctl, go, sudo and systemctl: none reaches
// this machine's.

const (
	uuidOld  = "0b4e8f2a-1c3d-4e5f-8a9b-0c1d2e3f4a5b"
	uuidCwd  = "1c5f9a3b-2d4e-4f60-9bac-1d2e3f4a5b6c"
	uuidArgs = "2d60ab4c-3e5f-4071-acbd-2e3f4a5b6c7d"
)

// systemMachine is a home and a root with one of everything the system
// read knows, and stand-ins that log what they were asked into ROOT/log.
type systemMachine struct {
	home, root, log, retired string
	stop                     []func()
}

func newSystemMachine(t *testing.T) *systemMachine {
	t.Helper()
	linuxDeviceOnly(t, "the system read and its clean (space-system.sh: Docker, the journal, /tmp's scratchpads, versions behind a symbolic link; a Windows PC's space is cleanwin's)")
	m := &systemMachine{home: home(t), root: t.TempDir()}
	m.log = filepath.Join(m.root, "log")
	m.retired = filepath.Join(m.home, retiredRel)
	uid := strconv.Itoa(os.Getuid())
	// The Go module cache.
	write(t, filepath.Join(m.home, "go/pkg/mod/cache/download/x/@v/v1.zip"), 4096)
	// A tool with its versions side by side: 1.2.0 in use, 1.1.0 the one
	// to go back to, 1.0.0 superseded; notes.txt is no version.
	versions := filepath.Join(m.home, ".local/share/tool/versions")
	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		write(t, filepath.Join(versions, v), 8192)
		at := time.Now().Add(time.Duration(i-3) * 24 * time.Hour)
		if err := os.Chtimes(filepath.Join(versions, v), at, at); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(versions, "notes.txt"), 10)
	mkdir(t, filepath.Join(m.home, ".local/bin"))
	if err := os.Symlink("../share/tool/versions/1.2.0", filepath.Join(m.home, ".local/bin/tool")); err != nil {
		t.Fatal(err)
	}
	// Disk images: a VM disk and an installer image (sparse, 60 MB each),
	// and one too small to count.
	for _, f := range []string{"vm/drill.qcow2", "Downloads/os.iso"} {
		p := filepath.Join(m.home, f)
		write(t, p, 0)
		if err := os.Truncate(p, 60<<20); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(m.home, "vm/tiny.qcow2"), 1024)
	// Scratchpads: one finished session, one a process works in, one a
	// process names on its command line; a folder that is no session.
	top := filepath.Join(m.root, "tmp", "agent-"+uid, "-home-proj")
	for _, id := range []string{uuidOld, uuidCwd, uuidArgs} {
		write(t, filepath.Join(top, id, "scratchpad/big"), 64*1024)
		for _, p := range []string{filepath.Join(top, id, "scratchpad/big"), filepath.Join(top, id, "scratchpad"), filepath.Join(top, id)} {
			setOld(t, p, 2)
		}
	}
	write(t, filepath.Join(top, "not-a-session/file"), 10)
	for _, c := range []*exec.Cmd{exec.Command("sleep", "60"), exec.Command("sh", "-c", "sleep 60", "agent --resume "+uuidArgs)} {
		if c.Args[0] == "sleep" {
			c.Dir = filepath.Join(top, uuidCwd)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}
	// The journal's cap, set by a drop-in, and its disk.
	write(t, filepath.Join(m.root, "etc/systemd/journald.conf"), 0)
	if err := os.WriteFile(filepath.Join(m.root, "etc/systemd/journald.conf"), []byte("[Journal]\n#SystemMaxUse=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(m.root, "etc/systemd/journald.conf.d"))
	if err := os.WriteFile(filepath.Join(m.root, "etc/systemd/journald.conf.d/50-site.conf"), []byte("[Journal]\nSystemMaxUse=100M\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(m.root, "var/log"))
	// A VM disk moved aside earlier (listed as a retired copy).
	write(t, filepath.Join(m.retired, "vm-image-20260101-000000-old.qcow2/old.qcow2"), 2048)
	bin := fakeBin(t, map[string]string{
		"docker": `echo "docker $*" >> "` + m.log + `"
case "$1 $2" in
"system df") cat <<'EOF'
docker_image=sha256:aaaaaaaaaaaa00000000|0|1.5GB|2026-10-01 10:00:00 +0000 UTC|old/app:1
docker_image=sha256:aaaaaaaaaaaa00000000|0|1.5GB|2026-10-01 10:00:00 +0000 UTC|old/app:latest
docker_image=sha256:bbbbbbbbbbbb00000000|1|2GB|2026-10-01 10:00:00 +0000 UTC|used/app:1
docker_image=sha256:cccccccccccc00000000|0|300MB|2026-10-02 10:00:00 +0000 UTC|<none>:<none>
docker_cache=100MB|2026-10-01 10:00:00.5 +0000 UTC|false
docker_cache=50MB|2026-10-03 10:00:00.5 +0000 UTC|true
docker_volume=vol1|0|3GB
docker_volume=vol2|1|1GB
EOF
;;
"image inspect") [ "$3" = --format ] && { [ "$5" = aaaaaaaaaaaa ] && echo "old/app:1 old/app:latest" || echo; } ; exit 0 ;;
"ps -aq") case "$4" in ancestor=cccccccccccc) echo c1 ;; esac ;;
"info --format") echo "` + m.root + `" ;;
"volume inspect") exit 0 ;;
esac
exit 0`,
		"journalctl": `echo "journalctl $*" >> "` + m.log + `"
case "$1" in --disk-usage) echo "Archived and active journals take up 300.0M in the file system." ;; esac`,
		"go":        `echo "go $* GOMODCACHE=$GOMODCACHE" >> "` + m.log + `"`,
		"sudo":      `[ "$1" = -n ] && shift; exec "$@"`,
		"systemctl": `echo "systemctl $*" >> "` + m.log + `"`,
	})
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	shellEnv(t, m.home, true)
	t.Setenv("LMICE_SPACE_NO_SYSTEM", "")
	t.Setenv("LMICE_SPACE_ROOT", m.root)
	t.Setenv("GOMODCACHE", "")
	t.Setenv("GOPATH", "")
	return m
}

func (m *systemMachine) logged(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(m.log)
	return string(b)
}

func entryOf(r SpaceReport, path string) (SpaceEntry, bool) {
	for _, e := range r.Entries {
		if e.Path == path {
			return e, true
		}
	}
	return SpaceEntry{}, false
}

// Both probes read the same, and each kind is judged: the unused Docker
// image once (two tags), not the one a container uses; the build cache no
// build uses; the journal above its drop-in's cap; the finished session's
// scratchpad stale, the two held ones in use, the folder that is no
// session not at all; the superseded version only; the Go module cache by
// its age; the volume attached to nothing listed, never an entry; the disk
// images with their kind; the VM disk moved aside as a retired copy.
func TestSpaceReadsDockerJournalScratchpadsVersionsAndDiskImages(t *testing.T) {
	newSystemMachine(t)
	now := nowSeconds()
	r := scans(t, false, 14, now)
	uid := strconv.Itoa(os.Getuid())
	scratch := "/tmp/agent-" + uid + "/-home-proj/"
	want := map[string]struct {
		kind  string
		stale bool
	}{
		"docker:image/aaaaaaaaaaaa/old/app:1":              {"docker-image", true},
		"docker:image/cccccccccccc/<none>:<none>":          {"docker-image", true},
		"docker:build-cache":                               {"docker-cache", true},
		"journal:100M":                                     {"journal", true},
		scratch + uuidOld:                                  {"scratchpad", true},
		scratch + uuidCwd:                                  {"scratchpad", false},
		scratch + uuidArgs:                                 {"scratchpad", false},
		".local/share/tool/versions/1.0.0":                 {"old-version", true},
		"go/pkg/mod":                                       {"go-mod", false},
		retiredRel + "/vm-image-20260101-000000-old.qcow2": {"retired", false},
	}
	for path, w := range want {
		e, ok := entryOf(r, path)
		if !ok || e.Kind != w.kind || e.Stale != w.stale {
			t.Errorf("%s: %+v (found %v), want %+v", path, e, ok, w)
		}
	}
	for _, e := range r.Entries {
		if strings.Contains(e.Path, "bbbbbbbbbbbb") || strings.Contains(e.Path, "not-a-session") || strings.HasSuffix(e.Path, "1.1.0") || strings.HasSuffix(e.Path, "1.2.0") || strings.Contains(e.Path, "volume") {
			t.Errorf("should not be an entry: %+v", e)
		}
	}
	if e, _ := entryOf(r, "journal:100M"); e.KiB != 200*1024 {
		t.Errorf("journal above its cap: %d KiB", e.KiB)
	}
	if e, _ := entryOf(r, "docker:build-cache"); e.KiB != dockerKiB("100MB") {
		t.Errorf("build cache: %d KiB (the one in use counts not)", e.KiB)
	}
	if len(r.DockerVolumes) != 1 || r.DockerVolumes[0].Name != "vol1" {
		t.Errorf("volumes: %+v", r.DockerVolumes)
	}
	kinds := map[string]string{}
	for _, img := range r.DiskImages {
		kinds[img.Path] = img.Kind
	}
	if len(kinds) != 2 || kinds["vm/drill.qcow2"] != "vm" || kinds["Downloads/os.iso"] != "installer" {
		t.Errorf("disk images: %+v", r.DiskImages)
	}
	text := textSpace(r)
	for _, s := range []string{"disk images: 2", "--vm-image PATH", "Docker volumes attached to no container: 1", "vol1", "journal:100M", "docker:image/aaaaaaaaaaaa/old/app:1"} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}
	// The JSON a device's lmice-go answers keeps the lists.
	raw, _ := json.Marshal(r)
	again := linuxSpace("here", string(raw), 14, now)
	if len(again.DockerVolumes) != 1 || len(again.DiskImages) != 2 {
		t.Errorf("through JSON: %+v %+v", again.DockerVolumes, again.DiskImages)
	}
}

// With the disk measured, the Go probe hands space-system.sh the disk
// images its walk of the home folder found instead of the script's own
// find: the same images as the shell probe's, a file directly in the home
// folder and a name in capitals included, the folders find prunes, a file
// of exactly 50 MiB and a link to an image left out.
func TestTheHomeWalkFindsTheDiskImagesFindWould(t *testing.T) {
	m := newSystemMachine(t)
	sparse := func(rel string, size int64) {
		p := filepath.Join(m.home, rel)
		write(t, p, 0)
		if err := os.Truncate(p, size); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{"top.iso", "vm/deep/BIG.QCOW2", "proj/node_modules/x.iso", ".cache/y.qcow2", "proj/target/z.vmdk", "go/w.raw", "a/.git/v.vdi"} {
		sparse(rel, 60<<20)
	}
	sparse("vm/exact.raw", 50<<20)
	if err := os.Symlink(filepath.Join(m.home, "top.iso"), filepath.Join(m.home, "vm/link.iso")); err != nil {
		t.Fatal(err)
	}
	now := nowSeconds()
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(spaceShellScript(true)), spaceTimeout)
	if !r.Started {
		t.Fatal(r.Err)
	}
	facts, err := spaceFacts(true, spaceProbeLimit)
	if err != nil {
		t.Fatal(err)
	}
	paths := func(images []DiskImage) []string {
		var p []string
		for _, i := range images {
			p = append(p, i.Kind+" "+i.Path)
		}
		sort.Strings(p)
		return p
	}
	shell := paths(parseSpace("here", r.Stdout, 14, now).DiskImages)
	g := paths(parseSpace("here", strings.Join(facts, "\n"), 14, now).DiskImages)
	want := []string{"installer Downloads/os.iso", "installer top.iso", "vm vm/deep/BIG.QCOW2", "vm vm/drill.qcow2"}
	if strings.Join(shell, ",") != strings.Join(want, ",") || strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("disk images:\nshell %q\ngo    %q\nwant  %q", shell, g, want)
	}
}

// Without the system part (as every other test runs) only the home
// folder's kinds are read: no docker, no journal, no /tmp.
func TestTheSystemReadIsOffWhenTheTestsSaySo(t *testing.T) {
	m := newSystemMachine(t)
	t.Setenv("LMICE_SPACE_NO_SYSTEM", "1")
	r := scans(t, false, 14, nowSeconds())
	for _, e := range r.Entries {
		if isSystemPath(e.Path) || e.Kind == "scratchpad" {
			t.Errorf("read with the system part off: %+v", e)
		}
	}
	if strings.Contains(m.logged(t), "docker") || strings.Contains(m.logged(t), "journalctl") {
		t.Errorf("asked: %s", m.logged(t))
	}
}

// Clean takes each with its own tool, re-checked right before: docker
// image rm by its tags (never -f), the one a container came to use since
// is skipped; docker builder prune with the age as its filter; journalctl
// --vacuum-size to the cap, as root; go clean -modcache pinned to the
// folder; the finished scratchpad goes, the held ones stay; the superseded
// version goes, the newest other and the one in use stay.
func TestCleanTakesTheSystemKindsWithTheirOwnTools(t *testing.T) {
	m := newSystemMachine(t)
	uid := strconv.Itoa(os.Getuid())
	scratch := "/tmp/agent-" + uid + "/-home-proj/"
	plan := CleanReport{Device: "here", MinAgeDays: 14, Removed: []string{}, Skipped: []string{}, Failed: []string{}}
	for _, p := range []string{"docker:image/aaaaaaaaaaaa/old/app:1", "docker:image/cccccccccccc/<none>:<none>", "docker:build-cache", "journal:100M", "go/pkg/mod",
		scratch + uuidOld, scratch + uuidCwd, scratch + uuidArgs,
		".local/share/tool/versions/1.0.0", ".local/share/tool/versions/1.1.0", ".local/share/tool/versions/1.2.0"} {
		plan.Planned = append(plan.Planned, SpaceEntry{Path: p})
	}
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	log := m.logged(t)
	for _, s := range []string{
		"docker image rm old/app:1 old/app:latest",
		"docker builder prune --all --force --filter until=336h",
		"journalctl --vacuum-size=100M",
		"go clean -modcache GOMODCACHE=" + filepath.Join(m.home, "go/pkg/mod"),
	} {
		if !strings.Contains(log, s) {
			t.Errorf("not asked %q:\n%s", s, log)
		}
	}
	if strings.Contains(log, "image rm -f") || strings.Contains(log, "image rm --force") || strings.Contains(log, "image rm cccccccccccc") {
		t.Errorf("forced, or removed an image a container uses:\n%s", log)
	}
	removed := strings.Join(plan.Removed, "\n")
	skipped := strings.Join(plan.Skipped, "\n")
	for _, p := range []string{scratch + uuidOld, ".local/share/tool/versions/1.0.0", "docker:image/aaaaaaaaaaaa/old/app:1", "docker:build-cache", "journal:100M"} {
		if !strings.Contains(removed, p) {
			t.Errorf("not removed: %s (removed %v, skipped %v, failed %v %v)", p, plan.Removed, plan.Skipped, plan.Failed, plan.FailedWhy)
		}
	}
	for _, p := range []string{scratch + uuidCwd, scratch + uuidArgs, ".local/share/tool/versions/1.1.0", ".local/share/tool/versions/1.2.0", "docker:image/cccccccccccc/<none>:<none>"} {
		if !strings.Contains(skipped, p) {
			t.Errorf("not skipped: %s (skipped %v)", p, plan.Skipped)
		}
	}
	if exists(filepath.Join(m.root, "tmp/agent-"+uid+"/-home-proj", uuidOld)) || !exists(filepath.Join(m.root, "tmp/agent-"+uid+"/-home-proj", uuidCwd)) {
		t.Error("the scratchpads on disk do not match")
	}
	if exists(filepath.Join(m.home, ".local/share/tool/versions/1.0.0")) || !exists(filepath.Join(m.home, ".local/share/tool/versions/1.1.0")) {
		t.Error("the versions on disk do not match")
	}
}

// The journal needs root: without sudo -n clean says so and why.
func TestCleanSaysTheJournalNeedsRoot(t *testing.T) {
	m := newSystemMachine(t)
	if os.Getuid() == 0 {
		t.Skip("runs as root")
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(m.log), "nosudo"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	bin := fakeBin(t, map[string]string{"sudo": "exit 1"})
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	plan := CleanReport{Device: "here", Planned: []SpaceEntry{{Path: "journal:100M"}}, Removed: []string{}, Skipped: []string{}, Failed: []string{}}
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.Failed) != 1 || !strings.Contains(plan.FailedWhy["journal:100M"], "needs root") || strings.Contains(m.logged(t), "vacuum") {
		t.Fatalf("%+v %v", plan.Failed, plan.FailedWhy)
	}
}

// clean refuses what space-system.sh does not list in that shape.
func TestCleanAcceptsOnlyTheSystemPathsItKnows(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	for path, want := range map[string]bool{
		"docker:image/aaaaaaaaaaaa/old/app:1":               true,
		"docker:build-cache":                                true,
		"journal:596M":                                      true,
		"/tmp/agent-" + uid + "/-home-proj/" + uuidOld:      true,
		"go/pkg/mod":                                        true,
		".local/share/tool/versions/1.0.0":                  true,
		"docker:image/AAAAAAAAAAAA/x":                       false,
		"docker:image/aaaaaaaaaaaa":                         false,
		"docker:volume/vol1":                                false,
		"journal:big":                                       false,
		"journal:100":                                       false,
		"/tmp/agent-" + uid + "/-home-proj/not-a-uuid":      false,
		"/tmp/agent/-home-proj/" + uuidOld:                  false,
		"/tmp/agent-" + uid + "/../etc/" + uuidOld:          false,
		"/etc/agent-" + uid + "/p/" + uuidOld:               false,
		".local/share/tool/versions/current":                false,
		".local/share/tool/versions/../../../Documents/1.0": false,
		"pkg/mod": false,
	} {
		if got := isCachePath(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

// A named Docker volume and VM disk image: refused unless space lists
// them (a volume attached to no container, a VM disk nothing holds); a
// VM disk is moved into retired/ by default, removed with --delete; the
// volume goes with docker volume rm.
func TestCleanRemovesOnlyTheVolumesAndImagesNamed(t *testing.T) {
	m := newSystemMachine(t)
	space := SpaceReport{Device: "here", Status: "ok", DockerVolumes: []DockerVolume{{Name: "vol1", KiB: 10}},
		DiskImages: []DiskImage{{Kind: "vm", Path: "vm/drill.qcow2", KiB: 60}, {Kind: "vm", Path: "vm/running.qcow2", InUse: true}, {Kind: "installer", Path: "Downloads/os.iso"}}}
	for name, f := range map[string]cleanFlags{
		"unknown volume": {volumes: []string{"vol2"}},
		"image in use":   {images: []string{"vm/running.qcow2"}},
		"installer":      {images: []string{"Downloads/os.iso"}},
		"not listed":     {images: []string{"vm/other.qcow2"}},
	} {
		if _, err := namedPlan(space, f); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
	for _, words := range [][]string{{"--delete"}, {"--vm-image", "x.qcow2", "--kind", "node"}, {"--docker-volume", "-bad"}, {"--vm-image"}, {"--docker-volume", "v", "--emergency"}} {
		if _, err := cleanArgs(words); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", words, err)
		}
	}
	f, err := cleanArgs([]string{"--docker-volume", "vol1", "--vm-image", m.home + "/vm/drill.qcow2"})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := namedPlan(space, f)
	if err != nil || len(plan.Planned) != 2 || !strings.Contains(namedQuestion(plan), "move the VM disk image(s) ~/vm/drill.qcow2") || !strings.Contains(namedQuestion(plan), "gone for good") {
		t.Fatalf("%v %+v %s", err, plan.Planned, namedQuestion(plan))
	}
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	moved, _ := filepath.Glob(filepath.Join(m.retired, "vm-image-*-drill.qcow2/drill.qcow2"))
	if len(plan.Moved) != 1 || len(moved) != 1 || exists(filepath.Join(m.home, "vm/drill.qcow2")) || !strings.Contains(m.logged(t), "docker volume rm vol1") {
		t.Fatalf("moved %v %v, removed %v, failed %v %v\n%s", plan.Moved, moved, plan.Removed, plan.Failed, plan.FailedWhy, m.logged(t))
	}
	if !strings.Contains(removedText(plan), "Moved into retired/: ~/vm/drill.qcow2 -> ~/"+retiredRel+"/vm-image-") {
		t.Errorf("%s", removedText(plan))
	}
	// --delete removes it at once.
	write(t, filepath.Join(m.home, "vm/drill.qcow2"), 10)
	del := CleanReport{Device: "here", DeleteImages: true, Planned: []SpaceEntry{{Path: "vm/drill.qcow2", Kind: "vm-image"}}, Removed: []string{}, Skipped: []string{}, Failed: []string{}}
	if err := removeOn(Machine{ID: "here"}, "here", &del, 0); err != nil || len(del.Removed) != 1 || exists(filepath.Join(m.home, "vm/drill.qcow2")) {
		t.Fatalf("%v %+v", err, del)
	}
	// A named path in a shape clean does not pass is refused before the
	// device is asked.
	bad := CleanReport{Device: "here", Planned: []SpaceEntry{{Path: "vm/x.txt", Kind: "vm-image"}}}
	if err := removeOn(Machine{ID: "here"}, "here", &bad, 0); err == nil {
		t.Fatal("passed a path that is no VM disk")
	}
}

// journal-cap: -n changes nothing; -y writes the drop-in with the size
// asked, keeps the file it replaces as .bak-DATE, restarts journald and
// records the tweak; without a size the device's own default.
func TestJournalCapWritesTheDropInAsATweak(t *testing.T) {
	m := newSystemMachine(t)
	here := Machine{ID: "here"}
	file := filepath.Join(m.root, journalCapFile)
	var out strings.Builder
	if err := journalCapMachine(cli.Options{DryRun: true}, &out, here, "here", "", ""); err != nil || exists(file) || !strings.Contains(out.String(), "would cap the journal at") {
		t.Fatalf("-n: %v %s", err, out.String())
	}
	out.Reset()
	if err := journalCapMachine(cli.Options{Yes: true, JSON: true}, &out, here, "here", "256M", "test"); err != nil {
		t.Fatalf("%v %s", err, out.String())
	}
	b, _ := os.ReadFile(file)
	var r JournalCap
	if string(b) != "[Journal]\nSystemMaxUse=256M\n" || json.Unmarshal([]byte(out.String()), &r) != nil || !r.Executed || r.Cap != "256M" || !strings.Contains(m.logged(t), "systemctl restart systemd-journald") {
		t.Fatalf("%q %s", b, out.String())
	}
	out.Reset()
	if err := journalCapMachine(cli.Options{Yes: true}, &out, here, "here", "512M", ""); err != nil {
		t.Fatal(err)
	}
	if baks, _ := filepath.Glob(file + ".bak-*"); len(baks) != 1 {
		t.Fatalf("kept: %v", baks)
	}
	if err := journalCapMachine(cli.Options{}, &out, here, "here", "1k", ""); cli.ExitCode(err) != 2 {
		t.Fatalf("a size too small: %v", err)
	}
}

// The default cap is a 400th of the disk, between 128 MB and 1 GB, in
// whole MiB; journald.conf sizes read as journald reads them.
func TestTheJournalCapsSizes(t *testing.T) {
	for disk, want := range map[uint64]uint64{234e9 / 1024: 557 * 1024, 10e9 / 1024: 128 * 1024, 2e12 / 1024: 1024 * 1024} {
		if got := journalDefaultCap(disk); got != want {
			t.Errorf("disk %d KiB: %d, want %d", disk, got, want)
		}
	}
	for text, want := range map[string]uint64{"512M": 512 * 1024, "1G": 1024 * 1024, "2048K": 2048, "1048576": 1024, "1.5G": 1536 * 1024} {
		if got, ok := systemdSizeKiB(text); !ok || got != want {
			t.Errorf("%s: %d %v", text, got, ok)
		}
	}
	for _, text := range []string{"", "big", "-1G", "10%"} {
		if _, ok := systemdSizeKiB(text); ok {
			t.Errorf("%q read", text)
		}
	}
	if e, ok := journalEntry([]string{"300000", "1000000000", ""}); ok {
		t.Errorf("under its cap: %+v", e)
	}
}

// lmice space data counts an installer image as a download, not data: it
// is taken out of the place it lies in.
func TestSpaceDataLeavesInstallerImagesOut(t *testing.T) {
	answer := "home_dir=/h\nfolder=9000000|Downloads\nfolder=500|Notes\n"
	r := judgeData("box", answer, installerImages([]DiskImage{{Kind: "installer", Path: "Downloads/os.iso", KiB: 8000000}, {Kind: "vm", Path: "Downloads/x.qcow2", KiB: 1}}), nil)
	for _, p := range r.Places {
		if p.Path == "Downloads" && (p.KiB != 1000000 || len(p.Excluded) != 1 || p.Excluded[0] != "Downloads/os.iso") {
			t.Fatalf("%+v", p)
		}
	}
	if r.DataKiB != 1000500 {
		t.Fatalf("data: %d", r.DataKiB)
	}
}

// The disk check's emergency clean never takes the journal: it needs root.
func TestEmergencyLeavesTheJournal(t *testing.T) {
	space := SpaceReport{Device: "box", Status: "full", Disk: &DiskUse{UsedKiB: 99 * gib, SizeKiB: 100 * gib, FreeKiB: gib},
		Entries: []SpaceEntry{{Path: "journal:500M", Kind: "journal", KiB: gib, Stale: true}, {Path: "docker:build-cache", Kind: "docker-cache", KiB: gib, Stale: true}}}
	r := emergencyPlan(space, *space.Disk, uint64(time.Now().Unix()))
	for _, e := range r.Planned {
		if e.Kind == "journal" {
			t.Fatalf("%+v", r.Planned)
		}
	}
	if len(r.Planned) != 1 {
		t.Fatalf("%+v", r.Planned)
	}
}
