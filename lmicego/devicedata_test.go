package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// dataHome is a home folder with one of each kind of place.
func dataHome(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	git := func(where string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	repo := func(rel string, ignore string) string {
		p := filepath.Join(dir, rel)
		mkdir(t, p)
		git(p, "init", "-q")
		if err := os.WriteFile(filepath.Join(p, ".gitignore"), []byte(ignore), 0o644); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(p, "main.go"), 2048)
		git(p, "add", ".")
		git(p, "commit", "-q", "-m", "first")
		return p
	}
	// Pushed: every commit on its remote, only build output ignored.
	bare := filepath.Join(dir, "remote.git")
	git(dir, "init", "-q", "--bare", bare)
	pushed := repo("Documents/code/pushed", "target/\n")
	git(pushed, "remote", "add", "origin", bare)
	git(pushed, "push", "-q", "origin", "main")
	write(t, filepath.Join(pushed, "target/debug/x"), 64<<10)
	// No remote at all.
	repo("Documents/code/solo", "")
	// Pushed, but with an ignored settings file no remote has.
	secret := repo("Documents/code/secret", ".env\n")
	git(secret, "remote", "add", "origin", bare)
	git(secret, "fetch", "-q", "origin")
	write(t, filepath.Join(secret, ".env"), 10)
	// A folder outside git, a settings folder, an agent's history.
	write(t, filepath.Join(dir, "Documents/notes/idea.txt"), 4096)
	write(t, filepath.Join(dir, ".config/editor/settings.json"), 1024)
	write(t, filepath.Join(dir, ".agent/sessions/one.jsonl"), 32<<10)
	write(t, filepath.Join(dir, "Downloads/file.bin"), 8192)
	// Rebuildable: a cache folder and a toolchain.
	write(t, filepath.Join(dir, ".cache/tool/blob"), 128<<10)
	write(t, filepath.Join(dir, ".rustup/toolchains/x"), 128<<10)
	write(t, filepath.Join(dir, ".cargo/registry/index/x"), 16<<10)
	write(t, filepath.Join(dir, ".cargo/config.toml"), 100)
	// lmice's retired copies.
	write(t, filepath.Join(dir, retiredRel, "handover-client-1/x"), 4096)
	// A handover's path and a place bearing its marker.
	write(t, filepath.Join(dir, "Documents/work/client/report.txt"), 4096)
	write(t, filepath.Join(dir, "Documents/work/mine.txt"), 1024)
	write(t, filepath.Join(dir, "Documents/acmecorp-demo/x.txt"), 1024)
	return dir
}

var testHandovers = []dataHandover{{Name: "worklaptop", Paths: []string{"Documents/work/client"}, Markers: []string{"acmecorp"}}}

func dataRun(t *testing.T, states []string) string {
	t.Helper()
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(dataProbe(testHandovers, states, false)), dataTimeout)
	if !r.Started || r.Code != 0 {
		t.Fatalf("the probe: %v %d %s", r.Err, r.Code, r.Stderr)
	}
	return r.Stdout
}

func placeOf(r DataReport, path string) DataPlace {
	for _, p := range r.Places {
		if p.Path == path {
			return p
		}
	}
	return DataPlace{}
}

func TestDataIsWhatNoRebuildBringsBack(t *testing.T) {
	dataHome(t)
	answer := dataRun(t, nil)
	rebuildable := []SpaceEntry{{Path: "Documents/code/pushed/target", Kind: "cargo", KiB: 64}}
	r := judgeData("here", answer, rebuildable, testHandovers)
	want := map[string]string{
		"Documents/code/pushed":   dataIsOnRemote,
		"Documents/code/solo":     dataIsData,
		"Documents/code/secret":   dataIsData,
		"Documents/notes":         dataIsData,
		".config/editor":          dataIsData,
		".agent":                  dataIsData,
		"Downloads":               dataIsData,
		".cache":                  dataIsRebuildable,
		".rustup":                 dataIsRebuildable,
		".cargo/registry":         dataIsRebuildable,
		".cargo/config.toml":      dataIsData,
		retiredRel:                dataIsLmice,
		"Documents/work/client":   dataIsEmployer,
		"Documents/work/mine.txt": dataIsData,
		"Documents/acmecorp-demo": dataIsEmployer,
		"remote.git":              dataIsData,
	}
	for path, verdict := range want {
		if got := placeOf(r, path); got.Verdict != verdict {
			t.Errorf("%s: %q (%s), want %q\n%s", path, got.Verdict, got.Why, verdict, answer)
		}
	}
	if p := placeOf(r, "Documents/code/solo"); p.Repo == nil || p.Repo.Remotes != 0 || p.Repo.Ahead != 1 || !strings.Contains(p.Why, "no remote, 1 commit") {
		t.Errorf("solo: %+v", p)
	}
	if p := placeOf(r, "Documents/code/secret"); p.Repo == nil || strings.Join(p.Repo.Kept, ",") != ".env" {
		t.Errorf("secret: %+v %+v", p, p.Repo)
	}
	if p := placeOf(r, "Documents/code/pushed"); len(p.Excluded) != 1 || p.Excluded[0] != "Documents/code/pushed/target" {
		t.Errorf("pushed keeps its build output out: %+v", p)
	}
	var sum uint64
	for _, p := range r.Places {
		if p.Verdict == dataIsData {
			sum += p.KiB
		}
	}
	if sum != r.DataKiB || r.DataKiB == 0 || r.Totals[dataIsRebuildable] < 256 {
		t.Errorf("totals: data %d (sum %d), %v", r.DataKiB, sum, r.Totals)
	}
	text := textData(r)
	for _, want := range []string{"here: ", "of data no rebuild brings back", "~/.agent", "left out:", "named by a handover", "~/Documents/acmecorp-demo", "lmice space data save -d here -n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

func TestDataVolumesAndStateAreJudged(t *testing.T) {
	answer := "home_dir=/home/u\nsudo=yes\nvolume=1.234GB|app_data\nvolume=350MB|db_acmecorp\nvolume=1.1GB|runner-toolcache\nvolume=0B|empty\ndocker_root=/var/lib/docker\nstate=2048|selfhost|/opt/selfhost-state\n"
	r := judgeData("box", answer, nil, testHandovers)
	if p := placeOf(r, "app_data"); p.Verdict != dataIsData || !p.Root || p.KiB != 1205078 {
		t.Errorf("app_data: %+v", p)
	}
	if placeOf(r, "db_acmecorp").Verdict != dataIsEmployer || placeOf(r, "runner-toolcache").Verdict != dataIsRebuildable {
		t.Errorf("volumes: %+v", r.Places)
	}
	if p := placeOf(r, "/opt/selfhost-state"); p.Verdict != dataIsData || !strings.Contains(p.Why, "selfhost") {
		t.Errorf("state: %+v", p)
	}
	plan := planData(r)
	if strings.Join(plan.root, ",") != "var/lib/docker/volumes/app_data/_data,opt/selfhost-state,var/lib/docker/volumes/empty/_data" || len(plan.left) != 0 {
		t.Errorf("plan: %+v", plan)
	}
	// Without sudo -n the root places are named and left out.
	r = judgeData("box", strings.Replace(answer, "sudo=yes", "sudo=no", 1), nil, nil)
	if plan := planData(r); len(plan.root) != 0 || len(plan.left) != 4 || len(r.Notes) != 1 {
		t.Errorf("no root: %+v %v", plan, r.Notes)
	}
}

func TestDockerSizesAreRead(t *testing.T) {
	for text, want := range map[string]uint64{"0B": 0, "15.54MB": 15175, "1.234GB": 1205078, "2kB": 1, "x": 0, "": 0} {
		if got := dockerKiB(text); got != want {
			t.Errorf("%q: %d, want %d", text, got, want)
		}
	}
}

func TestHandoversAreReadFromTheirFile(t *testing.T) {
	h, err := parseHandovers("[[handover]]\nname = \"laptop\"\nmarkers = [\"AcmeCorp\", \" \"]\npaths = [\"~/Documents/client\", \"~/handover/laptop/\", \"~\"]\n\n[handover.purge]\nx = 1\n")
	if err != nil || len(h) != 1 || h[0].Name != "laptop" || strings.Join(h[0].Markers, ",") != "acmecorp" || strings.Join(h[0].Paths, ",") != "Documents/client,handover/laptop" {
		t.Fatalf("%+v %v", h, err)
	}
	if _, err := parseHandovers("[[handover"); err == nil {
		t.Fatal("not TOML, read")
	}
	split := strings.Join(dataSplit(h), " ")
	for _, want := range []string{".config", ".local/share", ".cargo", "Documents", "handover", ".local/share/linuxmice"} {
		if !strings.Contains(" "+split+" ", " "+want+" ") {
			t.Errorf("split lacks %s: %s", want, split)
		}
	}
}

func TestDataTarScriptQuotesEveryPath(t *testing.T) {
	got := dataTarScript(`"$HOME"`, []string{"Documents/it's", ".agent"}, []string{"Documents/it's/target"}, []string{"path\tDocuments/it's", "path\t.agent"}, false)
	for _, want := range []string{
		"printf '%s\\n' 'path\tDocuments/it'\\''s' 'path\t.agent' > \"$l/.lmice-places\"\n",
		"\ntar -czf - --exclude='Documents/it'\\''s/target' -C \"$l\" .lmice-places -C \"$HOME\" -- 'Documents/it'\\''s' '.agent'\n",
		"\nc=$?\nrm -rf \"$l\"\nexit $c\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("got  %q\nlacks %q", got, want)
		}
	}
	if !strings.Contains(dataTarScript("/", []string{"opt/x"}, nil, []string{"path\topt/x"}, true), "sudo -n tar -czf - -C \"$l\" .lmice-places -C / -- 'opt/x'") {
		t.Error("root archive")
	}
}

func TestSpaceDataSaveMovesData(t *testing.T) {
	if commandData(Command{Name: "space", Data: dataShows}, []string{"data", "save"}) != dataMoves || commandData(Command{Name: "space", Data: dataShows}, []string{"data"}) != dataShows {
		t.Fatal("space data save is a move, space data shows")
	}
	if _, err := dataArgs([]string{"save", "extra"}); err == nil {
		t.Fatal("an extra word, taken")
	}
}

// TestSaveStreamsIntoAgeAndChecksIt: save packs the data places through a
// stand-in for age into the backup folder, with a .sha256, and a plan (-n)
// writes nothing.
func TestSaveStreamsIntoAgeAndChecksIt(t *testing.T) {
	dir := dataHome(t)
	bin := filepath.Join(dir, "bin")
	// age's stand-in: writes the age header and what it read to -o FILE.
	mkdir(t, bin)
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte("#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n{ printf 'age-encryption.org/v1\\n'; cat; } > \"$out\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldRecipient, oldStream := dataRecipient, dataStream
	t.Cleanup(func() { dataRecipient, dataStream = oldRecipient, oldStream })
	dataRecipient = func() (string, error) { return "age1" + strings.Repeat("q", 58), nil }
	var scripts []string
	dataStream = func(m Machine, this, script string, w io.Writer) (int, string, error) {
		scripts = append(scripts, script)
		return oldStream(m, this, script, w)
	}
	r := judgeData("here", dataRun(t, nil), []SpaceEntry{{Path: "Documents/code/pushed/target", Kind: "cargo", KiB: 64}}, testHandovers)

	var out bytes.Buffer
	if err := saveData(cli.Options{DryRun: true}, &out, Machine{ID: "here"}, "here", r); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, dataBackupDir)); err == nil || len(scripts) != 0 {
		t.Fatal("a plan wrote a backup")
	}
	out.Reset()
	if err := saveData(cli.Options{Yes: true, JSON: true}, &out, Machine{ID: "here"}, "here", r); err != nil {
		t.Fatalf("save: %v %s", err, out.String())
	}
	var saved DataSaved
	if err := json.Unmarshal(out.Bytes(), &saved); err != nil || len(saved.Files) != 1 || saved.Places == 0 {
		t.Fatalf("%v %s", err, out.String())
	}
	f := saved.Files[0]
	raw, err := os.ReadFile(f.Path)
	if err != nil || !strings.HasPrefix(string(raw), "age-encryption.org/v1\n") {
		t.Fatalf("the archive: %v", err)
	}
	sum, _ := os.ReadFile(f.Path + ".sha256")
	if !strings.HasPrefix(string(sum), f.SHA256+"  ") {
		t.Errorf("sha256 file: %q, want %s", sum, f.SHA256)
	}
	// What went in: the data places, without the handover's, the
	// rebuildable or the retired copies.
	list := exec.Command("tar", "-tzf", "-")
	list.Stdin = strings.NewReader(strings.TrimPrefix(string(raw), "age-encryption.org/v1\n"))
	names, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := string(names)
	for _, want := range []string{"Documents/notes/idea.txt", ".agent/sessions/one.jsonl", "Documents/code/solo/main.go", "Documents/code/secret/.env", ".cargo/config.toml", "Documents/work/mine.txt"} {
		if !strings.Contains(got, want) {
			t.Errorf("the archive lacks %s:\n%s", want, got)
		}
	}
	for _, never := range []string{"Documents/work/client", "acmecorp", ".cache", ".rustup", "registry", "retired", "Documents/code/pushed"} {
		if strings.Contains(got, never) {
			t.Errorf("the archive holds %s:\n%s", never, got)
		}
	}
}

// A device's own SSH keys are never backed up: a rebuild makes new ones.
func TestDataLeavesOutTheDevicesSSHKeys(t *testing.T) {
	answer := "home_dir=/home/u\nsudo=no\nfolder=12|.ssh\nfolder=40|notes\n"
	r := judgeData("box", answer, nil, nil)
	if p := placeOf(r, ".ssh"); p.Verdict != dataIsRebuildable || !strings.Contains(p.Why, "keys") {
		t.Errorf(".ssh: %+v", p)
	}
	if placeOf(r, "notes").Verdict != dataIsData {
		t.Errorf("notes: %+v", r.Places)
	}
	for _, path := range planData(r).home {
		if within(path, ".ssh") {
			t.Errorf("the backup takes %s", path)
		}
	}
}
