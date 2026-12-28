package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// standInAge puts a stand-in for age first on PATH: -r ... -o FILE writes the
// age header and its input to FILE; -d -i KEY drops the header again.
func standInAge(t *testing.T, dir string) {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	mkdir(t, bin)
	script := "#!/bin/sh\ncase \" $* \" in *' -d '*) tail -c +23; exit 0;; esac\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n{ printf 'age-encryption.org/v1\\n'; cat; } > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestRestorePutsEachPlaceBackAndKeepsWhatIsThere: a saved home archive
// carries its list of places, and a restore streams it through the key's
// age into the device, each place back, what was there kept as
// .pre-restore-STAMP and nothing overwritten; the unpacking folder goes.
func TestRestorePutsEachPlaceBackAndKeepsWhatIsThere(t *testing.T) {
	dir := dataHome(t)
	standInAge(t, dir)
	oldRecipient := dataRecipient
	t.Cleanup(func() { dataRecipient = oldRecipient })
	dataRecipient = func() (string, error) { return "age1" + strings.Repeat("q", 58), nil }
	if err := os.WriteFile(filepath.Join(dir, "Documents/notes/idea.txt"), []byte("before the wipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := judgeData("here", dataRun(t, nil), nil, testHandovers)
	var out bytes.Buffer
	if err := saveData(cli.Options{Yes: true, JSON: true}, &out, Machine{ID: "here"}, "here", r); err != nil {
		t.Fatalf("save: %v %s", err, out.String())
	}
	var saved DataSaved
	if err := json.Unmarshal(out.Bytes(), &saved); err != nil || len(saved.Files) != 1 {
		t.Fatalf("%v %s", err, out.String())
	}
	name := filepath.Base(saved.Files[0].Path)
	sets := dataSets("here", []string{name, name + ".sha256", "other-20260101-000000-home.tar.gz.age"})
	if len(sets) != 1 || sets[0].Files["home"] != name {
		t.Fatalf("sets: %+v", sets)
	}
	// Since the backup the place changed, and one is gone.
	if err := os.WriteFile(filepath.Join(dir, "Documents/notes/idea.txt"), []byte("written since"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, ".agent")); err != nil {
		t.Fatal(err)
	}
	stamp := sets[0].Stamp
	key := filepath.Join(dir, "key")
	part, err := dataRestorePart(Machine{ID: "here"}, Machine{ID: "here"}, "here", saved.Files[0].Path, key, stamp, "home")
	if err != nil {
		t.Fatalf("restore: %v %+v", err, part)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "Documents/notes/idea.txt")); string(got) != "before the wipe" {
		t.Errorf("the place holds %q", got)
	}
	aside := filepath.Join(dir, "Documents/notes.pre-restore-"+stamp, "idea.txt")
	if got, _ := os.ReadFile(aside); string(got) != "written since" {
		t.Errorf("what was there is not kept aside: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".agent/sessions/one.jsonl")); err != nil {
		t.Errorf("a place that was gone did not come back: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".agent.pre-restore-"+stamp)); err == nil {
		t.Error("a place that was not there was moved aside")
	}
	if part.Left != "" || len(part.Failed) != 0 || len(part.Restored) == 0 {
		t.Errorf("part: %+v", part)
	}
	if _, err := os.Stat(filepath.Join(dir, ".local/share/linuxmice/restore-"+stamp+"-home")); err == nil {
		t.Error("the unpacking folder stayed")
	}
	// A second restore of the same backup, opened on the device that holds
	// the key (its SSH a plain shell here), keeps what the first put back
	// under a numbered name, and the first one's copy as it was.
	write(t, filepath.Join(dir, verifyKey), 10)
	holder := Machine{ID: "keybox", SSH: []string{"sh", "-c"}}
	part, err = dataRestorePart(holder, Machine{ID: "here"}, "here", saved.Files[0].Path, "", stamp, "home")
	if got, _ := os.ReadFile(aside); err != nil || string(got) != "written since" {
		t.Errorf("a second restore changed what the first kept: %q %v %+v", got, err, part)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "Documents/notes.pre-restore-"+stamp+"-2", "idea.txt")); string(got) != "before the wipe" {
		t.Errorf("the second restore did not keep what was there: %q %+v", got, part)
	}
	if _, err := os.Stat(filepath.Join(dir, "Documents/notes.pre-restore-"+stamp, "notes")); err == nil {
		t.Error("a place was moved into an earlier copy")
	}
}

// The list of places names Docker volumes with their compose labels and
// the compose projects; the probe's compose lines are read.
func TestComposeProjectsAndTheirVolumesAreData(t *testing.T) {
	answer := "home_dir=/home/u\nsudo=yes\nvolume=1MB|app_data\nvolume=1MB|loose\nvolume_label=app_data|app|data\nvolume_label=loose||\n" +
		`compose=[{"Name":"app","Status":"exited(2)","ConfigFiles":"/home/u/Documents/github/app/compose.yaml"}]` + "\ndocker_root=/var/lib/docker\n"
	r := judgeData("box", answer, nil, nil)
	if p := placeOf(r, "app_data"); p.Project != "app" || p.ComposeVolume != "data" || !strings.Contains(p.Why, "compose project app") {
		t.Errorf("app_data: %+v", p)
	}
	if len(r.Compose) != 1 || r.Compose[0].Name != "app" || strings.Join(r.Compose[0].Volumes, ",") != "app_data" {
		t.Fatalf("compose: %+v", r.Compose)
	}
	list := strings.Join(planData(r).rootList, "\n")
	for _, want := range []string{"volume\tvar/lib/docker/volumes/app_data/_data\tapp_data\tapp\tdata", "volume\tvar/lib/docker/volumes/loose/_data\tloose\t\t", "compose\tapp\t~/Documents/github/app/compose.yaml"} {
		if !strings.Contains(list, want) {
			t.Errorf("the list lacks %q:\n%s", want, list)
		}
	}
	if !strings.HasSuffix(list, "compose\tapp\t~/Documents/github/app/compose.yaml") {
		t.Errorf("compose projects come last, once their volumes are back:\n%s", list)
	}
	if !strings.Contains(textData(r), "compose project app (exited(2))") {
		t.Errorf("text: %s", textData(r))
	}
}

func TestRestoreAndPullWords(t *testing.T) {
	if from, key, err := dataRestoreArgs([]string{"--from", "old", "--key-on", "mac"}); err != nil || from != "old" || key != "mac" {
		t.Errorf("%s %s %v", from, key, err)
	}
	for _, bad := range [][]string{{}, {"--from"}, {"--from", "old", "x"}} {
		if _, _, err := dataRestoreArgs(bad); err == nil {
			t.Errorf("%v taken", bad)
		}
	}
	if from, err := dataPullArgs([]string{"--from", "host"}); err != nil || from != "host" {
		t.Errorf("%s %v", from, err)
	}
	for _, words := range [][]string{{"data", "restore"}, {"data", "pull"}} {
		if commandData(Command{Name: "space", Data: dataShows}, words) != dataMoves {
			t.Errorf("%v moves data", words)
		}
	}
	if !strings.Contains(dataRestoreScript("20261206-120000", "root"), `s="/var/lib/linuxmice-restore-20261206-120000-root"`) {
		t.Error("the root part unpacks under /var/lib")
	}
}

// A pull copies an archive and its .sha256, checked, and refuses one that
// does not match.
func TestPullFetchesCheckedCopies(t *testing.T) {
	dir := home(t)
	setTestHome(t, dir)
	needsPOSIXShell(t)
	name := "box-20261206-120000-home.tar.gz.age"
	src := filepath.Join(dir, dataBackupDir, "box", name)
	write(t, src, 4096)
	sum, _ := dataFileSHA256(src)
	if err := os.WriteFile(src+".sha256", []byte(sum+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "copies")
	if err := dataFetch(Machine{ID: "here"}, "here", root, "box", name); err != nil {
		t.Fatal(err)
	}
	if got, _ := dataFileSHA256(filepath.Join(root, "box", name)); got != sum {
		t.Error("the copy differs")
	}
	if kept := dataKept(root); len(kept) != 1 || kept[0].Device != "box" {
		t.Errorf("kept: %+v", kept)
	}
	if err := os.WriteFile(src+".sha256", []byte(strings.Repeat("0", 64)+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dataFetch(Machine{ID: "here"}, "here", filepath.Join(dir, "other"), "box", name); err == nil {
		t.Error("a copy that does not match was kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "other", "box", name)); err == nil {
		t.Error("a copy that does not match is there")
	}
}
