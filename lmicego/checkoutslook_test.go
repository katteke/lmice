package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// gitdcy's answer for three checkouts (gitdcy.response.v1).
const gitdcyAnswer = `{"schema_version":"gitdcy.response.v1","component":"example.gitdcy","operation":"checkouts","outcome":"success","data":{"checkouts":[
{"path":"~/dev/github/linuxmice","state":"current","branch":"main","behind":0,"ahead":0,"changed":0,"head":"008aecd9 2026-11-27 harden","detail":"up to date"},
{"path":"~/dev/github/OveRusTeX","state":"behind","branch":"main","behind":1,"ahead":0,"changed":0,"head":"aaaa","upstream":"20760c3 CI off","detail":"1 commit(s) behind; checkouts update brings it up"},
{"path":"~/myskills","state":"changed","branch":"main","changed":2,"detail":"2 file(s) changed"}]}}`

func TestCheckoutsReadsTheIntegrationsAnswer(t *testing.T) {
	r, err := checkoutsReportFrom("pc1", []byte("fetching...\n"+gitdcyAnswer))
	if err != nil {
		t.Fatal(err)
	}
	if r.SchemaVersion != "linuxmice.checkouts.v1" || len(r.Checkouts) != 3 || r.Detail != "3 checkout(s) on pc1: 1 current, 1 behind, 1 changed" {
		t.Fatalf("%+v", r)
	}
	if c := r.Checkouts[1]; c.Device != "pc1" || c.Entry != "~/dev/github/OveRusTeX" || c.Behind != 1 || c.Upstream != "20760c3 CI off" {
		t.Errorf("%+v", c)
	}
	if !strings.Contains(checkoutsText(r), "~/dev/github/OveRusTeX  behind         1 commit(s) behind") {
		t.Errorf("text:\n%s", checkoutsText(r))
	}
	if _, err := checkoutsReportFrom("pc1", []byte(`{"outcome":"error","error":{"message":"not a repository"}}`)); err == nil || err.Error() != "not a repository" {
		t.Errorf("an error answer: %v", err)
	}
}

func TestCheckoutsAsksGitdcyForTheFleetFilesCheckouts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	this := platform.DeviceName("")
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	writeAt(t, filepath.Join(fleet, this+".toml"), "[fleet]\nname = \""+this+"\"\n[[device]]\nname = \""+this+"\"\ncheckouts = [\"~/dev/a\", \"~/dev/b\"]\n")
	program := filepath.Join(home, ".local", "bin", "gitdcy")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	writeAt(t, program, "stand-in")
	if err := os.Chmod(program, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "")
	var asked []string
	was := runIntegration
	t.Cleanup(func() { runIntegration = was })
	runIntegration = func(p string, args []string, _ time.Duration) ([]byte, error) {
		asked = append([]string{p}, args...)
		return []byte(gitdcyAnswer), nil
	}
	var out bytes.Buffer
	if err := checkoutsLook(cli.Options{}, &out, checkoutsRead); err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, " ") != program+" checkouts ~/dev/a ~/dev/b --format json" {
		t.Errorf("asked %v", asked)
	}
	// update asks first.
	if err := checkoutsLook(cli.Options{}, &out, checkoutsUpdate); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Errorf("update without -y: %v", err)
	}
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	if err := checkoutsLook(cli.Options{Yes: true}, &out, checkoutsUpdate); err != nil || strings.Join(asked[1:3], " ") != "checkouts update" {
		t.Errorf("update: %v %v", err, asked)
	}
}
