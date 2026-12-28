package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// install.sh with the fleet's authority (LMICE_CACERT): every request to
// the site is checked against it, the join's ask too; without it curl is
// called as before. curl is a stand-in that prints what it was given.
func TestInstallShChecksTheSiteAgainstTheFleetsAuthority(t *testing.T) {
	lib := installShLib(t, "")
	tools := t.TempDir()
	_ = os.WriteFile(filepath.Join(tools, "curl"), []byte("#!/bin/sh\necho \"curl $*\"\n"), 0o755)
	ca := filepath.Join(t.TempDir(), "lmice-ca.crt")
	_ = os.WriteFile(ca, []byte("authority\n"), 0o644)
	call := func(cacert string) string {
		cmd := exec.Command("sh", "-c", `. "$1"; cacert=$2; fetch https://head.fleet.internal:7346/install/lmice/latest out`, "t", lib, cacert)
		cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := call(ca); got != "curl -fsSL --retry 2 --cacert "+ca+" -o out https://head.fleet.internal:7346/install/lmice/latest" {
		t.Fatalf("with the authority: %s", got)
	}
	if got := call(""); got != "curl -fsSL --retry 2 -o out https://head.fleet.internal:7346/install/lmice/latest" {
		t.Fatalf("without: %s", got)
	}
	if !strings.Contains(installSh, `jf_status=$(curl -sS ${cacert:+--cacert} ${cacert:+"$cacert"} -o "$tmp/join.json"`) {
		t.Fatal("the join's ask is not checked against the authority")
	}
	// An authority that is not a file stops the line before anything.
	cmd := exec.Command("sh", "-c", `. "$1"; main`, "t", lib)
	cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"), "LMICE_CACERT=/nonexistent/lmice-ca.crt", "LMICE_BASE=https://head.fleet.internal:7346/install", "HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "LMICE_CACERT is not a file this account reads") || strings.Contains(string(out), "curl ") {
		t.Fatalf("a missing authority: %v %s", err, out)
	}
}
