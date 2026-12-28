package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The probe's part for a head's login surface, run alone on files of its
// own: the record and the snapshot as PART|SHA256 with their times.
func TestTheProbeReadsTheLoginSurface(t *testing.T) {
	start := strings.Index(intrusionProbe, "srec=${SURFACE_DIR")
	end := strings.Index(intrusionProbe, "# A library every program loads first")
	part := intrusionProbe[start:end]
	dir := t.TempDir()
	run := func() string {
		cmd := exec.Command("sh", "-c", part)
		cmd.Env = append(os.Environ(), "SURFACE_DIR="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if out := run(); out != "" {
		t.Fatalf("no record, nothing said: %q", out)
	}
	sum := strings.Repeat("a", 64)
	os.WriteFile(filepath.Join(dir, "login-surface"), []byte("sudoers "+sum+"\nkeys:ops "+sum+"\n"), 0o644)
	out := run()
	for _, want := range []string{"surface_rec=sudoers|" + sum, "surface_rec=keys:ops|" + sum, "surface_now_at=unread", "surface_rec_at="} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	os.WriteFile(filepath.Join(dir, "snapshot"), []byte("sudoers "+sum+"\n"), 0o640)
	out = run()
	if !strings.Contains(out, "surface_now=sudoers|"+sum) || strings.Contains(out, "unread") {
		t.Errorf("the snapshot is not read: %q", out)
	}
	d := parseIntrusion("head", out+"done=ok\n")
	if len(d.facts.surfaceRec) != 2 || len(d.facts.surfaceNow) != 1 || d.facts.surfaceNowAt == 0 {
		t.Errorf("%+v", d.facts)
	}
}

func TestJudgeSurface(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return fmt.Sprint(now.Add(-d).Unix()) }
	judge := func(lines ...string) []IntrusionFinding {
		d := parseIntrusion("head", strings.Join(append(lines, "done=ok"), "\n"))
		judgeSurface(&d, now)
		return d.Findings
	}
	rec := []string{"surface_rec_at=" + at(2*time.Hour), "surface_rec=sudoers|" + a, "surface_rec=keys:ops|" + a, "surface_rec=sshd|" + a, "surface_rec=ufw-ssh|" + a}
	same := []string{"surface_now_at=" + at(10*time.Minute), "surface_now=sudoers|" + a, "surface_now=keys:ops|" + a, "surface_now=sshd|" + a, "surface_now=ufw-ssh|" + a}
	if f := judge(); len(f) != 0 {
		t.Errorf("no record (not a head): %v", f)
	}
	if f := judge(append(rec, same...)...); len(f) != 0 {
		t.Errorf("as recorded: %v", f)
	}
	changed := []string{"surface_now_at=" + at(10*time.Minute), "surface_now=sudoers|" + b, "surface_now=sshd|" + a, "surface_now=ufw-ssh|" + a, "surface_now=keys:mallory|" + b}
	f := judge(append(rec, changed...)...)
	if len(f) != 1 || f[0].Rule != "login-surface" || f[0].Severity != "critical" {
		t.Fatalf("%+v", f)
	}
	for _, want := range []string{"sudoers (/etc/sudoers and /etc/sudoers.d) changed", "root's key file for ops (/etc/ssh/authorized_keys/ops) is gone", "root's key file for mallory (/etc/ssh/authorized_keys/mallory) appeared"} {
		if !strings.Contains(f[0].Title, want) {
			t.Errorf("missing %q in %q", want, f[0].Title)
		}
	}
	if !strings.Contains(f[0].Fix, surfaceRecordCommand) || !strings.Contains(f[0].Fix, "rescue") {
		t.Errorf("fix: %s", f[0].Fix)
	}
	// Recorded after the snapshot: the next snapshot says.
	later := append([]string{"surface_rec_at=" + at(time.Minute)}, rec[1:]...)
	if f := judge(append(later, changed...)...); len(f) != 0 {
		t.Errorf("a record newer than the snapshot is not judged: %v", f)
	}
	// A snapshot that is missing or old is a warning of its own.
	for _, now := range [][]string{{"surface_now_at=unread"}, {"surface_now_at=" + at(3*time.Hour), "surface_now=sudoers|" + b}} {
		f := judge(append(rec, now...)...)
		if len(f) != 1 || f[0].Rule != "login-surface-unread" || f[0].Severity != "warn" {
			t.Errorf("%v: %+v", now, f)
		}
	}
}
