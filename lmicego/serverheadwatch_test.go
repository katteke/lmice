package main

import (
	"strings"
	"testing"
)

const testRecipient = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"

func TestHeadWatchAndBackupSteps(t *testing.T) {
	// A fresh server: the watch is to do (the probe comes in the same
	// setup), the backup only when --backup-to names a recipient.
	steps := headJudge(t, headFreshFacts, serverOpts{}, headPlan)
	if s := stepOf(t, steps, "head-watch"); s.State != "todo" {
		t.Errorf("watch on a fresh server: %+v", s)
	}
	for _, s := range steps {
		if s.Name == "head-backup" {
			t.Errorf("no --backup-to, no recipient: no backup step: %+v", s)
		}
	}
	if s := stepOf(t, headJudge(t, headFreshFacts, serverOpts{backupTo: testRecipient}, headPlan), "head-backup"); s.State != "todo" || !strings.Contains(s.Fix, testRecipient) {
		t.Errorf("--backup-to: %+v", s)
	}
	noOwner := strings.Replace(headFreshFacts, "systemd=yes", "systemd=yes\nprobe_timer=yes\nsurface_record=yes\nbackup_to="+testRecipient+"\nage=yes", 1)
	// The recipient alone: the owner's authority is not in it yet.
	for _, o := range []serverOpts{{}, {backupTo: testRecipient}} {
		if s := stepOf(t, headJudge(t, noOwner, o, headPlan), "head-backup"); s.State != "todo" || !strings.Contains(s.Fix, "backup-owner") || !strings.Contains(s.Fix, "ops") {
			t.Errorf("no owner named (%+v): %+v", o, s)
		}
	}
	done := strings.Replace(noOwner, "age=yes", "age=yes\nbackup_owner=ops", 1)
	if s := stepOf(t, headJudge(t, done, serverOpts{backupTo: testRecipient}, headPlan), "head-backup"); s.State != "ok" {
		t.Errorf("recipient there: %+v", s)
	}
	if s := stepOf(t, headJudge(t, done, serverOpts{}, headPlan), "head-backup"); s.State != "ok" {
		t.Errorf("recipient there, none asked: %+v", s)
	}
	if s := stepOf(t, headJudge(t, done, serverOpts{}, headPlan), "head-watch"); s.State != "ok" {
		t.Errorf("record there: %+v", s)
	}
	// The order: the watch's first record after every other root step (the keys, the head's own lmice), before sudo.
	order := strings.Join(headSteps, " ")
	if !strings.Contains(order, "head-keys head-probe head-polkit head-members head-backup head-lmice head-watch head-sudo") {
		t.Errorf("order: %s", order)
	}
}

func TestBackupToIsAnAgeRecipient(t *testing.T) {
	if _, err := serverArgs([]string{"--head", "lmice", "--backup-to", testRecipient}, true); err != nil {
		t.Errorf("a recipient: %v", err)
	}
	for _, bad := range []string{"AGE-SECRET-KEY-1QQQ", "age1short", testRecipient + "'; rm -rf /", "ssh-ed25519 AAAA"} {
		if _, err := serverArgs([]string{"--head", "lmice", "--backup-to", bad}, true); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	if _, err := serverArgs([]string{"--backup-to", testRecipient}, true); err == nil {
		t.Error("--backup-to without --head")
	}
}

// Every root script that changes who may log in records the surface after.
func TestRootScriptsRecordTheSurface(t *testing.T) {
	if !strings.HasPrefix(surfaceRecordFunc, "surface_record() {") || !strings.HasSuffix(surfaceRecordFunc, "\n}\n") {
		t.Fatalf("surface_record not found in server-setup.sh: %q", surfaceRecordFunc)
	}
	if s := keysOnlyScript(keysOnlyPlan{dropIn: "/etc/ssh/sshd_config.d/10-x.conf", unit: "ssh.service"}, "2026-11-17"); !strings.Contains(s, "surface_record\n") {
		t.Errorf("keys-only: %s", s)
	}
	for _, want := range []string{"member_add; surface_record;", "member_remove; surface_record;", `*) surface_record ;; esac`} {
		if !strings.Contains(serverSetupScript, want) {
			t.Errorf("server-setup.sh lacks %q", want)
		}
	}
	for _, want := range []string{`"$p" login-surface record`, "surface_new=1; surface_record"} {
		if !strings.Contains(serverHeadScript, want) {
			t.Errorf("server-head.sh lacks %q", want)
		}
	}
}
