package attention

import "testing"

func item(source, subject, code, severity, title, detail, fix string) Item {
	return Item{ID: source + ":" + subject + ":" + code, Subject: subject, Severity: severity, Title: title, Detail: detail, Fix: fix}
}

// Danger is decided by the item's source and code, on its own: a threat,
// data about to be lost and production down push; a failed build or
// timer job, updates, a CVE without a known exploit, a certificate more
// than 3 days out and a device that is off do not.
func TestOnlyImminentDangerIsPushed(t *testing.T) {
	servers := map[string]bool{"app-vps": true}
	off := int64(1)
	offItem := item("intrusion", "laptop", "miner", "critical", "", "", "")
	offItem.Off = &off
	for _, c := range []struct {
		it   Item
		want bool
	}{
		// A security threat.
		{item("intrusion", "laptop", "login-outside", "critical", "", "", ""), true},
		{item("intrusion", "app-vps", "ssh-empty-password", "critical", "", "", ""), true},
		{item("malware", "laptop/malware/tmp/x", "found", "critical", "", "", ""), true},
		{item("deps", "laptop", "malware:npm:evil", "critical", "", "", ""), true},
		{item("secrets", "laptop", "/home/u/Dropbox/id_ed25519", "critical", "", "", ""), true},
		{item("guard", "laptop:/home/u/repo", "leaked", "critical", "", "", ""), true},
		{item("exposed", "pc", "let-in:python:8000/tcp", "critical", "", "", ""), true},
		{item("changes", "laptop", "chain-broken", "critical", "", "", ""), true},
		// Data about to be lost.
		{item("health", "laptop", "disk-wear-nvme0n1", "critical", "", "", ""), true},
		{item("events", "laptop/storage/sda", "storage", "critical", "", "", ""), true},
		{item("backups", "nightly", "unreadable", "critical", "", "", ""), true},
		{item("server", "app-vps", "disk", "critical", "", "", ""), true},
		{item("health", "app-vps", "disk-full", "critical", "", "", ""), true},
		{item("disk-trend", "app-vps", "disk-falling", "critical", "", "", ""), true},
		// Production down.
		{item("server", "app-vps", "unreachable", "critical", "", "", ""), true},
		{item("services", "app-vps/https://shop.example", "not-answering", "critical", "", "", ""), true},
		{item("https", "app-vps", "certificate", "critical", "", "", ""), true},

		// Not danger, critical as they may be.
		{item("health", "app-vps", "units-failed", "critical", "", "", ""), false},
		{item("health", "server1", "lmice-job-failed", "critical", "", "", ""), false},
		{item("health", "server1", "self-update-failed", "critical", "", "", ""), false},
		{item("attention", "server1", "run-failed", "critical", "", "", ""), false},
		{item("deps", "laptop", "critical:npm:lodash", "critical", "", "", ""), false},
		{item("intrusion", "app-vps", "ssh-musl-no-pam", "critical", "", "", ""), false},
		{item("server", "app-vps", "unhealthy", "critical", "", "", ""), false},
		{item("backups", "nightly", "failed", "critical", "", "", ""), false},
		{item("agents", "desk", "isolation", "critical", "", "", ""), false},
		{item("pq", "server1", "age:vault personal", "critical", "", "", ""), false},
		// A laptop's full disk is the emergency clean's, no outage.
		{item("health", "laptop", "disk-full", "critical", "", "", ""), false},
		{item("disk-trend", "laptop", "disk-falling", "critical", "", "", ""), false},
		// Below critical, or about a device that is off.
		{item("https", "app-vps", "certificate", "warn", "", "", ""), false},
		{item("server", "app-vps", "disk", "warn", "", "", ""), false},
		{item("server", "app-vps", "security-updates", "warn", "", "", ""), false},
		{offItem, false},
	} {
		if got := Danger(c.it, servers); got != c.want {
			t.Errorf("%s (%s): danger %v, want %v", c.it.ID, c.it.Severity, got, c.want)
		}
	}
}
