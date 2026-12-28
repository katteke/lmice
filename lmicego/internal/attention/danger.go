package attention

import "strings"

// Only imminent danger warrants a phone alert (ADR 0115). This covers
// security threats, imminent data loss and production outages. Other
// critical findings, including failed builds and stale checks, stay on
// the list without a push.
//
// dangerCodes is, per source (an item id's first part), the codes
// (its last part) of its critical items that are danger. A code ending in
// "*" names every code that starts with the rest.
var dangerCodes = map[string][]string{
	// A security threat.
	"intrusion": {"login-outside", "key-new", "second-root", "preload", "env-loader", "changed-program", "miner",
		"admin-new", "defender-threat", "login-surface", "startup-clickfix-new", "lost-online",
		"ssh-root-password", "ssh-empty-password"},
	"malware": {"found"},
	"deps":    {"malware:*"},
	"secrets": {"*"},
	"guard":   {"leaked"},
	"exposed": {"let-in:*"},
	"changes": {"chain-broken"},
	"health":  {"site-firewall-missing", "disk-wear-*", "disk-full"},
	// Data about to be lost.
	"events":     {"storage"},
	"backups":    {"unreadable"},
	"disk-trend": {"disk-falling"},
	// Production down (and a server's disk nearly full).
	"server":   {"unreachable", "disk"},
	"services": {"not-answering"},
	"https":    {"certificate"},
}

// dangerOnServers are the source:code pairs that are danger only
// on a server (the fleet file's kind "server"): a laptop's full disk is
// cleared by the emergency clean and is no one's outage.
var dangerOnServers = map[string]bool{"health:disk-full": true, "disk-trend:disk-falling": true}

// Danger says whether it is imminent danger: critical, not about
// a device that is off, and of a source and code dangerCodes
// names. servers are the fleet's servers by name.
func Danger(it Item, servers map[string]bool) bool {
	return dangerOnDevice(it, servers[it.Subject])
}

func dangerOnDevice(it Item, server bool) bool {
	if it.Severity != "critical" || it.Kind == Reminder || it.Off != nil {
		return false
	}
	source, rest, _ := strings.Cut(it.ID, ":")
	code := strings.TrimPrefix(rest, it.Subject+":")
	if dangerOnServers[source+":"+code] && !server {
		return false
	}
	for _, want := range dangerCodes[source] {
		if prefix, ok := strings.CutSuffix(want, "*"); ok && strings.HasPrefix(code, prefix) || want == code {
			return true
		}
	}
	return false
}
