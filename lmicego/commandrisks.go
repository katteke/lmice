package main

// Command risk levels for `lmice guide` (ADR 0111): "read", "logged",
// "change", or "destructive". Longest matching command prefix decides;
// bridged integration words read their own component rules (bridgeWordRisk).

import (
	"slices"
	"strings"
)

var commandRisks = []struct {
	prefix string
	risk   string
}{
	{"help", "read"},
	{"fleet", "read"},
	{"fleet add", "change"},
	{"fleet list", "read"},
	{"fleet file", "read"},
	{"fleet capture", "logged"},
	{"fleet schedule", "change"},
	{"fleet standalone", "change"},
	{"fleet reach", "change"},
	{"fleet move", "change"},
	{"fleet forget", "change"},
	{"fleet rename", "change"},
	{"fleet code", "change"},
	{"fleet asked", "read"},
	{"fleet asked let-in", "change"},
	{"fleet asked refuse", "change"},
	{"fleet diff", "read"},
	{"fleet apply", "change"},
	{"fleet restore", "change"},
	{"fleet rebuild", "change"},
	{"fleet status", "read"},
	{"fleet join", "change"},
	{"fleet send", "logged"},
	{"fleet fetch", "logged"},
	{"fleet exec", "logged"},
	{"workspace", "read"},
	{"workspace manifest", "read"},
	{"workspace retire", "read"},
	{"workspace carry", "change"},
	{"workspace map", "read"},
	{"workspace diff", "read"},
	{"workspace switch", "change"},
	{"workspace sync", "change"},
	{"leave", "change"},
	{"back", "change"},
	{"open", "logged"},
	{"sync", "change"},
	{"agents", "read"},
	{"agents start", "change"},
	{"agents stop", "change"},
	{"agents desktop", "read"},
	{"agents desktop on", "change"},
	{"agents desktop off", "change"},
	{"agents desktop open", "change"},
	{"agents desktop close", "change"},
	{"agents desktop add", "change"},
	{"agents desktop remove", "change"},
	{"agents desktop connect", "change"},
	{"agents desktop mcp", "read"},
	{"agents desktop profiles", "read"},
	{"agents browser", "change"},
	{"agents park", "change"},
	{"agents park back", "change"},
	{"agents box", "change"},
	{"agents chat", "change"},
	{"agents outsider", "change"},
	{"agents voice", "change"},
	{"agents account", "change"},
	{"tools", "read"},
	{"tools update", "change"},
	{"tools publish", "change"},
	{"tools roll", "change"},
	{"tools install", "change"},
	{"tools schedule", "change"},
	{"tools installer", "read"},
	{"tools installer build", "change"},
	{"tools signing", "change"},
	{"tools prune", "change"},
	{"setup", "read"},
	{"setup save", "change"},
	{"setup confirm", "change"},
	{"setup apply", "change"},
	{"setup windows", "logged"},
	{"attention", "read"},
	{"attention notify", "read"},
	{"attention schedule", "change"},
	{"attention failed", "read"},
	{"attention log", "read"},
	{"attention last", "read"},
	{"attention-sources", "read"},
	{"commands", "read"},
	{"org", "read"},
	{"org fix", "change"},
	{"servers", "read"},
	{"servers update", "change"},
	{"servers reboot", "destructive"},
	{"browsers", "read"},
	{"browsers add", "change"},
	{"browsers stage", "change"},
	{"browsers update", "change"},
	{"files", "read"},
	{"files copy", "logged"},
	{"guard", "read"},
	{"guard install", "change"},
	{"guard check", "read"},
	{"guard scan", "read"},
	{"guard push", "read"},
	{"guard actions", "read"},
	{"flows", "read"},
	{"checkouts", "read"},
	{"checkouts update", "change"},
	{"checkouts schedule", "change"},
	{"checkouts pull", "change"},
	{"checkouts origin", "change"},
	{"checkouts add", "change"},
	{"checkouts remove", "change"},
	{"identity", "read"},
	{"identity authenticator", "change"},
	{"identity recovery-codes", "destructive"},
	{"identity email", "change"},
	{"identity username", "change"},
	{"identity password", "change"},
	{"identity setup", "change"},
	{"identity remember", "change"},
	{"signin", "logged"},
	{"signin list", "read"},
	{"signin end-others", "change"},
	{"signin app", "change"},
	{"remove", "change"},
	{"github", "read"},
	{"github mirror", "logged"},
	{"github schedule", "change"},
	{"github status", "read"},
	{"github push", "change"},
	{"github keys", "change"},
	{"github scan", "logged"},
	{"tailnet", "read"},
	{"lan", "read"},
	{"handover", "read"},
	{"handover status", "read"},
	{"handover pack", "logged"},
	{"handover receipt", "change"},
	{"handover checklist", "logged"},
	{"handover find", "read"},
	{"handover clear", "destructive"},
	{"handover purge", "destructive"},
	{"handover here", "read"},
	{"handover here pack", "logged"},
	{"handover here clear", "destructive"},
	{"handover here purge", "destructive"},
	{"cve", "read"},
	{"windows", "read"},
	{"windows space", "read"},
	{"windows run", "logged"},
	{"windows ssh", "change"},
	{"windows ssh status", "read"},
	{"desktop", "logged"},
	{"display", "read"},
	{"display virtual", "change"},
	{"display virtual on", "change"},
	{"display virtual off", "change"},
	{"https", "read"},
	{"https apply", "change"},
	{"https add", "change"},
	{"https remove", "change"},
	{"https trust", "change"},
	{"https schedule", "change"},
	{"https names", "change"},
	{"https acme", "change"},
	{"vault", "read"},
	{"vault list", "read"},
	{"vault init", "change"},
	{"vault protect", "change"},
	{"vault open", "read"},
	{"vault find", "read"},
	{"vault rotate-client", "destructive"},
	{"vault add", "change"},
	{"vault import", "change"},
	{"vault show", "read"},
	{"vault reveal", "read"},
	{"vault run", "logged"},
	{"vault code", "read"},
	{"vault fill", "logged"},
	{"vault http", "logged"},
	{"vault uses", "change"},
	{"vault agents", "change"},
	{"vault policy", "change"},
	{"vault ask", "change"},
	{"vault answer", "change"},
	{"vault requests", "read"},
	{"vault remove", "change"},
	{"vault target", "change"},
	{"vault push", "change"},
	{"vault rotate", "destructive"},
	{"vault sudo", "change"},
	{"tests", "read"},
	{"tests run", "logged"},
	{"tests schedule", "change"},
	{"backups", "read"},
	{"backups pull", "change"},
	{"backups schedule", "change"},
	{"backups verify", "read"},
	{"backups usb", "change"},
	{"backups usb status", "read"},
	{"projects", "read"},
	{"projects tidy", "change"},
	{"guide", "read"},
	{"mcp", "read"},
	{"services restart", "change"},
	{"harden", "read"},
	{"harden apply", "change"},
	{"harden off", "change"},
	{"schedules", "read"},
	{"schedules on", "change"},
	{"schedules off", "change"},
	{"net", "read"},
	{"net join", "change"},
	{"net add", "change"},
	{"net remove", "change"},
	{"net policy", "change"},
	{"upkeep", "change"},
	{"modules", "read"},
	{"modules on", "change"},
	{"modules off", "change"},
	{"selfhost", "read"},
	{"integrations", "read"},
	{"integrations enable", "change"},
	{"integrations disable", "change"},
	{"app", "read"},
	{"app list", "read"},
	{"app inspect", "read"},
	{"app status", "read"},
	{"app plan", "read"},
	{"app apply", "change"},
	{"app update", "change"},
	{"app open", "change"},
	{"app remove", "change"},
	{"rescue", "read"},
	{"rescue status", "read"},
	{"rescue atlas", "read"},
	{"rescue action", "change"},
	{"roll", "change"},
	{"apply", "change"},
	{"clean", "change"},
	{"power recover on", "change"},
	{"power set", "change"},
	{"vpn on", "change"},
	{"vpn off", "change"},
	{"private add", "change"},
	{"space data save", "change"},
}

func riskRank(risk string) int {
	switch risk {
	case "logged":
		return 1
	case "change":
		return 2
	case "destructive":
		return 3
	default:
		return 0
	}
}

// commandRiskWords extracts non-flag words after "lmice" up to "--".
func commandRiskWords(part string) []string {
	fields := strings.Fields(part)
	if len(fields) == 0 || fields[0] != "lmice" {
		return nil
	}
	var words []string
	for i := 1; i < len(fields); i++ {
		w := fields[i]
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "-") {
			// Skip the value of flags that take an argument.
			switch w {
			case "-d", "--device", "-o", "--format", "--config", "--like", "--for", "--as", "--on", "--to", "--from", "--key", "--name", "--target", "--need", "--kind", "--since", "--search", "--repo", "--profile", "--uses", "--days", "--hours", "--minutes", "--os", "--os-family", "--private", "--admin", "--root-login", "--step", "--why", "--until", "--path", "--out", "--from-source":
				i++
			}
			continue
		}
		words = append(words, w)
	}
	return words
}

// riskOfWords returns the risk level of a command given its non-flag words.
func riskOfWords(words []string) string {
	if len(words) == 0 {
		return "read"
	}
	if risk, ok := bridgeWordRisk(words); ok {
		return risk
	}
	bestLen, best := 0, "read"
	for _, entry := range commandRisks {
		ew := strings.Fields(entry.prefix)
		if len(words) >= len(ew) && len(ew) > bestLen && slices.Equal(words[:len(ew)], ew) {
			bestLen, best = len(ew), entry.risk
		}
	}
	return best
}

// lineRisk returns the highest risk across semicolon-separated `lmice ...`
// commands in line (used by `lmice guide`).
func lineRisk(line string) string {
	best := "read"
	for _, part := range strings.Split(line, ";") {
		words := commandRiskWords(part)
		if len(words) == 0 {
			continue
		}
		r := riskOfWords(words)
		if riskRank(r) > riskRank(best) {
			best = r
		}
	}
	return best
}
