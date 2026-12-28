package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fwLine is one rule as firewall-rules.ps1 prints it (fwrule=STORE|ID|RULE).
func fwLine(store, id, rule string) fwRule {
	r, ok := parseFwRule(store + "|" + id + "|v2.33|" + rule)
	if !ok {
		panic("not a rule: " + rule)
	}
	return r
}

var sysEnv = map[string]string{"SystemRoot": `C:\WINDOWS`, "windir": `C:\WINDOWS`}

func TestPublicInboundClassifiesFixedRules(t *testing.T) {
	cases := []struct {
		name string
		rule fwRule
		want bool
	}{
		{"ChatGPT on Public, any address", fwLine("local", "{chatgpt}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=1455|LPort=1457|App=C:\Program Files\WindowsApps\OpenAI.ChatGPT\ChatGPT.exe|Name=ChatGPT|Profile=Public`), true},
		{"codex on Public, port range", fwLine("local", "{codex}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3128-3159|App=C:\Users\me\AppData\Roaming\npm\codex.exe|Name=codex|Profile=Public`), true},
		{"python with no Profile field (every profile, so Public too)", fwLine("local", "{py}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|App=C:\Users\me\AppData\Local\Programs\Python\Python312\python.exe|Name=python dev`), true},
		{"packaged app Game Bar, any port", fwLine("local", "{gamebar}", `Action=Allow|Active=TRUE|Dir=In|Name=Game Bar|PFN=Microsoft.XboxGamingOverlay_8wekyb3d8bbwe|Profile=Public`), true},
		{"packaged Webviewer, Public and Private", fwLine("local", "{web}", `Action=Allow|Active=TRUE|Dir=In|Name=Bureaublad-app Webviewer|PFN=Microsoft.Windows.Webviewer_8wekyb3d8bbwe|Profile=Private|Profile=Public`), true},
		{"Private only", fwLine("local", "{priv}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|App=C:\Users\me\x.exe|Name=x|Profile=Private|Profile=Domain`), false},
		{"a block rule on Public", fwLine("local", "{blk}", `Action=Block|Active=TRUE|Dir=In|App=C:\Users\me\x.exe|Name=x|Profile=Public`), false},
		{"Group Policy store", fwLine("policy", "{gp}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|App=C:\Users\me\x.exe|Name=x|Profile=Public`), false},
		{"Intune (MDM) store", fwLine("mdm", "{mdm}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|App=C:\Users\me\x.exe|Name=x|Profile=Public`), false},
		{"Windows built-in resource-string name", fwLine("local", "{core}", `Action=Allow|Active=TRUE|Dir=In|Name=@FirewallAPI.dll,-28502|App=%SystemRoot%\system32\svchost.exe|Profile=Public`), false},
		{"Windows built-in display group", fwLine("local", "{dg}", `Action=Allow|Active=TRUE|Dir=In|Name=Delivery Optimization|EmbedCtxt=@FirewallAPI.dll,-35201|Protocol=6|LPort=7680|Profile=Public`), false},
		{"svchost service host with a plain name", fwLine("local", "{wifi}", `Action=Allow|Active=TRUE|Dir=In|Name=Wi-Fi Direct|App=%SystemRoot%\system32\svchost.exe|Svc=WFDSConMgrSvc|Profile=Public`), false},
		{"the System program", fwLine("local", "{sys}", `Action=Allow|Active=TRUE|Dir=In|Name=Remote Assistance|App=System|Profile=Public`), false},
		{"a program expanded under SystemRoot", fwLine("local", "{expanded}", `Action=Allow|Active=TRUE|Dir=In|Name=tool|App=C:\WINDOWS\system32\tool.exe|Profile=Public`), false},
	}
	for _, c := range cases {
		if got := publicInboundRule(c.rule, sysEnv); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPublicInboundRulesKeepsOrderAndNames(t *testing.T) {
	rules := []fwRule{
		fwLine("local", "{a}", `Action=Allow|Active=TRUE|Dir=In|Name=first|App=C:\u\a.exe|Profile=Public`),
		fwLine("local", "{b}", `Action=Allow|Active=TRUE|Dir=In|Name=second|App=C:\u\b.exe|Profile=Private`),
		fwLine("local", "{c}", `Action=Allow|Active=TRUE|Dir=In|Name=third|App=C:\u\c.exe|Profile=Public`),
	}
	got := publicInboundRules(rules, sysEnv)
	if len(got) != 2 || got[0].label() != "first" || got[1].label() != "third" {
		t.Fatalf("%+v", got)
	}
}

func TestPublicFixProfilesMapping(t *testing.T) {
	cases := map[string][]string{
		"Public":                {"Private"},
		"Public,Private":        {"Private"},
		"Private,Public":        {"Private"},
		"Public,Domain":         {"Domain", "Private"},
		"Domain,Private,Public": {"Domain", "Private"},
		"":                      nil,
	}
	for in, want := range cases {
		var profiles []string
		if in != "" {
			profiles = strings.Split(in, ",")
		}
		got := publicFixProfiles(profiles)
		if !slices.Equal(got, want) {
			t.Errorf("%q -> %v, want %v", in, got, want)
		}
	}
}

func TestPublicInboundCheckIsAWarnAndTheFixNamesRules(t *testing.T) {
	raw := "fwenv=SystemRoot|C:\\WINDOWS\n" +
		"fwrule=local|{chatgpt}|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=1455|App=C:\\Program Files\\WindowsApps\\OpenAI.ChatGPT\\ChatGPT.exe|Name=ChatGPT|Profile=Public\n" +
		"fwrule=local|{gamebar}|v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Game Bar|PFN=Microsoft.XboxGamingOverlay_8wekyb3d8bbwe|Profile=Public\n" +
		"fwrule=local|{core}|v2.33|Action=Allow|Active=TRUE|Dir=In|Name=@FirewallAPI.dll,-28502|App=%SystemRoot%\\system32\\svchost.exe|Profile=Public\n" +
		"check=firewall_off|\nmanaged=0\nharden=ok\n"
	r := parseHardenWindows("pc1", raw)
	got := hardenStates(r)
	if got["public_inbound"] != "weak/warn" {
		t.Fatalf("public_inbound %s: %+v", got["public_inbound"], r.Checks)
	}
	var check HardenCheck
	for _, c := range r.Checks {
		if c.ID == "public_inbound" {
			check = c
		}
	}
	if !strings.Contains(check.Detail, "ChatGPT") || !strings.Contains(check.Detail, "Game Bar") || strings.Contains(check.Detail, "FirewallAPI") {
		t.Errorf("detail %q", check.Detail)
	}
	if !strings.Contains(check.Fix, "lmice harden fix public-inbound -n") {
		t.Errorf("fix %q", check.Fix)
	}
}

func TestPublicInboundPlanShowsEachRule(t *testing.T) {
	changes, skipped := publicFixChanges([]fwRule{
		fwLine("local", "{chatgpt}", `Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=1455|App=C:\Program Files\OpenAI\ChatGPT.exe|Name=ChatGPT|Profile=Public`),
		fwLine("local", "{any}", `Action=Allow|Active=TRUE|Dir=In|Name=Any rule|App=C:\u\any.exe`),
	}, sysEnv)
	if len(skipped) != 0 || len(changes) != 2 {
		t.Fatalf("changes %+v skipped %v", changes, skipped)
	}
	plan := publicPlanText(changes, "pc1")
	for _, want := range []string{"pc1: the plan, 2 inbound rule(s)", "ChatGPT (rule {chatgpt}", "program ChatGPT.exe", "TCP port 1455", "profiles: Public -> Private", "profiles: Domain,Private,Public -> Domain,Private"} {
		if !strings.Contains(plan, want) {
			t.Errorf("plan lacks %q:\n%s", want, plan)
		}
	}
}

func TestPublicInboundSkipsANonASCIIName(t *testing.T) {
	changes, skipped := publicFixChanges([]fwRule{
		fwLine("local", "{x}", `Action=Allow|Active=TRUE|Dir=In|Name=Café|App=C:\u\x.exe|Profile=Public`),
	}, sysEnv)
	if len(changes) != 0 || len(skipped) != 1 {
		t.Fatalf("changes %+v skipped %v", changes, skipped)
	}
}

func TestPublicUndoPutsBackOnlyWhatStillHoldsTheFix(t *testing.T) {
	rec := publicRecord{Changes: []publicChange{
		{ID: "{a}", Name: "a", Before: []string{"Public"}, After: []string{"Private"}},
		{ID: "{b}", Name: "b", Before: []string{"Domain", "Private", "Public"}, After: []string{"Domain", "Private"}},
		{ID: "{c}", Name: "c", Before: []string{"Public"}, After: []string{"Private"}},
		{ID: "{gone}", Name: "gone", Before: []string{"Public"}, After: []string{"Private"}},
	}}
	now := []fwRule{
		fwLine("local", "{a}", `Action=Allow|Active=TRUE|Dir=In|Name=a|App=C:\u\a.exe|Profile=Private`),
		fwLine("local", "{b}", `Action=Allow|Active=TRUE|Dir=In|Name=b|App=C:\u\b.exe|Profile=Public`),
		fwLine("local", "{c}", `Action=Allow|Active=TRUE|Dir=In|Name=c|App=C:\u\c.exe|Profile=Private`),
	}
	changes, skipped := publicUndoChanges(rec, now)
	if len(changes) != 2 || changes[0].ID != "{a}" || !slices.Equal(changes[0].After, []string{"Public"}) {
		t.Fatalf("changes %+v", changes)
	}
	if len(skipped) != 2 || !strings.Contains(skipped[0], "its profiles are Public") || !strings.Contains(skipped[1], "not on this PC") {
		t.Fatalf("skipped %v", skipped)
	}
}

func TestPublicRecordRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".local", "state", "linuxmice", "harden-public-inbound.json")
	was := publicInboundStateFile
	publicInboundStateFile = func() (string, error) { return path, nil }
	t.Cleanup(func() { publicInboundStateFile = was })

	rec, p, err := loadPublicRecord()
	if err != nil || p != path || len(rec.Changes) != 0 {
		t.Fatalf("missing record: %+v %s %v", rec, p, err)
	}
	want := publicRecord{Schema: publicInboundSchema, Device: "pc1", Made: "2026-12-14T12:00:00Z", Changes: []publicChange{
		{ID: "{a}", Name: "ChatGPT", Program: "ChatGPT.exe", Ports: "TCP port 1455", Before: []string{"Public"}, After: []string{"Private"}},
	}}
	if err := savePublicRecord(path, want); err != nil {
		t.Fatal(err)
	}
	rec, _, err = loadPublicRecord()
	if err != nil || len(rec.Changes) != 1 || rec.Changes[0].ID != "{a}" || !slices.Equal(rec.Changes[0].Before, []string{"Public"}) {
		t.Fatalf("round trip: %+v %v", rec, err)
	}
	if err := savePublicRecord(path, publicRecord{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an empty record is removed: %v", err)
	}
}

func TestPublicRecordRefusesAFileThatIsNotOurs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	was := publicInboundStateFile
	publicInboundStateFile = func() (string, error) { return path, nil }
	t.Cleanup(func() { publicInboundStateFile = was })
	if _, _, err := loadPublicRecord(); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err %v", err)
	}
}

func TestPublicInboundScriptSetsQuotedNamesOnly(t *testing.T) {
	script := publicInboundScript([]publicChange{
		{ID: "{rule'one}", After: []string{"Private"}},
		{ID: "lmice-rule-2", After: []string{"Domain", "Private"}},
	})
	for _, want := range []string{"Set-NetFirewallRule -Name ([WildcardPattern]::Escape($id)) -Profile ($after -split ',')", "Set-One '{rule''one}' 'Private'", "Set-One 'lmice-rule-2' 'Domain,Private'", "PolicyStoreSourceType", "if ($global:lmiceFailed) { exit 1 }"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	for _, banned := range []string{"EncodedCommand", "Invoke-Expression", "iex ", "FromBase64"} {
		if strings.Contains(script, banned) {
			t.Errorf("script has %q", banned)
		}
	}
	if !isASCII(script) {
		t.Error("the script is not ASCII")
	}
}

func TestPublicInboundElevatedRefusesWhatItDoesNotKnow(t *testing.T) {
	for _, raw := range []string{
		"not json",
		`{"changes":[]}`,
		`{"changes":[{"id":"{a}","after":["Everywhere"]}]}`,
		`{"changes":[{"id":"","after":["Private"]}]}`,
		`{"changes":[{"id":"{a}","after":["Private","Private"]}]}`,
		`{"changes":[{"id":"Café","after":["Private"]}]}`,
	} {
		if err := runPublicInboundElevated(raw); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
}

func TestPublicInboundRequestIsTheRecordsShape(t *testing.T) {
	raw, err := json.Marshal(publicRecord{Schema: publicInboundSchema, Device: "pc1", Changes: []publicChange{{ID: "{a}", After: []string{"Private"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var back publicRecord
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Changes) != 1 || back.Changes[0].After[0] != "Private" {
		t.Fatalf("%s: %+v %v", raw, back, err)
	}
}
