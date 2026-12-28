package main

import (
	"encoding/base64"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"os"
	"strings"
	"testing"
)

// forgejoAccessKey is a public key line, with its fingerprint.
func forgejoAccessKey(t *testing.T, seed string) (string, string) {
	t.Helper()
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("blob of "+seed)) + " " + seed + "@laptop"
	fp, ok := keyFingerprint(line)
	if !ok {
		t.Fatal("no fingerprint")
	}
	return line, fp
}

// newForgejoAccess is a Forgejo with a working organization (work) and its
// copies of GitHub (copies): the device laptop reads work/tool and
// work/only-here with its key, another device reads work/other; copies has
// tool and other, not only-here.
func newForgejoAccess(t *testing.T) (*forgejoStandIn, string, string) {
	t.Helper()
	f := newForgejoStandIn(t)
	mine, mineFP := forgejoAccessKey(t, "mine")
	_, otherFP := forgejoAccessKey(t, "other")
	f.orgs["work"], f.orgs["copies"] = true, true
	for _, full := range []string{"work/tool", "work/only-here", "work/other", "copies/tool", "copies/other"} {
		f.repos[full] = map[string]any{"full_name": full}
	}
	f.keys["work/tool"] = []map[string]any{{"fingerprint": mineFP, "title": "laptop (tool)", "read_only": true}}
	f.keys["work/only-here"] = []map[string]any{{"fingerprint": mineFP, "title": "laptop (only-here)", "read_only": false}}
	f.keys["work/other"] = []map[string]any{{"fingerprint": otherFP, "title": "desk (other)", "read_only": true}}
	old := forgejoDeviceKeys
	forgejoDeviceKeys = func(device string) ([]string, error) {
		if device != "laptop" {
			return nil, nil
		}
		return []string{mine, "not a key", ""}, nil
	}
	t.Cleanup(func() { forgejoDeviceKeys = old })
	return f, mine, mineFP
}

func forgejoAccessJSON(t *testing.T, args ...string) (ForgejoAccessReport, error) {
	t.Helper()
	out := new(strings.Builder)
	err := run(append([]string{"forgejo", "access"}, append(args, "--work", "work", "--org", "copies", "-o", "json")...), out)
	var r ForgejoAccessReport
	if jerr := json.Unmarshal([]byte(out.String()), &r); jerr != nil {
		t.Fatalf("%v: %v\n%s", err, jerr, out)
	}
	return r, err
}

func TestForgejoAccessPlansTheCopiesTheDeviceLacks(t *testing.T) {
	f, _, fp := newForgejoAccess(t)
	text, err := forgejoRun(t, "access", "laptop", "--work", "work", "--org", "copies")
	if cli.ExitCode(err) != 3 || f.posts() != 0 {
		t.Fatalf("exit %d, %d posts: %v\n%s", cli.ExitCode(err), f.posts(), err, text)
	}
	r, err := forgejoAccessJSON(t, "laptop", "-n")
	if cli.ExitCode(err) != 0 || f.posts() != 0 || r.Result != "planned" || len(r.Keys) != 1 || r.Keys[0] != fp {
		t.Fatalf("exit %d: %v %+v", cli.ExitCode(err), err, r)
	}
	states := map[string]string{}
	for _, row := range r.Repos {
		states[row.Mirror] = row.State
	}
	if len(states) != 2 || states["copies/tool"] != "add" || states["copies/only-here"] != "no-copy" {
		t.Fatalf("%+v", r.Repos)
	}
	raw, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if strings.Contains(string(raw), "forgejo.access") {
		t.Fatalf("a plan was recorded as a change: %s", raw)
	}
	f.noToken(t)
}

func TestForgejoAccessAddsAReadOnlyDeployKeyOnceAndRecordsIt(t *testing.T) {
	f, mine, fp := newForgejoAccess(t)
	r, err := forgejoAccessJSON(t, "laptop", "-y")
	if err != nil || r.Result != "added" || f.posts() != 1 {
		t.Fatalf("%v %+v %d posts", err, r, f.posts())
	}
	p := f.posted[0]
	if p["read_only"] != true || p["key"] != strings.Join(strings.Fields(mine)[:2], " ") || !strings.HasPrefix(p["title"].(string), "laptop (tool") {
		t.Fatalf("posted %+v", p)
	}
	if got := f.keys["copies/tool"]; len(got) != 1 || got[0]["fingerprint"] != fp {
		t.Fatalf("copies/tool keys %+v", got)
	}
	raw, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if !strings.Contains(string(raw), "forgejo.access") {
		t.Fatalf("change log: %s", raw)
	}
	// A second run changes nothing and says the device reads the copy.
	r, err = forgejoAccessJSON(t, "laptop", "-y")
	if err != nil || r.Result != "reads" || f.posts() != 1 {
		t.Fatalf("%v %+v %d posts", err, r, f.posts())
	}
	f.noToken(t)
}

func TestForgejoAccessSaysWhenTheDeviceReadsNothingThere(t *testing.T) {
	f, _, _ := newForgejoAccess(t)
	r, err := forgejoAccessJSON(t, "desk", "-y")
	if err != nil || r.Result != "none" || len(r.Repos) != 0 || f.posts() != 0 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestForgejoAccessNamesTheScopeAMissingKeyNeeds(t *testing.T) {
	f, _, _ := newForgejoAccess(t)
	forgejoVaultHTTP = func(secret, method, address, data string, yes bool) (int, []byte, error) {
		if method == http.MethodPost {
			return http.StatusForbidden, []byte(`{"message":"token does not have at least one of required scope(s): [write:repository]"}`), nil
		}
		return f.vault(secret, method, address, data, yes)
	}
	r, err := forgejoAccessJSON(t, "laptop", "-y")
	if cli.ExitCode(err) != 1 || r.Result != "failed" || !strings.Contains(r.Repos[0].Detail+r.Repos[1].Detail, "lacks the scope write:repository") {
		t.Fatalf("exit %d: %v %+v", cli.ExitCode(err), err, r)
	}
}

func TestForgejoAccessRefusesWhatIsNotAsked(t *testing.T) {
	newForgejoAccess(t)
	for _, args := range [][]string{{"access"}, {"access", "a", "b"}, {"access", "laptop", "--bogus"}, {"access", "laptop", "--work", "same", "--org", "same"}, {"access", "laptop", "--work", "bad..name", "--org", "copies"}} {
		if _, err := forgejoRun(t, args...); cli.ExitCode(err) != 2 {
			t.Errorf("%v: exit %d: %v", args, cli.ExitCode(err), err)
		}
	}
}

func TestOriginTellsNoAccessFromNoRepository(t *testing.T) {
	denied := "Forgejo: Public (Deploy) Key: 13:laptop (tool, read-only) is not authorized to read copies/tool.\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists."
	missing := "Forgejo: Cannot find repository: copies/tool\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists."
	if why := originGitWhy(denied); !strings.HasPrefix(why, "Forgejo: Public (Deploy) Key") || !originNoAccess(why) {
		t.Fatalf("denied: %q", why)
	}
	if why := originGitWhy(missing); originNoAccess(why) {
		t.Fatalf("missing: %q", why)
	}
	if !originNoAccess("git@forgejo.example: Permission denied (publickey).\nfatal: Could not read from remote repository.") {
		t.Fatal("ssh's own refusal")
	}
	if d := originMirrorNoAccess("ssh://git@forgejo.example/copies/tool.git", "denied"); !strings.Contains(d, "lmice forgejo access "+platform.DeviceName("")+" -y") {
		t.Fatal(d)
	}
}
