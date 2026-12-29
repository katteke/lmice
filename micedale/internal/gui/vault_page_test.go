package gui

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// runVaultClosed draws the closed Vault page (fleet.html between the
// vault-closed markers) with node for each state given, and gives the
// HTML of each. Where node is missing the test says so and skips.
func runVaultClosed(t *testing.T, states []map[string]any) []string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: the closed Vault page was not drawn")
	}
	begin := strings.Index(fleetHTML, "// vault-closed:begin")
	end := strings.Index(fleetHTML, "// vault-closed:end")
	if begin < 0 || end < begin {
		t.Fatal("fleet.html: the vault-closed markers are missing")
	}
	given, _ := json.Marshal(states)
	script := `const state = { caps: { device: "server" }, vault: {} };
function esc(value) { return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function pill(level) { return "[" + level + "]"; }
function personText(text) { return String(text ?? ""); }
function attCommandLine(command) { return "<cmd>" + esc(command) + "</cmd>"; }
` + fleetHTML[begin:end] + `
console.log(JSON.stringify(` + string(given) + `.map((v) => { state.vault = v; return vaultClosedText(v); })));
`
	run := exec.Command(node, "--input-type=commonjs")
	run.Stdin = strings.NewReader(script)
	raw, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var pages []string
	if err := json.Unmarshal(raw, &pages); err != nil {
		t.Fatalf("node's answer: %v\n%s", err, raw)
	}
	return pages
}

// The closed vault always says what the person can do: while the account
// has no authenticator app, the sign-in service's own setup step as a
// command to copy, then the sign-in button; once set up, the button alone;
// and in every case adding a secret from a terminal, whose command the
// form fills in from plain names only.
func TestTheClosedVaultAlwaysOffersAStep(t *testing.T) {
	setup := map[string]any{"code": "setup", "subject": "account/alex", "title": "Set up your sign-in (alex)",
		"detail": "no authenticator app, so a stolen password is enough",
		"fix":    "In a terminal on server: lmice identity setup --user alex. It shows a QR code"}
	other := map[string]any{"code": "setup", "subject": "account/sam", "title": "Set up your sign-in (sam)", "detail": "d", "fix": "f"}
	pages := runVaultClosed(t, []map[string]any{
		// 0: no authenticator app yet.
		{"password": true, "accounts": []any{map[string]any{"username": "alex", "authenticator": "off"}}, "reminders": []any{setup}},
		// 1: set up: the button is the only step.
		{"password": true, "accounts": []any{map[string]any{"username": "alex", "authenticator": "on"}}, "reminders": []any{}},
		// 2: signed in with the password only, as alex: alex's step only.
		{"password": true, "passwordOnly": true, "name": "alex", "accounts": []any{map[string]any{"username": "alex", "authenticator": "off"}, map[string]any{"username": "sam", "authenticator": "off"}}, "reminders": []any{setup, other}},
		// 3: no password sign-in for this GUI: no button, the terminal way.
		{"password": false},
		// 4: the form filled in.
		{"password": false, "addCommand": map[string]any{"vault": "work", "name": "github", "host": "github.com"}},
		// 5: a name that is not a plain word never reaches the command.
		{"password": false, "addCommand": map[string]any{"vault": "work", "name": "x;rm -rf ~", "host": "$(id)"}},
		// 6: lmice sso did not answer: the accounts without the app.
		{"password": true, "accounts": []any{map[string]any{"username": "alex", "authenticator": "off"}}, "reminders": "failed"},
		// 7: the password alone opens it here: the button first and alone.
		{"password": true, "passwordPerson": true, "accounts": []any{map[string]any{"username": "alex", "authenticator": "off"}}, "reminders": []any{setup}},
		// 8: as 7, the sign-in service named (MICEDALE_OIDC_NAME).
		{"password": true, "passwordPerson": true, "passwordLabel": "Sign in with Example <Co>"},
	})
	has := func(i int, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(pages[i], want) {
				t.Errorf("page %d lacks %q:\n%s", i, want, pages[i])
			}
		}
	}
	lacks := func(i int, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if strings.Contains(pages[i], want) {
				t.Errorf("page %d has %q:\n%s", i, want, pages[i])
			}
		}
	}
	lead := "The vault opens only for you signed in with your password and authenticator app."
	has(0, lead, "Your authenticator is not set up yet.", "<cmd>lmice identity setup --user alex</cmd>", "on server", "about 2 minutes", "data-vault-signin", "lmice vault add personal/NAME --domain HOST", "hidden prompt")
	if strings.Index(pages[0], "identity setup") > strings.Index(pages[0], "data-vault-signin") || strings.Index(pages[0], "data-vault-signin") > strings.Index(pages[0], "vault add") {
		t.Error("page 0: not setup, then the button, then the terminal way")
	}
	has(1, lead, "data-vault-signin", "Sign in with your password")
	lacks(1, "identity setup", "not set up yet")
	has(2, "password only", "--user alex", "Sign in again with password")
	lacks(2, "--user sam")
	has(3, lead, "lmice vault add personal/NAME --domain HOST")
	lacks(3, "data-vault-signin")
	has(4, "<cmd>lmice vault add work/github --domain github.com</cmd>", `value="github"`)
	has(5, "<cmd>lmice vault add work/NAME --domain HOST</cmd>")
	lacks(5, "<cmd>lmice vault add work/x;")
	has(6, "--user alex", "data-vault-signin")
	has(7, "Unlock the vault", "device access to lmice", "lmice identity password --user USERNAME", "Sign in with your password", "data-vault-signin", "lmice vault add")
	lacks(7, "authenticator app.", "identity setup")
	if strings.Index(pages[7], "data-vault-signin") > strings.Index(pages[7], "vault add") {
		t.Error("page 7: the button is not first")
	}
	has(8, "Unlock the vault", "data-vault-signin>Sign in with Example &lt;Co&gt;</button>")
}

// The 10-second refresh draws the Vault page again only when what it shows
// changed, so a selection in it survives; another page drawn in between
// makes the next one draw it again.
func TestTheVaultPageIsNotDrawnAgainUnchanged(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: the Vault page's drawing was not checked")
	}
	begin := strings.Index(fleetHTML, "    function drawVault(html) {")
	end := strings.Index(fleetHTML, "    function vaultEntry(name) {")
	if begin < 0 || end < begin {
		t.Fatal("fleet.html: drawVault is missing")
	}
	script := `const state = { vault: {} };
let writes = 0;
const view = { set innerHTML(html) { writes++; if (this.firstElementChild) this.firstElementChild.parentNode = null; this.firstElementChild = { parentNode: view }; } };
const $ = () => view;
` + fleetHTML[begin:end] + `
const drawn = [drawVault("a"), drawVault("a"), drawVault("b")];
view.innerHTML = "other";
drawn.push(drawVault("b"));
console.log(JSON.stringify({ drawn, writes }));
`
	run := exec.Command(node, "--input-type=commonjs")
	run.Stdin = strings.NewReader(script)
	raw, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	if got := strings.TrimSpace(string(raw)); got != `{"drawn":[true,false,true,true],"writes":4}` {
		t.Fatal(got)
	}
}

func TestVaultAccessAndScopedSearch(t *testing.T) {
	out := runPageScript(t, "vault-access", "function esc(x) {return x;}", `
const entries = [{name:"shared",vault:"one"},{name:"shared",vault:"two"}];
const rows = vaultRows(entries,"one","shared");
if (rows.length!==1 || rows[0].vault!=="one" || vaultRows(entries,"two","missing").length) throw Error("wrong vault");
for (const policy of ["never","ask","use"]) {
 const html = vaultAccess("one",policy,true);
 if (!html.includes('data-vault-agents="'+policy+'" aria-pressed="true"') || html.split('aria-pressed="true"').length!==2) throw Error("wrong active policy");
}
if (!vaultAccess("one","never",false).includes("disabled")) throw Error("read-only");
console.log("ok");`)
	if strings.TrimSpace(out) != "ok" {
		t.Fatal(out)
	}
	pages := runVaultClosed(t, []map[string]any{{"password": true, "passwordPerson": true, "loginHint": "alex"}, {"password": true, "passwordPerson": true, "loginHint": "user;invalid"}})
	if !strings.Contains(pages[0], "password --user alex") || strings.Contains(pages[1], "user;invalid") {
		t.Fatal("unsafe or missing login hint")
	}
}

func TestPrivateMigrationGuidanceAvailableWhenVaultUnavailable(t *testing.T) {
	out := runPageScript(t, "private-migration", `function attCommandLine(c) { return '<cmd>' + c + '</cmd>'; }`, `
console.log(JSON.stringify([vaultPrivateMigration(false), vaultPrivateMigration(true)]));`)
	var pages []string
	if err := json.Unmarshal([]byte(out), &pages); err != nil {
		t.Fatal(err)
	}
	for _, page := range pages {
		for _, want := range []string{"lmice private status", "lmice private init", "lmice private migrate", "lmice private verify -n", "terminal", "file names and contents stay out of this page", "Back up the store"} {
			if !strings.Contains(page, want) {
				t.Errorf("missing %q in %s", want, page)
			}
		}
	}
	if strings.Contains(pages[0], `id="vaultPrivateMigration" open`) || !strings.Contains(pages[1], `id="vaultPrivateMigration" open`) {
		t.Fatal("expanded state not preserved")
	}
	// The same guidance is rendered for a closed, failed, uninitialised, or healthy vault.
	render := pageFunction(t, "    function renderVault() {")
	if n := strings.Count(render, "vaultPrivateMigration(v.privateOpen)"); n != 4 {
		t.Fatalf("private guidance appears in %d vault states, want 4", n)
	}
}

func TestWindowsClosedVaultShowsLocalGuidance(t *testing.T) {
	out := runPageScript(t, "vault-closed", `
const state = { caps: { device: "workstation", os: "windows" }, vault: {} };
function esc(v) { return String(v ?? ""); }
function pill(l) { return "[" + l + "]"; }
function personText(s) { return String(s ?? ""); }
function attCommandLine(c) { return "<cmd>" + c + "</cmd>"; }`, `
console.log(vaultClosedText({ password: false }));`)
	if !strings.Contains(out, "Operator Local Vault") || !strings.Contains(out, "lmice-app") || !strings.Contains(out, "<cmd>lmice vault</cmd>") {
		t.Errorf("Windows closed vault missing local guidance:\n%s", out)
	}
	if strings.Contains(out, "lmice sso gui") || strings.Contains(out, "MICEDALE_OIDC_") {
		t.Errorf("Windows closed vault must not tell user to run Linux OIDC setup:\n%s", out)
	}
	render := pageFunction(t, "    function renderVault() {")
	tableIdx := strings.Index(render, `<table class="vault-table">`)
	privIdx := strings.LastIndex(render, "privateAccessPanel(canChange)")
	if tableIdx < 0 || privIdx < tableIdx {
		t.Error("Private session access must render below the logins table")
	}
}
