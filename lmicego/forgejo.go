// lmice forgejo repo create: an empty repository in an organization of the
// fleet's Forgejo, made through Forgejo's API with a token kept in the
// vault.
//
// The token is the vault secret the fleet file's [fleet] forgejo_repo_token
// names (VAULT/NAME). lmice-go never holds it: every request goes through
// `lmice vault http`, which sends it over https only, to the secret's own
// sites, follows no redirect and takes it out of the answer.
//
// The address is the fleet file's forgejo_url (the plain http address the
// releases use), turned into the https address `lmice https` serves it at
// on its device (siteAddresses, servicesaddress.go): the vault sends
// nothing over plain http.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const forgejoSchema = 1

// forgejoTokenSetting is the fleet file's [fleet] setting naming the token.
const forgejoTokenSetting = "forgejo_repo_token"

const forgejoHelp = "lmice forgejo repo create OWNER/NAME [--description TEXT] [--public] -n|-y [-o json]; " + forgejoAccessHelp

// forgejoTokenScopes is what the token needs: repo create makes a
// repository in an organization, access adds a deploy key to one.
const forgejoTokenScopes = "write:organization and write:repository"

const forgejoOptions = "Options: repo create OWNER/NAME: OWNER is an organization on the fleet's Forgejo, NAME the new repository; --description TEXT; --public makes it public (private without it); -n shows the plan, -y makes it (without it and without a terminal: exit 3); -o json.\n" +
	"access DEVICE: whether DEVICE reads Forgejo's copies of GitHub (github.toml's [forgejo] org, --org ORG) the way it reads the working organization ([forgejo] work, --work ORG), where it reads each repository with a deploy key, its own SSH key: each key of DEVICE's (~/.ssh/*.pub, public halves only, read over SSH) that is a deploy key of a working repository, per repository: reads (the copy has it), add (missing), no-copy (no copy: the repository is not on GitHub). -y adds each missing one to the copy as a read-only deploy key (never write; titled DEVICE (NAME, read-only, lmice forgejo access)), recorded in lmice changes; a second run changes nothing. lmice checkouts origin mirror -d DEVICE -y then moves its checkouts to the copies. Without -y and without a terminal: the state, and exit 3 when a key is missing.\n" +
	"Settings, in the fleet file's [fleet]:\n" +
	"  forgejo_url = \"http://forgejo.example:3000\"   # the fleet's Forgejo, as the releases use it\n" +
	"  forgejo_repo_token = \"VAULT/NAME\"              # a Forgejo token in the vault, scopes " + forgejoTokenScopes + "\n" +
	"Forgejo is asked at the https address lmice https serves forgejo_url's port at on its device (https://DEVICE.DOMAIN:PORT); the secret's site is that host name. Every request goes through lmice vault http (the secret's agent use: http, a token's default), so the token is never shown. A repository that exists already is said, and nothing changes (exit 0).\n"

// ForgejoRepoReport is what lmice forgejo repo create says.
type ForgejoRepoReport struct {
	SchemaVersion int    `json:"schema_version"`
	Forgejo       string `json:"forgejo"`
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	// Result: exists (nothing done), planned (-n, or waiting for a yes),
	// created.
	Result      string `json:"result"`
	FullName    string `json:"full_name,omitempty"`
	Private     bool   `json:"private"`
	Empty       bool   `json:"empty"`
	Description string `json:"description,omitempty"`
	CloneURL    string `json:"clone_url,omitempty"`
	SSHURL      string `json:"ssh_url,omitempty"`
	Detail      string `json:"detail"`
}

// forgejoRequest names what lmice forgejo repo create was asked.
type forgejoRequest struct {
	owner, name, description string
	public                   bool
}

// Replaced by the tests: they read no fleet file, device or vault.
var (
	forgejoSettings  = fleetSettings
	forgejoVaultList = func() ([]byte, error) { return lmiceJSON("vault") }
	forgejoVaultHTTP = throughVault
	forgejoMachines  = loadMachines
	forgejoReadSites = func(m Machine, this string) (string, error) {
		return runProbe(m, this, sitesScript, 20*time.Second)
	}
)

// cmdForgejo is `lmice forgejo` in the command table (main.go): its help and how it runs.
var cmdForgejo = Command{
	// lmice forgejo (forgejo.go): the fleet's Forgejo through its API,
	// with a token from the vault.
	Name:    "forgejo",
	About:   "An empty repository in an organization of the fleet's Forgejo (the fleet file's forgejo_url, asked at the https address lmice https serves it at): `repo create OWNER/NAME` checks both names against Forgejo's rules, says so and changes nothing when the repository exists, otherwise shows the plan (owner, name, visibility, the Forgejo) and with -y makes it, private unless --public, then reads it back (its full name, visibility, emptiness and clone addresses); the token is the vault secret the fleet file's forgejo_repo_token names, used only through lmice vault http, which sends every request itself, so the token is in no command line, environment or output. `access DEVICE` says whether a device reads Forgejo's copies of GitHub (github.toml's [forgejo] org) as it reads the working organization ([forgejo] work), with its deploy keys: per repository, reads, add or no-copy; -y adds its key to each copy it lacks as a read-only deploy key (never write), so lmice checkouts origin mirror can move its checkouts there",
	Example: "lmice forgejo repo create acme/notes -n; lmice forgejo repo create acme/notes -y; lmice forgejo repo create acme/site --description \"The public site\" --public -n; lmice forgejo repo create acme/notes -y -o json; lmice forgejo access laptop -n; lmice forgejo access laptop -y; lmice forgejo access laptop --work team --org github-copies -o json",
	Changes: true,
	// A new repository on the fleet's own Forgejo; nothing of a device's.
	Data:    dataSettings,
	words:   true,
	options: forgejoOptions,
	run:     runForgejo,
}

func runForgejo(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) >= 1 && opts.Rest[0] == "access" {
		return runForgejoAccess(opts, out, opts.Rest[1:])
	}
	if len(opts.Rest) < 2 || opts.Rest[0] != "repo" || opts.Rest[1] != "create" {
		return cli.UsageError(forgejoHelp)
	}
	if opts.Fleet || len(opts.Devices) > 1 || len(opts.Devices) == 1 && opts.Devices[0] != platform.DeviceName("") {
		return cli.UsageError("lmice forgejo repo create runs here and asks Forgejo over its API: no -d or --fleet")
	}
	req, err := forgejoParse(opts.Rest[2:])
	if err != nil {
		return err
	}
	plain, secret, err := forgejoConfig()
	if err != nil {
		return err
	}
	base, err := forgejoHTTPSBase(plain)
	if err != nil {
		return err
	}
	if err := forgejoSecretKnown(secret); err != nil {
		return err
	}
	return forgejoCreate(opts, out, base, secret, req)
}

// forgejoParse reads OWNER/NAME and the options, and checks both names
// against Forgejo's rules before anything is asked.
func forgejoParse(words []string) (forgejoRequest, error) {
	var r forgejoRequest
	repo := ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--public":
			r.public = true
		case w == "--description" && i+1 < len(words):
			i++
			r.description = words[i]
		case strings.HasPrefix(w, "--description="):
			r.description = strings.TrimPrefix(w, "--description=")
		case strings.HasPrefix(w, "-"):
			return r, cli.UsageError(fmt.Sprintf("%q is not an option lmice forgejo repo create takes: %s", w, forgejoHelp))
		case repo == "":
			repo = w
		default:
			return r, cli.UsageError(fmt.Sprintf("one repository at a time (%q): %s", w, forgejoHelp))
		}
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return r, cli.UsageError("name the repository as OWNER/NAME: " + forgejoHelp)
	}
	if why := forgejoOwnerRefusal(owner); why != "" {
		return r, cli.UsageError(why)
	}
	if why := forgejoRepoRefusal(name); why != "" {
		return r, cli.UsageError(why)
	}
	if len(r.description) > 2048 || strings.ContainsFunc(r.description, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return r, cli.UsageError("--description is one line of at most 2048 characters")
	}
	r.owner, r.name = owner, name
	return r, nil
}

var (
	forgejoOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`)
	forgejoRepoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	forgejoTwoMarks     = regexp.MustCompile(`[-._]{2,}`)
)

// forgejoOwnerRefusal says why OWNER is no organization name Forgejo takes:
// letters, digits, - _ and ., starting and ending with a letter or digit,
// no two marks in a row, at most 40.
func forgejoOwnerRefusal(owner string) string {
	if owner == "" || len(owner) > 40 || !forgejoOwnerPattern.MatchString(owner) || forgejoTwoMarks.MatchString(owner) {
		return fmt.Sprintf("%q is not an organization name Forgejo takes (letters, digits, - _ and ., starting and ending with a letter or digit, no two of - _ . in a row, at most 40)", owner)
	}
	return ""
}

// forgejoRepoRefusal says why NAME is no repository name Forgejo takes:
// letters, digits, - _ and ., at most 100, not . .. or -, not ending in
// .git, .wiki, .rss or .atom.
func forgejoRepoRefusal(name string) string {
	lower := strings.ToLower(name)
	bad := name == "" || len(name) > 100 || !forgejoRepoPattern.MatchString(name) || name == "." || name == ".." || name == "-"
	for _, end := range []string{".git", ".wiki", ".rss", ".atom"} {
		bad = bad || strings.HasSuffix(lower, end)
	}
	if bad {
		return fmt.Sprintf("%q is not a repository name Forgejo takes (letters, digits, - _ and ., at most 100, not . .. or -, not ending in .git, .wiki, .rss or .atom)", name)
	}
	return ""
}

// forgejoConfig is the fleet file's Forgejo address and the token's
// VAULT/NAME.
func forgejoConfig() (plain, secret string, err error) {
	settings := forgejoSettings()
	plain = strings.TrimRight(settings["forgejo_url"], "/")
	if plain == "" {
		return "", "", errors.New("no Forgejo address: add forgejo_url = \"http://HOST:PORT\" to the fleet file's [fleet] (lmice fleet file shows where it is)")
	}
	secret = strings.TrimSpace(settings[forgejoTokenSetting])
	if secret == "" {
		return "", "", fmt.Errorf("no Forgejo token named: add %s = \"VAULT/NAME\" to the fleet file's [fleet], a secret in the vault (added on the lmice GUI's Vault page, /vault) holding a Forgejo token with "+forgejoTokenScopes+", its site the https host lmice https serves Forgejo at", forgejoTokenSetting)
	}
	v, name, ok := strings.Cut(secret, "/")
	if !ok || !vault.Plain(v) || !vault.Plain(name) {
		return "", "", fmt.Errorf("%s %q is not VAULT/NAME (plain words: letters, digits, . _ -)", forgejoTokenSetting, secret)
	}
	return plain, secret, nil
}

// forgejoHTTPSBase is the https address of the Forgejo at forgejo_url: an
// https address as it is; a plain http one becomes the address of the
// lmice https site on its device that forwards to its port
// (https://DEVICE.DOMAIN:PORT), read from that device's https.toml.
func forgejoHTTPSBase(plain string) (string, error) {
	u, err := url.Parse(plain)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("forgejo_url %q is not an http(s)://HOST[:PORT] address", plain)
	}
	if u.Scheme == "https" {
		return strings.TrimRight(u.String(), "/"), nil
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "80")
	}
	this, machines, err := forgejoMachines()
	if err != nil {
		return "", fmt.Errorf("forgejo_url %s is plain http, and the fleet's devices could not be read to find the https site in front of it: %v", plain, err)
	}
	host := strings.ToLower(u.Hostname())
	var device *Machine
	for i, m := range machines {
		id := strings.ToLower(m.ID)
		match := host == id || strings.HasPrefix(host, id+".")
		for _, ssh := range m.SSH {
			match = match || strings.EqualFold(ssh, host) || strings.HasSuffix(strings.ToLower(ssh), "@"+host)
		}
		if match {
			device = &machines[i]
			break
		}
	}
	noSite := fmt.Sprintf("forgejo_url %s is plain http, and lmice vault http sends a token over https only", plain)
	if device == nil {
		return "", fmt.Errorf("%s: no device of the fleet is %s, so no lmice https site in front of it is known; serve Forgejo with lmice https on its device (lmice https add ...), or name its https address in forgejo_url", noSite, u.Hostname())
	}
	output, err := forgejoReadSites(*device, this)
	if err != nil {
		return "", fmt.Errorf("%s, and %s's lmice https sites could not be read: %v", noSite, device.ID, err)
	}
	var lines []string
	in := false
	for _, line := range strings.Split(output, "\n") {
		switch strings.TrimSpace(line) {
		case sitesBegin:
			in = true
			continue
		case sitesEnd:
			in = false
		}
		if in {
			lines = append(lines, line)
		}
	}
	rows := []serviceRow{{URL: u.String()}}
	siteAddresses(rows, strings.ToLower(device.ID)+"."+fleetHTTPSDomain(), httpsSites(strings.Join(lines, "\n")))
	if !strings.HasPrefix(rows[0].URL, "https://") {
		return "", fmt.Errorf("%s: %s serves no lmice https site in front of port %s; add one there (lmice https on %s), then put that site's host name on the token's vault entry", noSite, device.ID, u.Port(), device.ID)
	}
	return strings.TrimRight(rows[0].URL, "/"), nil
}

// forgejoSecretKnown refuses a secret the vault's listing does not have,
// naming the setting and the GUI's Vault page; a listing that cannot be
// read leaves the answer to lmice vault http.
func forgejoSecretKnown(secret string) error {
	raw, err := forgejoVaultList()
	if err != nil {
		return nil
	}
	var list struct {
		Entries []struct {
			Vault string `json:"vault"`
			Name  string `json:"name"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &list) != nil || list.Entries == nil {
		return nil
	}
	for _, e := range list.Entries {
		if e.Vault+"/"+e.Name == secret {
			return nil
		}
	}
	return fmt.Errorf("the vault has no %s, the Forgejo token the fleet file's %s names: add it on the lmice GUI's Vault page (/vault), a Forgejo token with "+forgejoTokenScopes+" whose site is Forgejo's https host; nothing was asked of Forgejo", secret, forgejoTokenSetting)
}

// throughVault is one request through `lmice vault http`: the status and
// the body the site answered (Forgejo's API, GitHub's).
func throughVault(secret, method, address, data string, yes bool) (int, []byte, error) {
	args := []string{"vault", "http", secret, address, "--method", method}
	if data != "" {
		args = append(args, "--data", data)
	}
	if yes {
		args = append(args, "-y")
	}
	cmd := exec.Command(lmiceBinary(), append(args, "-o", "json")...)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	return forgejoVaultAnswer(stdout.String(), stderr.String(), runErr)
}

// forgejoVaultAnswer reads what lmice vault http printed: the body, then
// "[http CODE]"; or its refusal, {"error": {"message": ...}}.
func forgejoVaultAnswer(stdout, stderr string, runErr error) (int, []byte, error) {
	if code, body := wallAnswer(stdout); code != 0 {
		return code, []byte(body), nil
	}
	var refusal struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	why := strings.TrimSpace(stderr)
	if json.Unmarshal([]byte(strings.TrimSpace(stdout)), &refusal) == nil && refusal.Error.Message != "" {
		why = refusal.Error.Message
	}
	if why == "" && runErr != nil {
		why = runErr.Error()
	}
	if why == "" {
		why = "no answer"
	}
	return 0, nil, fmt.Errorf("lmice vault http: %s", vault.Clip(why, 400))
}

// forgejoRepo is what Forgejo's API says of a repository.
type forgejoRepo struct {
	FullName    string `json:"full_name"`
	Private     bool   `json:"private"`
	Empty       bool   `json:"empty"`
	Description string `json:"description"`
	CloneURL    string `json:"clone_url"`
	SSHURL      string `json:"ssh_url"`
}

// forgejoCreate looks, plans, asks, makes and reads back.
func forgejoCreate(opts cli.Options, out io.Writer, base, secret string, req forgejoRequest) (err error) {
	report := ForgejoRepoReport{SchemaVersion: forgejoSchema, Forgejo: base, Owner: req.owner, Name: req.name, Private: !req.public, Description: req.description}
	say := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		forgejoWrite(out, report)
		return nil
	}
	api := func(method, path, data string) (int, []byte, error) {
		status, body, err := forgejoVaultHTTP(secret, method, base+path, data, opts.Yes)
		if err != nil {
			return 0, nil, fmt.Errorf("%v (the token is %s, named by the fleet file's %s; its agent use is http, its site %s)", err, secret, forgejoTokenSetting, forgejoHost(base))
		}
		return status, body, nil
	}
	repoPath := "/api/v1/repos/" + url.PathEscape(req.owner) + "/" + url.PathEscape(req.name)
	status, body, err := api(http.MethodGet, repoPath, "")
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK:
		var r forgejoRepo
		if err := json.Unmarshal(body, &r); err != nil {
			return fmt.Errorf("Forgejo's answer about %s/%s could not be read: %v", req.owner, req.name, err)
		}
		report.fill(r)
		report.Result = "exists"
		report.Detail = fmt.Sprintf("%s/%s exists already on %s: nothing changed", req.owner, req.name, base)
		return say()
	case http.StatusNotFound:
	default:
		return forgejoRefusal(status, body, "looking for "+req.owner+"/"+req.name, "read:repository", base)
	}
	status, body, err = api(http.MethodGet, "/api/v1/orgs/"+url.PathEscape(req.owner), "")
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return fmt.Errorf("%s has no organization %s (or the token's account cannot see it): lmice forgejo repo create makes repositories in an organization; check the name, or make the organization on Forgejo first", base, req.owner)
	default:
		return forgejoRefusal(status, body, "looking for the organization "+req.owner, "read:organization", base)
	}
	visibility := "private"
	if req.public {
		visibility = "PUBLIC: anyone who reaches " + base + " can read it"
	}
	question := fmt.Sprintf("Create the empty repository %s/%s on %s, %s?", req.owner, req.name, base, visibility)
	report.Result = "planned"
	report.Detail = strings.TrimSuffix(question, "?")
	if !opts.JSON {
		forgejoWrite(out, report)
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if opts.JSON {
			if err := cli.WriteJSON(out, report); err != nil {
				return err
			}
		}
		if errors.Is(asked, cli.ErrPlanned) {
			return asked
		}
		return cli.Answered{Err: asked}
	}
	defer func() { changes.RecordApproved("forgejo.repo-create", question, err) }()
	data, err := json.Marshal(map[string]any{"name": req.name, "private": !req.public, "description": req.description, "auto_init": false})
	if err != nil {
		return err
	}
	status, body, err = forgejoVaultHTTP(secret, http.MethodPost, base+"/api/v1/orgs/"+url.PathEscape(req.owner)+"/repos", string(data), true)
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		if status == http.StatusConflict {
			return fmt.Errorf("%s/%s was made meanwhile by someone else (Forgejo answered 409): lmice forgejo repo create %s/%s -n says what it is now", req.owner, req.name, req.owner, req.name)
		}
		return forgejoRefusal(status, body, "creating "+req.owner+"/"+req.name, "write:organization", base)
	}
	// Read back: what Forgejo holds now, not what was asked.
	status, body, err = forgejoVaultHTTP(secret, http.MethodGet, base+repoPath, "", true)
	var r forgejoRepo
	if err == nil && status == http.StatusOK && json.Unmarshal(body, &r) == nil {
		report.fill(r)
	} else {
		report.FullName = req.owner + "/" + req.name
	}
	err = nil
	report.Result = "created"
	report.Detail = fmt.Sprintf("made %s on %s", report.FullName, base)
	if report.Private == req.public {
		err = fmt.Errorf("%s was made, but Forgejo says it is %s: look at it on %s", report.FullName, map[bool]string{true: "private", false: "public"}[report.Private], base)
		report.Detail = err.Error()
	}
	if werr := say(); werr != nil {
		return werr
	}
	if err != nil {
		return cli.Answered{Err: err}
	}
	return nil
}

func (r *ForgejoRepoReport) fill(f forgejoRepo) {
	r.FullName, r.Private, r.Empty, r.Description, r.CloneURL, r.SSHURL = f.FullName, f.Private, f.Empty, f.Description, f.CloneURL, f.SSHURL
}

// forgejoHost is the host name of an address.
func forgejoHost(address string) string {
	if u, err := url.Parse(address); err == nil {
		return u.Hostname()
	}
	return address
}

var forgejoScopes = regexp.MustCompile(`(?i)required scope\(s\)[^\[]*\[([^\]]*)\]`)

// forgejoRefusal turns an answer that is not the expected one into an
// error that says what happened and what to do, with Forgejo's own message
// (lmice vault http has taken the token out of it).
func forgejoRefusal(status int, body []byte, doing, scope, base string) error {
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &m)
	msg := vault.Clip(strings.TrimSpace(m.Message), 300)
	said := ""
	if msg != "" {
		said = fmt.Sprintf(" (%q)", msg)
	}
	switch {
	case status == http.StatusUnauthorized:
		return fmt.Errorf("Forgejo refused the token while %s (HTTP 401%s): it is not valid, has expired or was removed; make a new one on %s (Settings, Applications) with "+forgejoTokenScopes+" and replace the secret %s names on the lmice GUI's Vault page (/vault)", doing, said, base, forgejoTokenSetting)
	case status == http.StatusForbidden && strings.Contains(strings.ToLower(msg), "scope"):
		if found := forgejoScopes.FindStringSubmatch(msg); found != nil && strings.TrimSpace(found[1]) != "" {
			scope = strings.TrimSpace(found[1])
		}
		return fmt.Errorf("the Forgejo token lacks the scope %s, needed for %s (HTTP 403%s): make a token on %s (Settings, Applications) with "+forgejoTokenScopes+" and replace the secret %s names on the lmice GUI's Vault page (/vault)", scope, doing, said, base, forgejoTokenSetting)
	case status == http.StatusForbidden:
		return fmt.Errorf("Forgejo refused %s (HTTP 403%s): the token's account may not do that there; an owner of the organization adds the account to a team that may (admin of the repository, for a deploy key), on %s", doing, said, base)
	case status == http.StatusUnprocessableEntity:
		return fmt.Errorf("Forgejo did not take the repository while %s (HTTP 422%s): check the name and description", doing, said)
	}
	return fmt.Errorf("Forgejo answered HTTP %s while %s%s", strconv.Itoa(status), doing, said)
}

func forgejoWrite(out io.Writer, r ForgejoRepoReport) {
	switch r.Result {
	case "exists", "created":
		fmt.Fprintln(out, r.Detail)
		visibility := "private"
		if !r.Private {
			visibility = "PUBLIC"
		}
		state := "has commits"
		if r.Empty {
			state = "empty"
		}
		fmt.Fprintf(out, "  %s: %s, %s\n", r.FullName, visibility, state)
		if r.SSHURL != "" {
			fmt.Fprintf(out, "  clone: git clone %s\n", r.SSHURL)
		}
		if r.CloneURL != "" {
			fmt.Fprintf(out, "  over HTTP(S): %s\n", r.CloneURL)
		}
	default:
		fmt.Fprintf(out, "Forgejo:     %s\nRepository:  %s/%s (empty)\n", r.Forgejo, r.Owner, r.Name)
		if r.Private {
			fmt.Fprintln(out, "Visibility:  private")
		} else {
			fmt.Fprintln(out, "Visibility:  PUBLIC (--public): ANYONE WHO REACHES THIS FORGEJO CAN READ IT")
		}
		if r.Description != "" {
			fmt.Fprintf(out, "Description: %s\n", r.Description)
		}
	}
}
