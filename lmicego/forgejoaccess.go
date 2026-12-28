// lmice forgejo access DEVICE: a device reads the Forgejo copies of GitHub
// (github.toml's [forgejo] org, filled by lmice github mirror) the way it
// reads the working organization ([forgejo] work).
//
// A device reaches the working organization with deploy keys: its own SSH
// key, added to each repository it may read. lmice checkouts origin mirror
// points its checkouts at the copies, which hold none of its keys. This
// command finds each key of the device's (~/.ssh/*.pub, the public halves
// only) that is a deploy key of a working repository, and adds it to that
// repository's copy as a read-only deploy key: never write, never a key
// the working organization does not give it. A copy that has the key
// already is left alone; a working repository without a copy is said.
//
// Every request goes through lmice vault http with the token lmice forgejo
// repo create uses (forgejo.go); it needs write:repository to add a key.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const forgejoAccessHelp = "lmice forgejo access DEVICE [--org ORG] [--work ORG] [-n|-y] [-o json]"

// ForgejoAccessRow is one key on one repository's copy.
type ForgejoAccessRow struct {
	// Name is the repository's name; Work and Mirror its full names in the
	// two organizations.
	Name   string `json:"name"`
	Work   string `json:"work"`
	Mirror string `json:"mirror"`
	// Key is the key's fingerprint; Title its deploy key name on the
	// working repository.
	Key   string `json:"key"`
	Title string `json:"title"`
	// State: reads (the copy has the key), add (planned), added, no-copy
	// (the mirror organization has no such repository: it is not on
	// GitHub), failed.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// ForgejoAccessReport is what lmice forgejo access says.
type ForgejoAccessReport struct {
	SchemaVersion int    `json:"schema_version"`
	Forgejo       string `json:"forgejo"`
	Device        string `json:"device"`
	Work          string `json:"work"`
	Org           string `json:"org"`
	// Keys is the device's keys that are deploy keys in the working
	// organization.
	Keys []string `json:"keys"`
	// Result: reads (every copy has the device's keys), planned, added,
	// none (no key of the device's is a deploy key in the working
	// organization), failed.
	Result string             `json:"result"`
	Detail string             `json:"detail"`
	Repos  []ForgejoAccessRow `json:"repos"`
}

// Replaced by the tests: they reach no device.
var forgejoDeviceKeys = func(device string) ([]string, error) {
	this, machines, err := forgejoMachines()
	if err != nil {
		return nil, err
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return nil, err
	}
	if m.Windows && m.ID != this {
		return nil, fmt.Errorf("%s is a Windows PC: lmice forgejo access reads the keys of a Linux or macOS device", device)
	}
	got, err := runProbe(m, this, `for f in "$HOME"/.ssh/*.pub; do [ -f "$f" ] && head -n 1 "$f"; done`, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return strings.Split(got, "\n"), nil
}

func runForgejoAccess(opts cli.Options, out io.Writer, words []string) (err error) {
	device, work, org := "", "", ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case (w == "--org" || w == "--work") && i+1 < len(words):
			i++
			if w == "--org" {
				org = words[i]
			} else {
				work = words[i]
			}
		case strings.HasPrefix(w, "-"):
			return cli.UsageError(fmt.Sprintf("%q is not an option lmice forgejo access takes: %s", w, forgejoAccessHelp))
		case device == "":
			device = w
		default:
			return cli.UsageError("one device at a time: " + forgejoAccessHelp)
		}
	}
	if device == "" && len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	if device == "" || opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("name one device: " + forgejoAccessHelp)
	}
	if work == "" || org == "" {
		home, herr := os.UserHomeDir()
		c, cerr := ghpLoadConfig(home)
		if herr == nil && cerr == nil {
			if work == "" {
				work = c.Work
			}
			if org == "" {
				org = c.Org
			}
		}
		if work == "" || org == "" {
			return fmt.Errorf("lmice forgejo access needs both Forgejo organizations, github.toml's [forgejo] work and org: --work ORG --org ORG, or run it where github.toml is")
		}
	}
	for _, o := range []string{work, org} {
		if why := forgejoOwnerRefusal(o); why != "" {
			return cli.UsageError(why)
		}
	}
	if strings.EqualFold(work, org) {
		return cli.UsageError("--work and --org are two organizations")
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
	lines, err := forgejoDeviceKeys(device)
	if err != nil {
		return fmt.Errorf("the public keys of %s could not be read: %v", device, err)
	}
	keys := map[string]string{}
	for _, line := range lines {
		if fp, ok := keyFingerprint(line); ok {
			m := keyLinePattern.FindStringSubmatch(line)
			keys[fp] = m[1] + " " + m[2]
		}
	}

	r := ForgejoAccessReport{SchemaVersion: forgejoSchema, Forgejo: base, Device: device, Work: work, Org: org, Keys: []string{}, Repos: []ForgejoAccessRow{}}
	say := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		forgejoAccessWrite(out, r)
		return nil
	}
	api := func(method, path, data string, yes bool) (int, []byte, error) {
		status, body, err := forgejoVaultHTTP(secret, method, base+path, data, yes)
		if err != nil {
			return 0, nil, fmt.Errorf("%v (the token is %s, named by the fleet file's %s; its agent use is http, its site %s)", err, secret, forgejoTokenSetting, forgejoHost(base))
		}
		return status, body, nil
	}
	get := func(path, doing string, into any) (bool, error) {
		status, body, err := api(http.MethodGet, path, "", opts.Yes)
		if err != nil {
			return false, err
		}
		switch status {
		case http.StatusOK:
			if err := json.Unmarshal(body, into); err != nil {
				return false, fmt.Errorf("Forgejo's answer while %s could not be read: %v", doing, err)
			}
			return true, nil
		case http.StatusNotFound:
			return false, nil
		}
		return false, forgejoRefusal(status, body, doing, "read:repository", base)
	}

	// The working organization's repositories, archived ones too: the
	// checkouts still on them are the ones that move.
	var names []string
	for page := 1; ; page++ {
		var list []struct {
			Name string `json:"name"`
		}
		found, err := get(fmt.Sprintf("/api/v1/orgs/%s/repos?limit=50&page=%d", url.PathEscape(work), page), "listing the organization "+work, &list)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%s has no organization %s (or the token's account cannot see it)", base, work)
		}
		for _, x := range list {
			names = append(names, x.Name)
		}
		if len(list) < 50 {
			break
		}
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	seen := map[string]bool{}
	for _, name := range names {
		var dk []forgejoDeployKey
		if _, err := get(forgejoKeysPath(work, name), "listing the deploy keys of "+work+"/"+name, &dk); err != nil {
			return err
		}
		for _, k := range dk {
			if _, mine := keys[k.Fingerprint]; !mine {
				continue
			}
			if !seen[k.Fingerprint] {
				seen[k.Fingerprint] = true
				r.Keys = append(r.Keys, k.Fingerprint)
			}
			r.Repos = append(r.Repos, ForgejoAccessRow{Name: name, Work: work + "/" + name, Mirror: org + "/" + name, Key: k.Fingerprint, Title: k.Title})
		}
	}
	if len(r.Repos) == 0 {
		r.Result = "none"
		r.Detail = fmt.Sprintf("no key of %s's (~/.ssh/*.pub, %d read) is a deploy key of a repository of %s: it reads none there, so none of %s either", device, len(keys), work, org)
		return say()
	}
	var adding []string
	for i, row := range r.Repos {
		var repo struct {
			Name string `json:"name"`
		}
		found, err := get("/api/v1/repos/"+url.PathEscape(org)+"/"+url.PathEscape(row.Name), "looking for "+row.Mirror, &repo)
		if err != nil {
			return err
		}
		if !found {
			r.Repos[i].State, r.Repos[i].Detail = "no-copy", org+" has no "+row.Name+": it is not on GitHub, so its checkouts stay on "+work
			continue
		}
		var dk []forgejoDeployKey
		if _, err := get(forgejoKeysPath(org, row.Name), "listing the deploy keys of "+row.Mirror, &dk); err != nil {
			return err
		}
		r.Repos[i].State = "add"
		for _, k := range dk {
			if k.Fingerprint == row.Key {
				r.Repos[i].State, r.Repos[i].Detail = "reads", "a deploy key there: "+k.Title
				if !k.ReadOnly {
					r.Repos[i].Detail += " (it may write too)"
				}
			}
		}
		if r.Repos[i].State == "add" {
			adding = append(adding, row.Mirror)
		}
	}
	if len(adding) == 0 {
		r.Result = "reads"
		r.Detail = fmt.Sprintf("%s reads every copy in %s of what it reads in %s", device, org, work)
		return say()
	}
	question := fmt.Sprintf("Let %s read %d repositories of %s on %s (%s): its key, as a read-only deploy key, as it reads them in %s?", device, len(adding), org, base, strings.Join(adding, ", "), work)
	r.Result = "planned"
	r.Detail = strings.TrimSuffix(question, "?")
	if !opts.JSON {
		forgejoAccessWrite(out, r)
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if opts.JSON {
			if err := cli.WriteJSON(out, r); err != nil {
				return err
			}
		}
		if errors.Is(asked, cli.ErrPlanned) {
			return asked
		}
		return cli.Answered{Err: asked}
	}
	defer func() { changes.RecordApproved("forgejo.access", question, err) }()
	failed := 0
	for i, row := range r.Repos {
		if row.State != "add" {
			continue
		}
		data, _ := json.Marshal(map[string]any{"title": fmt.Sprintf("%s (%s, read-only, lmice forgejo access)", device, row.Name), "key": keys[row.Key], "read_only": true})
		status, body, err := api(http.MethodPost, forgejoKeysPath(org, row.Name), string(data), true)
		switch {
		case err != nil:
			r.Repos[i].State, r.Repos[i].Detail = "failed", err.Error()
		case status == http.StatusCreated:
			r.Repos[i].State, r.Repos[i].Detail = "added", "a read-only deploy key there now"
			continue
		default:
			r.Repos[i].State, r.Repos[i].Detail = "failed", forgejoRefusal(status, body, "adding the key to "+row.Mirror, "write:repository", base).Error()
		}
		failed++
	}
	r.Result, r.Detail = "added", fmt.Sprintf("%s reads %d more repositories of %s", device, len(adding)-failed, org)
	if failed > 0 {
		r.Result = "failed"
		err = fmt.Errorf("%d of %d keys were not added", failed, len(adding))
		r.Detail += "; " + err.Error()
	}
	if werr := say(); werr != nil {
		return werr
	}
	if err != nil {
		return cli.Answered{Err: err}
	}
	return nil
}

// forgejoDeployKey is what Forgejo's API says of a deploy key.
type forgejoDeployKey struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	ReadOnly    bool   `json:"read_only"`
}

func forgejoKeysPath(owner, name string) string {
	return "/api/v1/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/keys"
}

func forgejoAccessWrite(out io.Writer, r ForgejoAccessReport) {
	fmt.Fprintf(out, "%s on %s: reads %s with its deploy key(s); %s is Forgejo's copy of GitHub\n", r.Device, r.Forgejo, r.Work, r.Org)
	fmt.Fprintln(out, "  "+r.Detail)
	for _, row := range r.Repos {
		line := fmt.Sprintf("  %-8s %s (key %s, %q on %s)", row.State, row.Mirror, row.Key, row.Title, row.Work)
		if row.Detail != "" {
			line += ": " + row.Detail
		}
		fmt.Fprintln(out, line)
	}
}
