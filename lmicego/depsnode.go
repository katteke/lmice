package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The npm Node's Windows installer puts in Node's own folder is Node's: only
// a newer Node replaces it. Whether one does is Node's release list
// (nodejs.org/dist/index.json: each release's version, date, npm and LTS
// name). Read 2026-11-27: the newest LTS, v26.13.1 (a security release), and
// v26.13.0 and v26.12.x before it all ship npm 11.20.0; only Node 27's
// pre-releases ship npm 12. So "update Node" was advice nobody could take,
// to a person who had updated Node already (2026-11-27).

// nodeRelease is one entry of Node's release list.
type nodeRelease struct {
	Version string `json:"version"`
	Date    string `json:"date"`
	Npm     string `json:"npm"`
	// LTS is false or the LTS line's name.
	LTS any `json:"lts"`
}

const nodeIndexURL = "https://nodejs.org/dist/index.json"

// nodeReleases is Node's release list, newest first: kept for a day beside
// deps-seen.json, else read again (20 seconds at most). A variable: tests
// say what it holds, and reach no network.
var nodeReleases = func() ([]nodeRelease, error) {
	cache := filepath.Join(filepath.Dir(depsSeenPath()), "node-releases.json")
	if info, err := os.Stat(cache); err == nil && time.Since(info.ModTime()) < 24*time.Hour {
		if raw, err := os.ReadFile(cache); err == nil {
			var list []nodeRelease
			if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
				return list, nil
			}
		}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, nodeIndexURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "lmice")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", nodeIndexURL, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var list []nodeRelease
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("Node's release list is empty")
	}
	if os.MkdirAll(filepath.Dir(cache), 0o700) == nil {
		_ = writeFileAtomic(cache, raw)
	}
	return list, nil
}

// nodeLTSWithNewerNpm is the newest LTS release of Node whose npm is newer
// than npm, and that npm; "" when none is.
func nodeLTSWithNewerNpm(list []nodeRelease, npm string) (string, string) {
	newer := versionCompare("npm")
	for _, r := range list {
		if lts, _ := r.LTS.(string); lts == "" || strings.Contains(r.Version, "-") || r.Npm == "" {
			continue
		}
		if newer(r.Npm, npm) > 0 {
			return r.Version, r.Npm
		}
	}
	return "", ""
}

// newestNodeLTS is the newest LTS release and its npm.
func newestNodeLTS(list []nodeRelease) (string, string) {
	for _, r := range list {
		if lts, _ := r.LTS.(string); lts != "" && !strings.Contains(r.Version, "-") {
			return r.Version, r.Npm
		}
	}
	return "", ""
}

// nodeOwnNpmFix says, for a flaw only in the npm in Node's own folder (npm
// at version npm), what can be done now: the Node LTS release that brings a
// newer npm, or nothing yet. ok is false when Node's list cannot be read:
// the advice stays as depsFix gave it.
func nodeOwnNpmFix(npm string) (fix, detail string, now, ok bool) {
	list, err := nodeReleases()
	if err != nil || npm == "" {
		return "", "", false, false
	}
	if version, withNpm := nodeLTSWithNewerNpm(list, npm); version != "" {
		return fmt.Sprintf("update Node to %s, whose npm is %s (winget upgrade --id OpenJS.NodeJS.LTS, as an administrator); npm install -g npm would not reach Node's own copy", version, withNpm), "", true, true
	}
	newest, newestNpm := newestNodeLTS(list)
	return "nothing to take yet: lmice deps says when a Node LTS release ships a newer npm (nodejs.org/dist/index.json)",
		fmt.Sprintf(" It is in the npm %s that comes with Node, and Node's newest LTS release (%s) still ships npm %s, so no update brings the fix yet.", npm, newest, newestNpm), false, true
}

// nodeOwnOnly: every place the finding is in is Node's own folder.
func nodeOwnOnly(where []string) bool {
	if len(where) == 0 {
		return false
	}
	for _, w := range where {
		kind, path, _ := strings.Cut(w, ": ")
		if kind != "npm-global" || !strings.HasSuffix(strings.ToLower(strings.TrimRight(path, `\/`)), `\nodejs\node_modules`) {
			return false
		}
	}
	return true
}

// waitOnNode moves the findings that live only in Node's own npm on to what
// Node's releases allow: the update that brings a newer npm, or, while none
// does, information that it waits on Node (a warning nobody can act on is
// noise). npm is the version of that npm, "" when it was not read.
func waitOnNode(d *DepsDevice, npm string) {
	asked, fix, detail, now, ok := false, "", "", false, false
	for i := range d.Findings {
		f := &d.Findings[i]
		if f.Rule != "vulnerability" || !nodeOwnOnly(f.Where) {
			continue
		}
		if !asked {
			asked = true
			fix, detail, now, ok = nodeOwnNpmFix(npm)
		}
		if !ok {
			return
		}
		f.Fix = fix
		if !now {
			f.Detail += detail
			if f.Severity == "warn" {
				f.Severity = "info"
			}
		}
	}
}
