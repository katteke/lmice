package main

// What `lmice deps fix` asks the official sources before it plans: a
// container registry's tags and a tag's current digest (the registry API
// every registry speaks, with the anonymous token Docker Hub and others
// hand out for public images), and PyPI's Python requirement of a release.
// Read only; nothing is sent but the names asked for.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// imageRef is a container image as docker names it: NAME[:TAG][@DIGEST].
type imageRef struct {
	// Name: as written (owner/app, ghcr.io/o/x); Registry and Repo:
	// where its registry API is (docker.io, library/redis for redis).
	Name, Registry, Repo, Tag, Digest string
}

var imageRefPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*(@sha256:[0-9a-f]{64})?$`)

// parseImageRef reads an image reference; false for one lmice does not
// take into a command line.
func parseImageRef(s string) (imageRef, bool) {
	if !imageRefPattern.MatchString(s) || strings.Contains(s, "..") {
		return imageRef{}, false
	}
	r := imageRef{}
	rest, digest, _ := strings.Cut(s, "@")
	r.Digest = digest
	slash := strings.LastIndex(rest, "/")
	if colon := strings.LastIndex(rest, ":"); colon > slash {
		rest, r.Tag = rest[:colon], rest[colon+1:]
	}
	if r.Tag == "" {
		r.Tag = "latest"
	}
	r.Name = rest
	first, after, more := strings.Cut(rest, "/")
	switch {
	case more && (strings.ContainsAny(first, ".:") || first == "localhost"):
		r.Registry, r.Repo = first, after
	case more:
		r.Registry, r.Repo = "docker.io", rest
	default:
		r.Registry, r.Repo = "docker.io", "library/"+rest
	}
	if r.Registry == "docker.io" && strings.HasPrefix(r.Name, "docker.io/") {
		r.Name = strings.TrimPrefix(r.Name, "docker.io/")
	}
	return r, r.Repo != ""
}

// registryAPI is a registry's API address (a variable, so a test points
// it at its own).
var registryAPI = func(registry string) string {
	if registry == "docker.io" {
		return "https://registry-1.docker.io"
	}
	return "https://" + registry
}

// registryGet asks the registry, with the anonymous pull token its 401
// names when it wants one.
func registryGet(method, address string, accept []string) (*http.Response, error) {
	ask := func(token string) (*http.Response, error) {
		req, err := http.NewRequest(method, address, nil)
		if err != nil {
			return nil, err
		}
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return registryClient.Do(req)
	}
	resp, err := ask("")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge := resp.Header.Get("Www-Authenticate")
	resp.Body.Close()
	params := map[string]string{}
	if rest, ok := strings.CutPrefix(challenge, "Bearer "); ok {
		for _, m := range regexp.MustCompile(`(\w+)="([^"]*)"`).FindAllStringSubmatch(rest, -1) {
			params[m[1]] = m[2]
		}
	}
	if params["realm"] == "" || !strings.HasPrefix(params["realm"], "https://") && !strings.HasPrefix(params["realm"], "http://127.0.0.1") {
		return nil, fmt.Errorf("the registry asked for a sign-in lmice cannot give (%s)", firstLine(challenge))
	}
	q := url.Values{}
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	body, code, err := httpGet(registryClient, params["realm"]+"?"+q.Encode(), 1<<20)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("no pull token from %s (%d %v)", params["realm"], code, err)
	}
	var token struct {
		Token  string `json:"token"`
		Access string `json:"access_token"`
	}
	if json.Unmarshal(body, &token) != nil || cmp.Or(token.Token, token.Access) == "" {
		return nil, errors.New("the registry's token answer named no token")
	}
	return ask(cmp.Or(token.Token, token.Access))
}

// registryTags is every tag of an image's repository (at most 50 pages of
// 1000).
func registryTags(r imageRef) ([]string, error) {
	base := registryAPI(r.Registry)
	next := base + "/v2/" + r.Repo + "/tags/list?n=1000"
	var tags []string
	for page := 0; page < 50 && next != ""; page++ {
		resp, err := registryGet(http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		var list struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s answered %s for its tags", r.Registry, resp.Status)
		}
		if err != nil {
			return nil, err
		}
		tags = append(tags, list.Tags...)
		next = ""
		if link := resp.Header.Get("Link"); strings.Contains(link, `rel="next"`) {
			if start, end := strings.Index(link, "<"), strings.Index(link, ">"); start >= 0 && end > start {
				next = link[start+1 : end]
				if strings.HasPrefix(next, "/") {
					next = base + next
				}
			}
		}
	}
	return tags, nil
}

// registryDigest is the digest a tag names now.
func registryDigest(r imageRef, tag string) (string, error) {
	resp, err := registryGet(http.MethodHead, registryAPI(r.Registry)+"/v2/"+r.Repo+"/manifests/"+tag, []string{
		"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json",
	})
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s for %s", r.Registry, resp.Status, tag)
	}
	return resp.Header.Get("Docker-Content-Digest"), nil
}

var tagVersionPattern = regexp.MustCompile(`^(v?)([0-9]+(?:\.[0-9]+)*)(.*)$`)

// tagVersion splits a tag such as v1.37.5-alpine into v, [1 37 5] and
// -alpine.
func tagVersion(tag string) (string, []int, string, bool) {
	m := tagVersionPattern.FindStringSubmatch(tag)
	if m == nil {
		return "", nil, "", false
	}
	var nums []int
	for _, p := range strings.Split(m[2], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", nil, "", false
		}
		nums = append(nums, n)
	}
	return m[1], nums, m[3], true
}

func compareInts(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return compareInt(x, y)
		}
	}
	return 0
}

// newerTags are the tags newer than current of the same kind (the same
// v, as many numbers, the same suffix such as -alpine), newest first:
// those of its major version, and those of a later major. A tag that
// names no version (latest, main) has none: its newer build is the same
// tag's current digest.
func newerTags(current string, tags []string) (same, major []string) {
	prefix, nums, suffix, ok := tagVersion(current)
	if !ok {
		return nil, nil
	}
	type tv struct {
		tag  string
		nums []int
	}
	var found []tv
	for _, t := range tags {
		p, n, s, ok := tagVersion(t)
		if !ok || p != prefix || s != suffix || len(n) != len(nums) || compareInts(n, nums) <= 0 {
			continue
		}
		// A date or build number (2026111613) is no version beside 12.
		if n[0] >= 1000 && nums[0] < 1000 {
			continue
		}
		found = append(found, tv{t, n})
	}
	sort.Slice(found, func(i, j int) bool { return compareInts(found[i].nums, found[j].nums) > 0 })
	for _, f := range found {
		if f.nums[0] == nums[0] {
			same = append(same, f.tag)
		} else {
			major = append(major, f.tag)
		}
	}
	return same, major
}

// pypiAPI is PyPI's address (a variable, so a test points it at its own).
var pypiAPI = "https://pypi.org"

// pypiRequiresPython is the Python a release of a package says it needs
// (empty: any).
func pypiRequiresPython(name, version string) (string, error) {
	body, code, err := httpGet(registryClient, pypiAPI+"/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json", 8<<20)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("PyPI answered %d for %s %s", code, name, version)
	}
	var answer struct {
		Info struct {
			RequiresPython *string `json:"requires_python"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return "", err
	}
	if answer.Info.RequiresPython == nil {
		return "", nil
	}
	return *answer.Info.RequiresPython, nil
}

// pythonAllows says whether a Python version (3.9.6) meets a
// requires_python specifier (>=3.11, >=3.8,!=3.9.*,<4).
func pythonAllows(spec, have string) bool {
	_, v, _, ok := tagVersion(have)
	if !ok {
		return false
	}
	for _, clause := range strings.Split(spec, ",") {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		op := ""
		for _, o := range []string{"===", "~=", "==", "!=", "<=", ">=", "<", ">"} {
			if strings.HasPrefix(clause, o) {
				op = o
				break
			}
		}
		want := strings.TrimSpace(strings.TrimPrefix(clause, op))
		wild := strings.HasSuffix(want, ".*")
		_, w, _, ok := tagVersion(strings.TrimSuffix(want, ".*"))
		if !ok {
			return false
		}
		prefixEqual := func() bool {
			for i, n := range w {
				if i >= len(v) || v[i] != n {
					return false
				}
			}
			return true
		}
		c := compareInts(v, w)
		var fits bool
		switch op {
		case "==", "===":
			fits = c == 0 || wild && prefixEqual()
		case "!=":
			fits = !(c == 0 || wild && prefixEqual())
		case "<=":
			fits = c <= 0
		case ">=":
			fits = c >= 0
		case "<":
			fits = c < 0
		case ">":
			fits = c > 0
		case "~=":
			// ~=3.8 is >=3.8 and ==3.*; ~=3.8.1 is >=3.8.1 and ==3.8.*.
			up := w
			if len(w) > 1 {
				up = w[:len(w)-1]
			}
			fits = c >= 0
			for i, n := range up {
				fits = fits && i < len(v) && v[i] == n
			}
		default:
			return false
		}
		if !fits {
			return false
		}
	}
	return true
}

// newestPerMajor keeps, of tags sorted newest first, the first of each
// major version, at most max of them.
func newestPerMajor(tags []string, max int) []string {
	var out []string
	seen := map[int]bool{}
	for _, t := range tags {
		_, n, _, ok := tagVersion(t)
		if !ok || seen[n[0]] {
			continue
		}
		seen[n[0]] = true
		out = append(out, t)
		if len(out) == max {
			break
		}
	}
	return out
}
