package main

// `lmice handover`: data that leaves the fleet for a device outside it, and
// is cleared from the fleet only once the receiver has shown it has it
// (ADR 0097).
//
// A handover is named in ~/.config/linuxmice/handover.toml: home-relative
// paths, the fleet devices they may be on, who receives them, and steps for
// a person afterwards. On each device lmice walks the paths and hashes
// every file (a cache keeps rescans cheap). `pack` writes the files the
// receiver does not have yet as a tar with a SHA256SUMS and a plain-text
// README.txt that says how to unpack, check and answer. The receiver's
// answer is a receipt: the SHA-256 of every file it holds and the commits
// of its repositories. A file here counts as received when its content is in
// a receipt, wherever the receiver put it; a repository when every commit
// that is on no remote is in a receipt. Only then does `clear` move the
// paths aside (~/.local/share/linuxmice/retired/), and only after that does
// `purge` delete the moved-aside copies, the packages and the state.
// `checklist` writes the other direction for the receiver: one plain-text
// file listing everything the devices hold with the commands that print
// what the receiver lacks.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	handoverSchema          = "linuxmice.handover.v1"
	handoverDeviceSchema    = "linuxmice.handover.device.v1"
	handoverReceiptSchema   = "linuxmice.handover.receipt.v1"
	handoverPartSchema      = "linuxmice.handover.checklist-part.v1"
	handoverChecklistSchema = "linuxmice.handover.checklist.v1"

	handoverJunkCapability = "files.junk"
	handoverSample         = 40
	handoverStatusTimeout  = 30 * time.Minute
	handoverPackTimeout    = 3 * time.Hour
	handoverRemoteOutput   = 4 * 1024 * 1024
	handoverPartOutput     = 512 * 1024 * 1024
	handoverHeavyShare     = 20
	handoverHeavyMin       = 50
)

var (
	handoverSkipDirs = []string{
		"node_modules",
		".venv",
		"venv",
		"__pycache__",
		".next",
		".turbo",
		".dart_tool",
		".gradle",
	}
	handoverBuildDirs = []string{
		"dist",
		"build",
		"out",
		".astro",
		".netlify",
		".svelte-kit",
		".nuxt",
		".parcel-cache",
	}
	handoverPackageFiles = [3]string{"files.tar", "SHA256SUMS", "README.txt"}

	// Replaced in tests so nothing depends on the real machine's hostname or clock.
	handoverDeviceName = func() string { return platform.DeviceName("") }
	handoverNow        = time.Now
)

const handoverExample = `[[handover]]
name = "work-laptop"
to = "the employer's laptop (outside the fleet)"
devices = ["server1", "laptop"]
paths = ["~/Documents/work"]
after = ["remove the work browser profile"]
# optional: words that name the work, searched for outside the paths
# (lmice handover find), and paths that search leaves alone
markers = ["acme"]
keep = ["~/Documents/acme-contract.pdf"]
# optional: what purge deletes too, where it is
[handover.purge]
folders = ["~/move-kit"]
containers = ["work_db"]
volumes = ["work_db_data"]
forgejo = ["mirrors/work-site"]
forgejo_token_file = "~/.config/linuxmice/forgejo-token"
units = ["work-app.service"]
files = ["/usr/local/sbin/work-app-firewall", "~/.config/work-app.json"]
images = ["registry.example/work-app:1.0"]`

var cmdHandover = Command{
	Name:  "handover",
	About: "Data that leaves the fleet for a device outside it: what each device still holds, packages, the receiver's receipt, then clear and purge",
	Details: `Data leaving the fleet for one receiver outside it, checked by receipts before anything is moved aside or deleted.

A handover is named in ~/.config/linuxmice/handover.toml: home-relative paths, the fleet devices they may be on, who receives them (a work laptop outside the fleet), and steps for a person afterwards. On each device lmice hashes every file under the paths (rebuildable folders such as node_modules, the packages a pack wrote (and PACKAGE.tar beside one when it holds that folder and nothing else, which purge deletes with it) and the handover's checklists left out; a cache keeps rescans quick). A fleet device whose own lmice has no handover (the Go build on a Mac) is handled from here over SSH with that device's own tools (sha256sum or shasum, tar, mv, rm), by the same rules.

Subcommands:
  status [NAME]                     what every device still holds of a handover (all handovers without a name)
  find [NAME]                       search devices for its markers outside its paths (read-only; exit 4 when found)
  pack NAME [--to FOLDER]           write what the receiver does not have yet into a new package (files.tar, SHA256SUMS, README.txt)
  receipt NAME FILE                 keep the receiver's receipt here and on the handover's devices
  checklist NAME [--to FOLDER]      one plain-text file for the receiver listing everything held and how to check what it lacks
  clear NAME                        move the handover's paths aside on a device, only when the receiver has every file and commit
  purge NAME [--sudo VAULT/NAME]    delete for good what a cleared handover left on a device, and the extras its [handover.purge] names (-n shows each)

clear and purge are the owner's decisions: they ask first, default no.`,
	Example: "lmice handover; lmice handover status work-laptop; lmice handover find work-laptop; lmice handover checklist work-laptop; lmice handover pack work-laptop --to /media/usb; lmice handover receipt work-laptop ~/Downloads/receipt.txt; lmice handover clear work-laptop -d laptop -n; lmice handover purge work-laptop -d laptop -n",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: "Options: -d/--device D (repeatable), --config FILE, -o json, -n (show plan), -y (approve), --to FOLDER, --sudo VAULT/NAME\n",
	run:     runHandover,
}

// ---------------------------------------------------------------- data types

type handoverFile struct {
	Handover []HandoverDefinition `toml:"handover"`
}

// HandoverDefinition is one [[handover]] entry in handover.toml.
type HandoverDefinition struct {
	Name     string         `toml:"name" json:"name"`
	To       string         `toml:"to" json:"to"`
	Devices  []string       `toml:"devices" json:"devices"`
	Paths    []string       `toml:"paths" json:"paths"`
	Skip     []string       `toml:"skip" json:"skip"`
	Markers  []string       `toml:"markers" json:"markers"`
	Keep     []string       `toml:"keep" json:"keep"`
	After    []string       `toml:"after" json:"after"`
	Purge    HandoverExtras `toml:"purge" json:"purge"`
	Siblings []handoverSibl `toml:"-" json:"-"`
}

type handoverSibl struct {
	name  string
	paths []string
}

// HandoverExtras is [handover.purge]: extras by exact name, each typed.
type HandoverExtras struct {
	Folders          []string `toml:"folders" json:"folders"`
	Containers       []string `toml:"containers" json:"containers"`
	Volumes          []string `toml:"volumes" json:"volumes"`
	Forgejo          []string `toml:"forgejo" json:"forgejo"`
	ForgejoTokenFile string   `toml:"forgejo_token_file" json:"forgejo_token_file"`
	Units            []string `toml:"units" json:"units"`
	Files            []string `toml:"files" json:"files"`
	Images           []string `toml:"images" json:"images"`
}

func (e HandoverExtras) hasSystem() bool {
	return len(e.Units) > 0 || len(e.Files) > 0 || len(e.Images) > 0
}

func (e HandoverExtras) normalized() HandoverExtras {
	if e.Folders == nil {
		e.Folders = []string{}
	}
	if e.Containers == nil {
		e.Containers = []string{}
	}
	if e.Volumes == nil {
		e.Volumes = []string{}
	}
	if e.Forgejo == nil {
		e.Forgejo = []string{}
	}
	if e.Units == nil {
		e.Units = []string{}
	}
	if e.Files == nil {
		e.Files = []string{}
	}
	if e.Images == nil {
		e.Images = []string{}
	}
	return e
}

// HandoverHead is a branch or tag of a Forgejo repository by the commit it points at.
type HandoverHead struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Commit    string `json:"commit"`
	Confirmed bool   `json:"confirmed"`
}

// HandoverExtra is one extra on one device, and what purge did with it.
type HandoverExtra struct {
	Kind   string         `json:"kind"`
	Name   string         `json:"name"`
	State  string         `json:"state"`
	Detail string         `json:"detail"`
	Result string         `json:"result"`
	Heads  []HandoverHead `json:"heads"`
	URL    string         `json:"url"`
}

type HandoverPathState struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Files  uint64 `json:"files"`
	Bytes  uint64 `json:"bytes"`
}

type HandoverPack struct {
	ID      string `json:"id"`
	At      string `json:"at"`
	Files   uint64 `json:"files"`
	Bytes   uint64 `json:"bytes"`
	Dir     string `json:"dir"`
	Present bool   `json:"present"`
	Tar     bool   `json:"tar"`
}

type HandoverMention struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	Text       string `json:"text"`
	Repository string `json:"repository"`
	Result     string `json:"result"`
}

type HandoverFolder struct {
	Path  string `json:"path"`
	Files uint64 `json:"files"`
}

// HandoverDeviceState is what one device holds of a handover.
type HandoverDeviceState struct {
	SchemaVersion  string              `json:"schema_version"`
	Device         string              `json:"device"`
	Name           string              `json:"name"`
	Verdict        string              `json:"verdict"`
	Detail         string              `json:"detail"`
	Paths          []HandoverPathState `json:"paths"`
	Files          uint64              `json:"files"`
	Bytes          uint64              `json:"bytes"`
	Received       uint64              `json:"received"`
	Sent           uint64              `json:"sent"`
	Missing        uint64              `json:"missing"`
	MissingBytes   uint64              `json:"missing_bytes"`
	MissingSample  []string            `json:"missing_sample"`
	Repositories   uint64              `json:"repositories"`
	CommitsMissing []string            `json:"commits_missing"`
	Packs          []HandoverPack      `json:"packs"`
	Receipts       []string            `json:"receipts"`
	Retired        []string            `json:"retired"`
	Extras         []HandoverExtra     `json:"extras"`
	Result         string              `json:"result"`
	JunkBy         string              `json:"junk_by"`
	JunkLeftOut    uint64              `json:"junk_left_out"`
	JunkSample     []string            `json:"junk_sample"`
	Biggest        []HandoverFolder    `json:"biggest"`
	Settings       []HandoverMention   `json:"settings"`
	Find           string              `json:"find"`
	Found          []HandoverFound     `json:"found"`
}

func (s *HandoverDeviceState) normalize() {
	if s.Paths == nil {
		s.Paths = []HandoverPathState{}
	}
	if s.MissingSample == nil {
		s.MissingSample = []string{}
	}
	if s.CommitsMissing == nil {
		s.CommitsMissing = []string{}
	}
	if s.Packs == nil {
		s.Packs = []HandoverPack{}
	}
	if s.Receipts == nil {
		s.Receipts = []string{}
	}
	if s.Retired == nil {
		s.Retired = []string{}
	}
	if s.Extras == nil {
		s.Extras = []HandoverExtra{}
	}
	for i := range s.Extras {
		if s.Extras[i].Heads == nil {
			s.Extras[i].Heads = []HandoverHead{}
		}
	}
	if s.JunkSample == nil {
		s.JunkSample = []string{}
	}
	if s.Biggest == nil {
		s.Biggest = []HandoverFolder{}
	}
	if s.Settings == nil {
		s.Settings = []HandoverMention{}
	}
	if s.Found == nil {
		s.Found = []HandoverFound{}
	}
}

type HandoverItemReport struct {
	Name    string                `json:"name"`
	To      string                `json:"to"`
	Paths   []string              `json:"paths"`
	After   []string              `json:"after"`
	Purge   HandoverExtras        `json:"purge"`
	Markers []string              `json:"markers"`
	Keep    []string              `json:"keep"`
	Devices []HandoverDeviceState `json:"devices"`
}

type HandoverReport struct {
	SchemaVersion string               `json:"schema_version"`
	Settings      string               `json:"settings"`
	Handovers     []HandoverItemReport `json:"handovers"`
}

type HandoverReceiptReport struct {
	SchemaVersion string      `json:"schema_version"`
	Name          string      `json:"name"`
	ID            string      `json:"id"`
	FileHashes    uint64      `json:"file_hashes"`
	Commits       uint64      `json:"commits"`
	Devices       [][2]string `json:"devices"`
}

type HandoverListed struct {
	SHA    string `json:"sha"`
	Size   uint64 `json:"size"`
	Status string `json:"status"`
	Path   string `json:"path"`
}

type HandoverCommit struct {
	ID        string `json:"id"`
	Confirmed bool   `json:"confirmed"`
}

type HandoverRepository struct {
	Path          string           `json:"path"`
	Branch        string           `json:"branch"`
	Head          string           `json:"head"`
	HeadConfirmed bool             `json:"head_confirmed"`
	Remote        bool             `json:"remote"`
	LocalOnly     []HandoverCommit `json:"local_only"`
	Error         string           `json:"error"`
}

type HandoverPart struct {
	SchemaVersion string               `json:"schema_version"`
	State         HandoverDeviceState  `json:"state"`
	Files         []HandoverListed     `json:"files"`
	Repositories  []HandoverRepository `json:"repositories"`
	Unreadable    uint64               `json:"unreadable"`
	Forgejo       []HandoverExtra      `json:"forgejo"`
}

type HandoverChecklistDevice struct {
	Device            string `json:"device"`
	Verdict           string `json:"verdict"`
	Detail            string `json:"detail"`
	Listed            bool   `json:"listed"`
	Files             uint64 `json:"files"`
	Repositories      uint64 `json:"repositories"`
	CommitsOnNoRemote uint64 `json:"commits_on_no_remote"`
}

type HandoverChecklistReport struct {
	SchemaVersion string                    `json:"schema_version"`
	Name          string                    `json:"name"`
	File          string                    `json:"file"`
	Bytes         uint64                    `json:"bytes"`
	Detail        string                    `json:"detail"`
	Devices       []HandoverChecklistDevice `json:"devices"`
	Forgejo       []HandoverExtra           `json:"forgejo"`
}

// ---------------------------------------------------------------- settings

func handoverHome() (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return home, nil
}

func handoverSettingsPath() (string, error) {
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		return filepath.Join(base, "linuxmice", "handover.toml"), nil
	}
	home, err := handoverHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "linuxmice", "handover.toml"), nil
}

func handoverStateDir(name string) (string, error) {
	if base := os.Getenv("XDG_STATE_HOME"); base != "" {
		return filepath.Join(base, "linuxmice", "handover", name), nil
	}
	home, err := handoverHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "linuxmice", "handover", name), nil
}

func handoverRetiredDir() (string, error) {
	home, err := handoverHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "linuxmice", "retired"), nil
}

func handoverCheckName(name string) error {
	if name == "" || len(name) > 64 || strings.HasPrefix(name, ".") {
		return fmt.Errorf("a handover name is lowercase letters, digits and - _ . (got %q)", name)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.') {
			return fmt.Errorf("a handover name is lowercase letters, digits and - _ . (got %q)", name)
		}
	}
	return nil
}

// handoverRelative validates a home-relative path without `..` and returns it without `~/`.
func handoverRelative(path string) (string, error) {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return "", fmt.Errorf("%s: handover paths start with ~/ (inside the home folder)", path)
	}
	rest = strings.TrimRight(rest, "/")
	if rest == "" || strings.ContainsFunc(rest, unicode.IsControl) {
		return "", fmt.Errorf("%s: give a folder or file inside the home folder, without .. or empty parts", path)
	}
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("%s: give a folder or file inside the home folder, without .. or empty parts", path)
		}
	}
	return rest, nil
}

func handoverParseFile(text string) (handoverFile, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return handoverFile{}, err
	}
	var file handoverFile
	unknown, err := toml.Decode(doc, &file)
	if err != nil {
		return handoverFile{}, err
	}
	// [handover.purge] denies unknown fields so a typo such as `folder` is never ignored.
	for _, key := range unknown {
		if strings.Contains(key, ".purge.") {
			return handoverFile{}, fmt.Errorf("unknown field %q in [handover.purge]", key)
		}
	}
	return file, nil
}

func handoverLoadDefinitions() (string, []HandoverDefinition, error) {
	path, err := handoverSettingsPath()
	if err != nil {
		return "", nil, err
	}
	var file handoverFile
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", nil, fmt.Errorf("read %s: %w", path, err)
		}
	} else {
		file, err = handoverParseFile(string(raw))
		if err != nil {
			return "", nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	for i := range file.Handover {
		d := &file.Handover[i]
		if err := handoverCheckName(d.Name); err != nil {
			return "", nil, err
		}
		for _, p := range d.Paths {
			if _, err := handoverRelative(p); err != nil {
				return "", nil, err
			}
		}
		if err := handoverCheckMarkers(d.Markers); err != nil {
			return "", nil, fmt.Errorf("%s: handover %s: %w", path, d.Name, err)
		}
		if err := handoverCheckKeep(d.Keep); err != nil {
			return "", nil, fmt.Errorf("%s: handover %s: %w", path, d.Name, err)
		}
		if err := handoverCheckExtras(&d.Purge); err != nil {
			return "", nil, fmt.Errorf("%s: handover %s's [handover.purge]: %w", path, d.Name, err)
		}
		if len(d.Devices) == 0 || len(d.Paths) == 0 {
			return "", nil, fmt.Errorf("%s: handover %s needs devices and paths", path, d.Name)
		}
		d.Purge = d.Purge.normalized()
		if d.Skip == nil {
			d.Skip = []string{}
		}
		if d.Markers == nil {
			d.Markers = []string{}
		}
		if d.Keep == nil {
			d.Keep = []string{}
		}
		if d.After == nil {
			d.After = []string{}
		}
	}
	for i := range file.Handover {
		for j := range file.Handover {
			if i != j && file.Handover[i].To != "" && file.Handover[i].To == file.Handover[j].To {
				file.Handover[i].Siblings = append(file.Handover[i].Siblings, handoverSibl{
					name:  file.Handover[j].Name,
					paths: slices.Clone(file.Handover[j].Paths),
				})
			}
		}
	}
	return path, file.Handover, nil
}

func handoverDefinition(name string) (HandoverDefinition, error) {
	path, defs, err := handoverLoadDefinitions()
	if err != nil {
		return HandoverDefinition{}, err
	}
	for _, d := range defs {
		if d.Name == name {
			return d, nil
		}
	}
	return HandoverDefinition{}, fmt.Errorf("no handover %q in %s; declare it there:\n%s", name, path, handoverExample)
}

func handoverDockerName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("%q is not a Docker name (letters, digits and _ . -, starting with a letter or digit)", name)
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return fmt.Errorf("%q is not a Docker name (letters, digits and _ . -, starting with a letter or digit)", name)
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') {
			return fmt.Errorf("%q is not a Docker name (letters, digits and _ . -, starting with a letter or digit)", name)
		}
	}
	return nil
}

func handoverForgejoName(full string) (string, string, error) {
	validPart := func(p string) bool {
		if p == "" || len(p) > 100 || p == "." || p == ".." {
			return false
		}
		for i := 0; i < len(p); i++ {
			b := p[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') {
				return false
			}
		}
		return true
	}
	owner, name, ok := strings.Cut(full, "/")
	if !ok || !validPart(owner) || !validPart(name) {
		return "", "", fmt.Errorf("%q is not a Forgejo repository (owner/name)", full)
	}
	return owner, name, nil
}

func handoverCheckExtras(extras *HandoverExtras) error {
	for _, f := range extras.Folders {
		if _, err := handoverRelative(f); err != nil {
			return err
		}
	}
	for _, c := range extras.Containers {
		if err := handoverDockerName(c); err != nil {
			return err
		}
	}
	for _, v := range extras.Volumes {
		if err := handoverDockerName(v); err != nil {
			return err
		}
	}
	for _, repo := range extras.Forgejo {
		if _, _, err := handoverForgejoName(repo); err != nil {
			return err
		}
	}
	if len(extras.Forgejo) > 0 {
		if extras.ForgejoTokenFile == "" {
			return errors.New("forgejo repositories need forgejo_token_file (~/FILE holding the token)")
		}
		if _, err := handoverRelative(extras.ForgejoTokenFile); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- junk integration

type handoverJunk struct {
	paths    map[string]string
	dirs     map[string]bool
	judged   map[string]bool
	unjudged [][2]string
	by       string
	absent   string
}

func newHandoverJunk() handoverJunk {
	return handoverJunk{
		paths:  map[string]string{},
		dirs:   map[string]bool{},
		judged: map[string]bool{},
	}
}

func handoverJunkJoin(rel, path string) string {
	if rel == "" {
		return path
	}
	return rel + "/" + path
}

func (j *handoverJunk) take(rel, said string) error {
	var answer struct {
		SchemaVersion string `json:"schema_version"`
		Junk          []struct {
			Path string `json:"path"`
			Rule string `json:"rule"`
			Dir  bool   `json:"dir"`
		} `json:"junk"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(said)), &answer); err != nil {
		return fmt.Errorf("its answer is no classify JSON (%v)", err)
	}
	if !strings.HasSuffix(answer.SchemaVersion, ".classify.v1") {
		return fmt.Errorf("it answered %s", answer.SchemaVersion)
	}
	type item struct {
		full string
		rule string
		dir  bool
	}
	found := make([]item, 0, len(answer.Junk))
	for _, judged := range answer.Junk {
		p := judged.Path
		if p != "." {
			if strings.HasPrefix(p, "/") {
				return fmt.Errorf("it named %q, not a path under ~/%s", p, rel)
			}
			for _, part := range strings.Split(p, "/") {
				if part == "" || part == "." || part == ".." {
					return fmt.Errorf("it named %q, not a path under ~/%s", p, rel)
				}
			}
		}
		full := rel
		if p != "." {
			full = handoverJunkJoin(rel, p)
		}
		if full == "" {
			return errors.New("it called the whole home folder junk")
		}
		found = append(found, item{full: full, rule: judged.Rule, dir: judged.Dir})
	}
	for _, it := range found {
		if it.dir {
			j.dirs[it.full] = true
		}
		j.paths[it.full] = it.rule
	}
	j.judged[rel] = true
	return nil
}

func (j *handoverJunk) leftOut(root, rel string) bool {
	if !j.judged[root] {
		return false
	}
	_, ok := j.paths[rel]
	return ok
}

func (j *handoverJunk) foldersUnder(root string) []string {
	if !j.judged[root] {
		return nil
	}
	prefix := handoverJunkJoin(root, "")
	var out []string
	for dir := range j.dirs {
		if dir == root || strings.HasPrefix(dir, prefix) {
			out = append(out, dir)
		}
	}
	sort.Strings(out)
	return out
}

func (j *handoverJunk) byLine() string {
	const own = "lmice's own list"
	if j.by == "" {
		if j.absent != "" {
			return fmt.Sprintf("%s (%s)", own, j.absent)
		}
		return fmt.Sprintf("%s (no integration answers %s)", own, handoverJunkCapability)
	}
	if len(j.unjudged) == 0 {
		return j.by
	}
	type reasonGroup struct {
		why  string
		rels []string
	}
	var reasons []reasonGroup
	for _, u := range j.unjudged {
		idx := -1
		for i := range reasons {
			if reasons[i].why == u[1] {
				idx = i
				break
			}
		}
		if idx >= 0 {
			reasons[idx].rels = append(reasons[idx].rels, "~/"+u[0])
		} else {
			reasons = append(reasons, reasonGroup{why: u[1], rels: []string{"~/" + u[0]}})
		}
	}
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf("%s: %s", strings.Join(r.rels, ", "), r.why)
	}
	why := strings.Join(parts, "; ")
	if len(j.judged) == 0 {
		return fmt.Sprintf("%s (%s could not judge %s)", own, j.by, why)
	}
	return fmt.Sprintf("%s, and %s where it could not (%s)", j.by, own, why)
}

func (j *handoverJunk) fill(state *HandoverDeviceState) {
	state.JunkBy = j.byLine()
	state.JunkLeftOut = uint64(len(j.paths))
	keys := make([]string, 0, len(j.paths))
	for p := range j.paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	// Folders first (stable order within each group).
	sort.SliceStable(keys, func(a, b int) bool {
		return j.dirs[keys[a]] && !j.dirs[keys[b]]
	})
	limit := min(len(keys), handoverSample)
	sample := make([]string, 0, limit)
	for _, p := range keys[:limit] {
		sample = append(sample, fmt.Sprintf("~/%s (%s)", p, j.paths[p]))
	}
	state.JunkSample = sample
}

func handoverJunkMissing(b bridgeAnswer, device string) string {
	name := b.Name
	if name == "" {
		name = b.Command
	}
	install := strings.ReplaceAll(b.Install, "{device}", device)
	if install == "" {
		return name + " is not installed on " + device
	}
	return fmt.Sprintf("%s is not installed on %s: %s", name, device, install)
}

func handoverJunkProgram(home, command string) string {
	if tool, ok := os.LookupEnv("LMICE_JUNK_TOOL"); ok {
		return tool
	}
	installed := filepath.Join(home, ".local", "bin", command)
	if info, err := os.Stat(installed); err == nil && !info.IsDir() {
		return installed
	}
	if p, err := exec.LookPath(command); err == nil {
		return p
	}
	return ""
}

func handoverJunkProvider(home string) (bridgeAnswer, bool) {
	return bridgeFor(componentsDir(), handoverJunkCapability, disabledIntegrations(home))
}

func handoverJunkHere(home string, rels []string) handoverJunk {
	junk := newHandoverJunk()
	b, ok := handoverJunkProvider(home)
	if !ok {
		return junk
	}
	prog := handoverJunkProgram(home, b.Command)
	if prog == "" {
		junk.absent = handoverJunkMissing(b, handoverDeviceName())
		return junk
	}
	name := b.Name
	if name == "" {
		name = b.Command
	}
	junk.by = name
	for _, rel := range rels {
		path := filepath.Join(home, filepath.FromSlash(rel))
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		args := append(slices.Clone(b.Words), path)
		r := handoverRunLocal(prog, args, "", handoverPartOutput, handoverStatusTimeout)
		if r.Err != nil && !r.Started {
			junk.unjudged = append(junk.unjudged, [2]string{rel, r.Err.Error()})
			continue
		}
		if r.Code != 0 || r.Truncated || r.TimedOut {
			code := "by a signal"
			if r.Code >= 0 {
				code = strconv.Itoa(r.Code)
			}
			junk.unjudged = append(junk.unjudged, [2]string{
				rel,
				fmt.Sprintf("it does not classify here (exit %s); %s", code, b.Update),
			})
			continue
		}
		if err := junk.take(rel, r.Stdout); err != nil {
			junk.unjudged = append(junk.unjudged, [2]string{rel, err.Error()})
		}
	}
	return junk
}

// ---------------------------------------------------------------- local command runner

func handoverRunLocal(name string, args []string, stdin string, stdoutLimit int, timeout time.Duration) ran {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit = stdoutLimit
	stderr.limit = 1 << 20
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := ran{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Started:   cmd.Process != nil,
		Code:      -1,
		Err:       err,
		TimedOut:  ctx.Err() == context.DeadlineExceeded,
		Truncated: stdout.cut || stderr.cut,
	}
	if cmd.ProcessState != nil {
		r.Code = cmd.ProcessState.ExitCode()
	}
	return r
}

// ---------------------------------------------------------------- the walk

type handoverEntry struct {
	rel        string
	size       uint64
	mtime      int64
	link       bool
	git        bool
	sha        string
	unreadable bool
}

func handoverIsRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func handoverOwnSkip(dir, name string, extra []string) bool {
	if slices.Contains(extra, name) {
		return true
	}
	for _, f := range handoverPackageFiles {
		if !handoverIsRegularFile(filepath.Join(dir, f)) {
			return false
		}
	}
	return true
}

func handoverRebuildable(dir, name string) bool {
	if slices.Contains(handoverSkipDirs, name) {
		return true
	}
	if handoverIsRegularFile(filepath.Join(dir, "CACHEDIR.TAG")) || handoverIsRegularFile(filepath.Join(dir, "pyvenv.cfg")) {
		return true
	}
	return slices.Contains(handoverBuildDirs, name) && handoverGitIgnores(dir)
}

func handoverPackageTarLists(folder string, listing []string) bool {
	seen := map[string]bool{}
	for _, entry := range listing {
		var part string
		if entry == folder || strings.TrimSuffix(entry, "/") == folder {
			part = ""
		} else {
			rest, ok := strings.CutPrefix(entry, folder+"/")
			if !ok || !slices.Contains(handoverPackageFiles[:], rest) {
				return false
			}
			part = rest
		}
		if seen[part] {
			return false
		}
		seen[part] = true
	}
	if !seen[""] {
		return false
	}
	for _, f := range handoverPackageFiles {
		if !seen[f] {
			return false
		}
	}
	return true
}

func handoverPackageTarFolder(path string) (string, bool) {
	base := filepath.Base(path)
	folder, ok := strings.CutSuffix(base, ".tar")
	if !ok || folder == "" {
		return "", false
	}
	dir := filepath.Join(filepath.Dir(path), folder)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	for _, f := range handoverPackageFiles {
		if !handoverIsRegularFile(filepath.Join(dir, f)) {
			return "", false
		}
	}
	return folder, true
}

func handoverIsPackageTar(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	folder, ok := handoverPackageTarFolder(path)
	if !ok {
		return false
	}
	r := handoverRunLocal("tar", []string{"-tf", path}, "", 64*1024, 2*time.Minute)
	if r.Code != 0 || r.Truncated || r.TimedOut {
		return false
	}
	stdout := strings.ReplaceAll(r.Stdout, "\r\n", "\n")
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		if line != "" || stdout != "" {
			lines = append(lines, line)
		}
	}
	if stdout == "" {
		lines = nil
	}
	return handoverPackageTarLists(folder, lines)
}

func handoverIsChecklist(file string) bool {
	rest, ok := strings.CutPrefix(file, "checklist-")
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, ".txt")
	if !ok {
		return false
	}
	i := strings.LastIndex(rest, "-")
	if i < 0 {
		return false
	}
	head, tm := rest[:i], rest[i+1:]
	j := strings.LastIndex(head, "-")
	if j < 0 {
		return false
	}
	name, day := head[:j], head[j+1:]
	if name == "" || len(day) != 8 || len(tm) != 6 {
		return false
	}
	for k := 0; k < len(day); k++ {
		if day[k] < '0' || day[k] > '9' {
			return false
		}
	}
	for k := 0; k < len(tm); k++ {
		if tm[k] < '0' || tm[k] > '9' {
			return false
		}
	}
	return true
}

func handoverGitIgnores(dir string) bool {
	parent := filepath.Dir(dir)
	name := filepath.Base(dir)
	if parent == dir || name == "" {
		return false
	}
	r := handoverRunLocal("git", []string{"-C", parent, "check-ignore", "-q", "--", name}, "", 4096, 20*time.Second)
	return r.Code == 0 && !r.TimedOut
}

func handoverBiggest(rels []string, files []string) []HandoverFolder {
	counts := map[string]uint64{}
	var total uint64
	for _, rel := range files {
		rel = strings.TrimRight(rel, "/")
		root := ""
		for _, r := range rels {
			if len(rel) > len(r) && strings.HasPrefix(rel, r+"/") {
				root = r
				break
			}
		}
		if root == "" {
			continue
		}
		total++
		counts[root]++
		at := len(root) + 1
		for {
			slash := strings.IndexByte(rel[at:], '/')
			if slash < 0 {
				break
			}
			end := at + slash
			counts[rel[:end]]++
			at = end + 1
		}
	}
	heavy := max(total/handoverHeavyShare, handoverHeavyMin)
	above := map[string]bool{}
	for folder, count := range counts {
		if count >= heavy {
			if i := strings.LastIndexByte(folder, '/'); i >= 0 {
				above[folder[:i]] = true
			}
		}
	}
	type pair struct {
		folder string
		count  uint64
	}
	var chosen []pair
	for folder, count := range counts {
		if count >= heavy && !above[folder] {
			chosen = append(chosen, pair{folder, count})
		}
	}
	sort.Slice(chosen, func(i, j int) bool {
		if chosen[i].count != chosen[j].count {
			return chosen[i].count > chosen[j].count
		}
		return chosen[i].folder < chosen[j].folder
	})
	limit := min(len(chosen), 5)
	out := make([]HandoverFolder, 0, limit)
	for _, p := range chosen[:limit] {
		out = append(out, HandoverFolder{Path: "~/" + p.folder, Files: p.count})
	}
	return out
}

func handoverWalk(home string, rels, extra []string, junk *handoverJunk) ([]handoverEntry, []HandoverPathState, []string, error) {
	var entries []handoverEntry
	states := make([]HandoverPathState, 0, len(rels))
	var repositories []string
	for _, rel := range rels {
		root := filepath.Join(home, filepath.FromSlash(rel))
		before := len(entries)
		_, err := os.Lstat(root)
		exists := err == nil
		if exists {
			w := handoverWalking{home: home, extra: extra, junk: junk, root: rel}
			w.visit(root, false, &entries, &repositories)
		}
		added := entries[before:]
		var totalBytes uint64
		for _, e := range added {
			totalBytes += e.size
		}
		states = append(states, HandoverPathState{
			Path:   "~/" + rel,
			Exists: exists,
			Files:  uint64(len(added)),
			Bytes:  totalBytes,
		})
	}
	return entries, states, repositories, nil
}

type handoverWalking struct {
	home  string
	extra []string
	junk  *handoverJunk
	root  string
}

func (w handoverWalking) visit(path string, git bool, entries *[]handoverEntry, repositories *[]string) {
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	relPath, err := filepath.Rel(w.home, path)
	if err != nil {
		relPath = path
	}
	rel := filepath.ToSlash(relPath)
	name := filepath.Base(path)
	mode := info.Mode()
	isLink := mode&os.ModeSymlink != 0
	isReg := mode.IsRegular()
	if isLink || isReg {
		if name == ".DS_Store" ||
			strings.HasPrefix(name, "._") ||
			strings.ContainsRune(rel, '\n') ||
			(!git && handoverIsChecklist(name)) ||
			(!git && strings.HasSuffix(name, ".tar") && handoverIsPackageTar(path)) ||
			(!git && w.junk.leftOut(w.root, rel)) {
			return
		}
		var sz uint64
		if isReg {
			sz = uint64(info.Size())
		}
		*entries = append(*entries, handoverEntry{
			rel:   rel,
			size:  sz,
			mtime: handoverMtime(info),
			link:  isLink,
			git:   git,
		})
		return
	}
	if !info.IsDir() {
		return
	}
	if !git {
		skip := handoverOwnSkip(path, name, w.extra)
		if !skip {
			if w.junk.judged[w.root] {
				skip = w.junk.leftOut(w.root, rel)
			} else {
				skip = handoverRebuildable(path, name)
			}
		}
		if skip {
			return
		}
	}
	insideGit := git || name == ".git"
	if name == ".git" && !git && handoverIsRegularFile(filepath.Join(path, "HEAD")) {
		parent := filepath.Dir(path)
		if parentRel, err := filepath.Rel(w.home, parent); err == nil {
			*repositories = append(*repositories, filepath.ToSlash(parentRel))
		} else {
			*repositories = append(*repositories, filepath.ToSlash(parent))
		}
	}
	dirEntries, err := os.ReadDir(path)
	if err != nil {
		*entries = append(*entries, handoverEntry{
			rel:        rel + "/",
			size:       0,
			mtime:      handoverMtime(info),
			link:       false,
			git:        git,
			unreadable: true,
		})
		return
	}
	children := make([]string, 0, len(dirEntries))
	for _, de := range dirEntries {
		children = append(children, filepath.Join(path, de.Name()))
	}
	sort.Strings(children)
	for _, child := range children {
		w.visit(child, insideGit, entries, repositories)
	}
}

func handoverMtime(info os.FileInfo) int64 {
	sec := info.ModTime().Unix()
	if sec < 0 {
		return 0
	}
	return sec
}

func handoverHashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, 1<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func handoverHashSymlink(target string) string {
	sum := sha256.Sum256([]byte("symlink\x00" + target))
	return hex.EncodeToString(sum[:])
}

func handoverHashAll(home, stateDir string, entries []handoverEntry) error {
	cachePath := filepath.Join(stateDir, "hashes.tsv")
	type cached struct {
		size  uint64
		mtime int64
		sha   string
	}
	cache := map[string]cached{}
	if f, err := os.Open(cachePath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			fields := strings.SplitN(sc.Text(), "\t", 4)
			if len(fields) == 4 {
				sz, err1 := strconv.ParseUint(fields[1], 10, 64)
				mt, err2 := strconv.ParseInt(fields[2], 10, 64)
				if err1 == nil && err2 == nil {
					cache[fields[3]] = cached{size: sz, mtime: mt, sha: fields[0]}
				}
			}
		}
		f.Close()
	}
	for i := range entries {
		e := &entries[i]
		if e.link {
			target, _ := os.Readlink(filepath.Join(home, filepath.FromSlash(e.rel)))
			e.sha = handoverHashSymlink(target)
			continue
		}
		if c, ok := cache[e.rel]; ok && c.size == e.size && c.mtime == e.mtime {
			e.sha = c.sha
			continue
		}
		if e.unreadable {
			continue
		}
		sha, err := handoverHashFile(filepath.Join(home, filepath.FromSlash(e.rel)))
		if err != nil {
			e.unreadable = true
		} else {
			e.sha = sha
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	var out strings.Builder
	for _, e := range entries {
		if !e.unreadable {
			fmt.Fprintf(&out, "%s\t%d\t%d\t%s\n", e.sha, e.size, e.mtime, e.rel)
		}
	}
	return handoverWritePrivate(cachePath, []byte(out.String()))
}

func handoverWritePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("write %s: %w", path, werr)
	}
	return cerr
}

func handoverPrivateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	return os.Chmod(path, 0o700)
}

// ---------------------------------------------------------------- receipts & state

type handoverReceipts struct {
	ids     []string
	files   map[string]bool
	commits map[string]bool
}

func newHandoverReceipts() handoverReceipts {
	return handoverReceipts{
		ids:     []string{},
		files:   map[string]bool{},
		commits: map[string]bool{},
	}
}

func handoverLoadReceipts(stateDir string) handoverReceipts {
	r := newHandoverReceipts()
	dir := filepath.Join(stateDir, "receipts")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return r
	}
	var paths []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".txt" {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		base := filepath.Base(p)
		r.ids = append(r.ids, strings.TrimSuffix(base, ".txt"))
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			tok := strings.TrimSpace(line)
			switch len(tok) {
			case 64:
				r.files[tok] = true
			case 40:
				r.commits[tok] = true
			}
		}
	}
	return r
}

func handoverIsHex(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func handoverParseReceipt(text string) (files []string, commits []string) {
	for _, line := range strings.Split(text, "\n") {
		words := strings.FieldsFunc(line, func(r rune) bool {
			return unicode.IsSpace(r) || r == ',' || r == '"'
		})
		if len(words) == 0 {
			continue
		}
		word := words[0]
		if !handoverIsHex(word) {
			continue
		}
		switch len(word) {
		case 64:
			files = append(files, strings.ToLower(word))
		case 40:
			commits = append(commits, strings.ToLower(word))
		}
	}
	sort.Strings(files)
	files = slices.Compact(files)
	sort.Strings(commits)
	commits = slices.Compact(commits)
	return files, commits
}

func handoverLoadSent(stateDir string) map[string]bool {
	sent := map[string]bool{}
	raw, err := os.ReadFile(filepath.Join(stateDir, "sent.txt"))
	if err != nil {
		return sent
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" {
			sent[line] = true
		}
	}
	return sent
}

func handoverEntryPair(e handoverEntry) string {
	return e.sha + "\t" + e.rel
}

func handoverToPack(e handoverEntry, sent, received map[string]bool) bool {
	return !sent[handoverEntryPair(e)] && (e.size == 0 || !received[e.sha])
}

func handoverLoadPacks(stateDir string) []HandoverPack {
	raw, err := os.ReadFile(filepath.Join(stateDir, "packs.tsv"))
	if err != nil {
		return []HandoverPack{}
	}
	packs := []HandoverPack{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 5)
		if len(fields) != 5 {
			continue
		}
		files, _ := strconv.ParseUint(fields[2], 10, 64)
		sz, _ := strconv.ParseUint(fields[3], 10, 64)
		info, err := os.Stat(fields[4])
		present := err == nil && info.IsDir()
		packs = append(packs, HandoverPack{
			ID:      fields[0],
			At:      fields[1],
			Files:   files,
			Bytes:   sz,
			Dir:     fields[4],
			Present: present,
			Tar:     handoverIsPackageTar(fields[4] + ".tar"),
		})
	}
	return packs
}

func handoverLocalOnlyCommits(home, repository string) ([]string, error) {
	r := handoverRunLocal("git", []string{"-C", filepath.Join(home, filepath.FromSlash(repository)), "rev-list", "--all", "--not", "--remotes"}, "", 4*1024*1024, 2*time.Minute)
	if r.Err != nil && !r.Started {
		return nil, fmt.Errorf("git rev-list in ~/%s: %w", repository, r.Err)
	}
	if r.Code != 0 || r.TimedOut {
		return nil, fmt.Errorf("git could not read ~/%s: %s", repository, strings.TrimSpace(r.Stderr))
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(r.Stdout, "\n"), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

func handoverRetiredName(name, file string) bool {
	stamp, ok := strings.CutPrefix(file, "handover-"+name+"-")
	if !ok || len(stamp) != 15 || stamp[8] != '-' {
		return false
	}
	for i := 0; i < len(stamp); i++ {
		if i == 8 {
			continue
		}
		if stamp[i] < '0' || stamp[i] > '9' {
			return false
		}
	}
	return true
}

func handoverRetiredCopies(name string) ([]string, error) {
	dir, err := handoverRetiredDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{}, nil
	}
	found := []string{}
	for _, e := range entries {
		if handoverRetiredName(name, e.Name()) {
			found = append(found, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(found)
	return found, nil
}

// ---------------------------------------------------------------- scan & judge

type handoverLocalRepo struct {
	rel     string
	commits []string
	err     string
}

type handoverScan struct {
	state        HandoverDeviceState
	entries      []handoverEntry
	repositories []string
	receipts     handoverReceipts
	sent         map[string]bool
}

type handoverHeld struct {
	name      string
	device    string
	paths     []HandoverPathState
	entries   []handoverEntry
	localOnly []handoverLocalRepo
	receipts  *handoverReceipts
	sent      map[string]bool
	packs     []HandoverPack
	retired   []string
}

func handoverScanLocal(name string, rels, extra []string) (handoverScan, error) {
	home, err := handoverHome()
	if err != nil {
		return handoverScan{}, err
	}
	statePath, err := handoverStateDir(name)
	if err != nil {
		return handoverScan{}, err
	}
	junk := handoverJunkHere(home, rels)
	entries, paths, repositories, err := handoverWalk(home, rels, extra, &junk)
	if err != nil {
		return handoverScan{}, err
	}
	if len(entries) > 0 {
		if err := handoverPrivateDir(statePath); err != nil {
			return handoverScan{}, err
		}
		if err := handoverHashAll(home, statePath, entries); err != nil {
			return handoverScan{}, err
		}
	}
	receipts := handoverLoadReceipts(statePath)
	sent := map[string]bool{}
	for line := range handoverLoadSent(statePath) {
		if sha, _, ok := strings.Cut(line, "\t"); ok {
			sent[sha] = true
		}
	}
	localOnly := make([]handoverLocalRepo, 0, len(repositories))
	for _, repo := range repositories {
		commits, cerr := handoverLocalOnlyCommits(home, repo)
		if cerr != nil {
			localOnly = append(localOnly, handoverLocalRepo{rel: repo, err: cerr.Error()})
		} else {
			localOnly = append(localOnly, handoverLocalRepo{rel: repo, commits: commits})
		}
	}
	retired, err := handoverRetiredCopies(name)
	if err != nil {
		return handoverScan{}, err
	}
	device := handoverDeviceName()
	state := handoverJudge(handoverHeld{
		name:      name,
		device:    device,
		paths:     paths,
		entries:   entries,
		localOnly: localOnly,
		receipts:  &receipts,
		sent:      sent,
		packs:     handoverLoadPacks(statePath),
		retired:   retired,
	}, func() string {
		units := handoverUnitsUsing(home, rels)
		if len(units) == 0 {
			return ""
		}
		parts := make([]string, len(units))
		for i, u := range units {
			parts[i] = fmt.Sprintf("%s (~/%s)", u.name, u.rel)
		}
		return fmt.Sprintf("stops and disables %s first (they run from these paths), then ", strings.Join(parts, ", "))
	})
	junk.fill(&state)
	entryRels := make([]string, len(entries))
	for i, e := range entries {
		entryRels[i] = e.rel
	}
	state.Biggest = handoverBiggest(rels, entryRels)
	return handoverScan{
		state:        state,
		entries:      entries,
		repositories: repositories,
		receipts:     receipts,
		sent:         sent,
	}, nil
}

func handoverJudge(held handoverHeld, clearFirst func() string) HandoverDeviceState {
	var received, sentOnly, missing, missingBytes uint64
	missingSample := []string{}
	for _, e := range held.entries {
		if e.unreadable {
			missing++
			if len(missingSample) < handoverSample {
				missingSample = append(missingSample, fmt.Sprintf("~/%s (cannot be read by this user)", e.rel))
			}
			continue
		}
		if e.git || e.link || e.size == 0 {
			continue
		}
		if held.receipts.files[e.sha] {
			received++
		} else if held.sent[e.sha] {
			sentOnly++
		} else {
			missing++
			missingBytes += e.size
			if len(missingSample) < handoverSample {
				missingSample = append(missingSample, "~/"+e.rel)
			}
		}
	}
	repositories := uint64(len(held.localOnly))
	commitsMissing := []string{}
	for _, r := range held.localOnly {
		if r.err != "" {
			commitsMissing = append(commitsMissing, fmt.Sprintf("~/%s (%s)", r.rel, r.err))
		} else {
			for _, c := range r.commits {
				if !held.receipts.commits[c] {
					commitsMissing = append(commitsMissing, fmt.Sprintf("~/%s %s", r.rel, c))
				}
			}
		}
	}
	present := false
	for _, p := range held.paths {
		if p.Exists {
			present = true
			break
		}
	}
	files := uint64(len(held.entries))
	var totalBytes uint64
	for _, e := range held.entries {
		totalBytes += e.size
	}
	var verdict, detail string
	switch {
	case !present:
		if len(held.retired) == 0 {
			verdict = "nothing-here"
			detail = "none of the paths is on this device"
		} else {
			verdict = "cleared"
			detail = fmt.Sprintf("moved aside, waiting to be deleted once the receiver is settled: lmice handover purge %s --device %s", held.name, held.device)
		}
	case missing == 0 && sentOnly == 0 && len(commitsMissing) == 0 && len(held.receipts.ids) > 0:
		verdict = "ready-to-clear"
		detail = fmt.Sprintf("the receiver has every file and commit here; clear %smoves the paths aside: lmice handover clear %s --device %s", clearFirst(), held.name, held.device)
	default:
		verdict = "not-received"
		var parts []string
		if missing > 0 {
			parts = append(parts, fmt.Sprintf("%d file(s) (%s) not packed yet: lmice handover pack %s", missing, handoverHuman(missingBytes), held.name))
		}
		if sentOnly > 0 {
			parts = append(parts, fmt.Sprintf("%d packed but not confirmed: bring the receiver's receipt (lmice handover receipt %s FILE)", sentOnly, held.name))
		}
		if len(commitsMissing) > 0 {
			parts = append(parts, fmt.Sprintf("%d commit(s) on no remote and in no receipt", len(commitsMissing)))
		}
		if len(held.receipts.ids) == 0 && len(parts) == 0 {
			parts = append(parts, fmt.Sprintf("no receipt from the receiver yet: lmice handover receipt %s FILE", held.name))
		}
		detail = strings.Join(parts, "; ")
	}
	state := HandoverDeviceState{
		SchemaVersion:  handoverDeviceSchema,
		Device:         held.device,
		Name:           held.name,
		Verdict:        verdict,
		Detail:         detail,
		Paths:          held.paths,
		Files:          files,
		Bytes:          totalBytes,
		Received:       received,
		Sent:           sentOnly,
		Missing:        missing,
		MissingBytes:   missingBytes,
		MissingSample:  missingSample,
		Repositories:   repositories,
		CommitsMissing: commitsMissing,
		Packs:          held.packs,
		Receipts:       slices.Clone(held.receipts.ids),
		Retired:        held.retired,
		Extras:         []HandoverExtra{},
		JunkSample:     []string{},
		Biggest:        []HandoverFolder{},
		Settings:       []HandoverMention{},
		Found:          []HandoverFound{},
	}
	state.normalize()
	return state
}

func handoverHuman(b uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	val := float64(b)
	unit := 0
	for val >= 1024.0 && unit < len(units)-1 {
		val /= 1024.0
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", b)
	}
	return fmt.Sprintf("%.1f %s", val, units[unit])
}

func handoverStamp() string {
	return handoverNow().Format("20060102-150405")
}

func handoverToday() string {
	return handoverNow().Format("2006-01-02")
}

func handoverWhen() string {
	return handoverNow().Format("2006-01-02 15:04 MST")
}

// ---------------------------------------------------------------- local actions

func handoverFolder(home, to, name string) (string, error) {
	if to == "" {
		return filepath.Join(home, "handover", name), nil
	}
	if rest, ok := strings.CutPrefix(to, "~/"); ok {
		return filepath.Join(home, filepath.FromSlash(rest)), nil
	}
	if strings.HasPrefix(to, "/") {
		return to, nil
	}
	return "", fmt.Errorf("--to is an absolute folder or ~/FOLDER (got %s)", to)
}

func handoverPackHere(name string, rels, extra []string, to string) (HandoverDeviceState, error) {
	home, err := handoverHome()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	statePath, err := handoverStateDir(name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	sc, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	sent := handoverLoadSent(statePath)
	var chosen []handoverEntry
	for _, e := range sc.entries {
		if !e.unreadable && handoverToPack(e, sent, sc.receipts.files) {
			chosen = append(chosen, e)
		}
	}
	if len(chosen) == 0 {
		sc.state.Result = "nothing to pack: the receiver has, or was sent, every file here"
		return sc.state, nil
	}
	base, err := handoverFolder(home, to, name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	if to != "" {
		if info, serr := os.Stat(base); serr != nil || !info.IsDir() {
			return HandoverDeviceState{}, fmt.Errorf("not packed: no folder %s on this device; make it first or give one that exists", base)
		}
	}
	var needed uint64
	for _, e := range chosen {
		needed += e.size
	}
	existing := base
	for {
		if _, serr := os.Stat(existing); serr == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			break
		}
		existing = parent
	}
	if _, freeKiB, ferr := diskFreeOf(existing); ferr == nil {
		free := freeKiB * 1024
		const margin = uint64(1 << 30)
		if needed+margin > free {
			return HandoverDeviceState{}, fmt.Errorf(
				"not packed: %s to pack, %s free at %s (1 GB is kept free); give a folder with room, such as a USB stick: lmice handover pack %s --to /media/STICK",
				handoverHuman(needed), handoverHuman(free), base, name,
			)
		}
	}
	id := fmt.Sprintf("%s-%s-%s", name, handoverDeviceName(), handoverStamp())
	dir := filepath.Join(base, id)
	if err := handoverPrivateDir(dir); err != nil {
		return HandoverDeviceState{}, err
	}
	listPath := filepath.Join(dir, ".files")
	var names bytes.Buffer
	for _, e := range chosen {
		names.WriteString(e.rel)
		names.WriteByte(0)
	}
	if err := handoverWritePrivate(listPath, names.Bytes()); err != nil {
		return HandoverDeviceState{}, err
	}
	tarPath := filepath.Join(dir, "files.tar")
	r := handoverRunLocal("tar", []string{"-c", "-f", tarPath, "-C", home, "--no-recursion", "--null", "-T", listPath}, "", 1<<20, handoverPackTimeout)
	_ = os.Remove(listPath)
	if r.Err != nil && !r.Started {
		return HandoverDeviceState{}, fmt.Errorf("run tar: %w", r.Err)
	}
	if r.Code != 0 || r.TimedOut {
		return HandoverDeviceState{}, fmt.Errorf("tar failed: %s", strings.TrimSpace(r.Stderr))
	}
	if err := os.Chmod(tarPath, 0o600); err != nil {
		return HandoverDeviceState{}, err
	}
	changed := 0
	var sums strings.Builder
	var packed []handoverEntry
	for _, e := range chosen {
		info, lerr := os.Lstat(filepath.Join(home, filepath.FromSlash(e.rel)))
		same := lerr == nil && handoverMtime(info) == e.mtime && (e.link || uint64(info.Size()) == e.size)
		if !same {
			changed++
			continue
		}
		if !e.link {
			fmt.Fprintf(&sums, "%s  %s\n", e.sha, e.rel)
		}
		packed = append(packed, e)
	}
	if err := handoverWritePrivate(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String())); err != nil {
		return HandoverDeviceState{}, err
	}
	var packedBytes uint64
	for _, e := range packed {
		packedBytes += e.size
	}
	clashes := handoverCaseClashes(packed)
	readmeText := handoverReadme(name, id, len(packed), packedBytes, rels)
	if len(clashes) > 0 {
		readmeText += handoverCaseNote(clashes)
	}
	if err := handoverWritePrivate(filepath.Join(dir, "README.txt"), []byte(readmeText)); err != nil {
		return HandoverDeviceState{}, err
	}
	sentFile, err := os.OpenFile(filepath.Join(statePath, "sent.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	for _, e := range packed {
		if _, err := fmt.Fprintln(sentFile, handoverEntryPair(e)); err != nil {
			sentFile.Close()
			return HandoverDeviceState{}, err
		}
	}
	if err := sentFile.Close(); err != nil {
		return HandoverDeviceState{}, err
	}
	packsFile, err := os.OpenFile(filepath.Join(statePath, "packs.tsv"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	_, werr := fmt.Fprintf(packsFile, "%s\t%s\t%d\t%d\t%s\n", id, handoverStamp(), len(packed), packedBytes, dir)
	cerr := packsFile.Close()
	if werr != nil {
		return HandoverDeviceState{}, werr
	}
	if cerr != nil {
		return HandoverDeviceState{}, cerr
	}
	after, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	state := after.state
	changedNote := ""
	if changed > 0 {
		changedNote = fmt.Sprintf("; %d changed while packing and are left for the next pack", changed)
	}
	state.Result = fmt.Sprintf("packed %d file(s) (%s) into %s%s", len(packed), handoverHuman(packedBytes), dir, changedNote)
	if len(clashes) > 0 {
		state.Result += fmt.Sprintf("; %d file(s) share a name with another but for upper and lower case: a Windows or macOS receiver keeps one of each (README.txt names them; skip their folder, or unpack on Linux)", len(clashes))
	}
	return state, nil
}

func handoverCaseClashes(entries []handoverEntry) []string {
	byFolded := map[string][]string{}
	for _, e := range entries {
		k := strings.ToLower(e.rel)
		byFolded[k] = append(byFolded[k], e.rel)
	}
	var clashes []string
	for _, rels := range byFolded {
		if len(rels) > 1 {
			clashes = append(clashes, rels...)
		}
	}
	sort.Strings(clashes)
	return clashes
}

func handoverCaseNote(clashes []string) string {
	limit := min(len(clashes), 20)
	shown := strings.Join(clashes[:limit], "\n  ")
	more := ""
	if len(clashes) > 20 {
		more = fmt.Sprintf("\n  and %d more", len(clashes)-20)
	}
	return fmt.Sprintf(
		"\nOn Windows and macOS: %d file(s) here share a name with another but for\nupper and lower case. Such a disk keeps one of each, so the check says\nFAILED for the other. Unpack these on Linux or WSL, or rename one of each first:\n  %s%s\n",
		len(clashes), shown, more,
	)
}

func handoverReadme(name, id string, files int, bytesCount uint64, rels []string) string {
	shownPaths := make([]string, len(rels))
	for i, r := range rels {
		shownPaths[i] = "~/" + r
	}
	return fmt.Sprintf(`Handover %s: package %s
%d file(s), %s, from these folders (paths are relative to the
sender's home folder): %s

This folder holds:
  files.tar    the files, with their folders, relative to the home folder
  SHA256SUMS   the SHA-256 of every file in files.tar
  README.txt   this text

Sent as one file (a tool that sends files, not folders): the sender packs
this folder beside itself, in the folder that holds it, with
     tar -cf %s.tar %s
and you unpack that first with tar -xf %s.tar. That file holds this
folder and nothing else, so it needs no receipt of its own; the sender's
purge deletes it with this folder.

1. Unpack inside this folder, so nothing you already have is overwritten:
     Linux, macOS, WSL, Windows PowerShell:  tar -xf files.tar
   The files appear here with the sender's folders (Documents/...).

2. Check they arrived intact, in this folder:
     Linux, WSL:  sha256sum -c SHA256SUMS
     macOS:       shasum -a 256 -c SHA256SUMS
     PowerShell:  Get-Content SHA256SUMS | ForEach-Object { $h, $p = $_ -split '  ', 2;
                    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash -ne $h) { "FAILED $p" } }
   Every line must say OK (PowerShell: no FAILED line).
   Then move the files to where you keep them. Packages are deltas: apply
   every package of this handover, oldest first; a file you already have
   and changed since is yours to merge. Repositories travel whole, with
   their .git folder.

3. Answer with a receipt, so the sender can clear its copies. Over every
   folder that holds the handed-over data, however you organised it:
     Linux, WSL, macOS:
       find FOLDER -type f -not -path '*/.git/*' -exec sha256sum {} + > receipt.txt
       (macOS: shasum -a 256 instead of sha256sum)
       find FOLDER -name .git -prune -exec sh -c 'git -C "$1/.." rev-list --all' _ {} \; >> receipt.txt
     Windows PowerShell:
       Get-ChildItem FOLDER -Recurse -File | Where-Object FullName -notmatch '\\.git\\' |
         Get-FileHash -Algorithm SHA256 | ForEach-Object { $_.Hash } > receipt.txt
       Get-ChildItem FOLDER -Recurse -Directory -Force -Filter .git |
         ForEach-Object { git -C $_.Parent.FullName rev-list --all } >> receipt.txt
   Send receipt.txt back. It holds checksums and commit ids only, no file
   names or contents. The sender runs: lmice handover receipt %s receipt.txt

Files may be moved and renamed freely: the check matches content, not names.
A later package leaves out content you already confirmed, except empty files.
Only files whose content is in a receipt, and repositories whose every
commit is on a remote or in a receipt, count as received.
`, name, id, files, handoverHuman(bytesCount), strings.Join(shownPaths, ", "), id, id, id, name)
}

func handoverChecklistHere(name string, rels, extra []string, extras *HandoverExtras) (HandoverPart, error) {
	home, err := handoverHome()
	if err != nil {
		return HandoverPart{}, err
	}
	sc, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverPart{}, err
	}
	var unreadable uint64
	files := []HandoverListed{}
	for _, e := range sc.entries {
		if e.unreadable {
			unreadable++
			continue
		}
		if e.git || e.link || e.size == 0 {
			continue
		}
		status := "not-sent"
		if sc.receipts.files[e.sha] {
			status = "confirmed"
		} else if sc.sent[e.sha] {
			status = "sent"
		}
		files = append(files, HandoverListed{
			SHA:    e.sha,
			Size:   e.size,
			Status: status,
			Path:   "~/" + e.rel,
		})
	}
	repos := make([]HandoverRepository, 0, len(sc.repositories))
	for _, rel := range sc.repositories {
		repos = append(repos, handoverRepositoryInfo(home, rel, &sc.receipts))
	}
	fg, fgErrState, fgErrDetail := handoverLoadForge(home, extras)
	forgejo := make([]HandoverExtra, 0, len(extras.Forgejo))
	for _, repo := range extras.Forgejo {
		forgejo = append(forgejo, handoverLookForgejo(fg, fgErrState, fgErrDetail, repo, sc.receipts.commits))
	}
	return HandoverPart{
		SchemaVersion: handoverPartSchema,
		State:         sc.state,
		Files:         files,
		Repositories:  repos,
		Unreadable:    unreadable,
		Forgejo:       forgejo,
	}, nil
}

func handoverGitLine(home, repository string, args ...string) string {
	full := append([]string{"-C", filepath.Join(home, filepath.FromSlash(repository))}, args...)
	r := handoverRunLocal("git", full, "", 64*1024, time.Minute)
	if r.Code != 0 || r.TimedOut {
		return ""
	}
	return strings.TrimSpace(r.Stdout)
}

func handoverRepositoryInfo(home, rel string, receipts *handoverReceipts) HandoverRepository {
	branch := handoverGitLine(home, rel, "symbolic-ref", "--short", "-q", "HEAD")
	if branch == "" {
		branch = "(no branch)"
	}
	head := handoverGitLine(home, rel, "rev-parse", "-q", "--verify", "HEAD^{commit}")
	localOnly := []HandoverCommit{}
	errText := ""
	commits, err := handoverLocalOnlyCommits(home, rel)
	if err != nil {
		errText = err.Error()
	} else {
		for _, id := range commits {
			localOnly = append(localOnly, HandoverCommit{ID: id, Confirmed: receipts.commits[id]})
		}
	}
	return HandoverRepository{
		Path:          "~/" + rel,
		Branch:        branch,
		Head:          head,
		HeadConfirmed: receipts.commits[head],
		Remote:        handoverGitLine(home, rel, "remote") != "",
		LocalOnly:     localOnly,
		Error:         errText,
	}
}

type handoverUnitUsing struct {
	name   string
	system bool
	rel    string
}

func handoverUnitsUsing(home string, rels []string) []handoverUnitUsing {
	var found []handoverUnitUsing
	dirs := []struct {
		dir    string
		system bool
	}{
		{"/etc/systemd/system", true},
		{filepath.Join(home, ".config", "systemd", "user"), false},
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d.dir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".service") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(d.dir, name))
			if err != nil {
				continue
			}
			if rel, ok := handoverUnitUses(string(raw), home, rels); ok {
				found = append(found, handoverUnitUsing{name: name, system: d.system, rel: rel})
			}
		}
	}
	return found
}

func handoverUnitUses(text, home string, rels []string) (string, bool) {
	keys := []string{
		"WorkingDirectory=",
		"ExecStart=",
		"ExecStartPre=",
		"ExecStartPost=",
		"ExecStop=",
		"ExecReload=",
		"EnvironmentFile=",
	}
	home = strings.TrimRight(home, "/")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		value := ""
		matched := false
		for _, k := range keys {
			if v, ok := strings.CutPrefix(line, k); ok {
				value = v
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, rel := range rels {
			rel = strings.TrimRight(rel, "/")
			for _, prefix := range []string{home + "/" + rel, "%h/" + rel} {
				rest := value
				for {
					at := strings.Index(rest, prefix)
					if at < 0 {
						break
					}
					starts := true
					if at > 0 {
						r := rune(rest[at-1])
						starts = !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '/'
					}
					ends := true
					afterAt := at + len(prefix)
					if afterAt < len(rest) {
						c := rest[afterAt]
						ends = c == '/' || c == ' ' || c == '"' || c == '\'' || c == ';'
					}
					if starts && ends {
						return rel, true
					}
					rest = rest[afterAt:]
				}
			}
		}
	}
	return "", false
}

func handoverClearHere(name string, rels, extra []string) (HandoverDeviceState, error) {
	sc, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	if sc.state.Verdict != "ready-to-clear" {
		return HandoverDeviceState{}, fmt.Errorf("not cleared: %s on %s (%s)", sc.state.Verdict, sc.state.Device, sc.state.Detail)
	}
	home, err := handoverHome()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	var stopped []string
	for _, unit := range handoverUnitsUsing(home, rels) {
		var cmd *exec.Cmd
		if unit.system {
			cmd = exec.Command("sudo", "-n", "systemctl", "disable", "--now", unit.name)
		} else {
			cmd = exec.Command("systemctl", "--user", "disable", "--now", unit.name)
		}
		if err := cmd.Run(); err != nil {
			prefix, flag := "", "--user "
			if unit.system {
				prefix, flag = "sudo ", ""
			}
			return HandoverDeviceState{}, fmt.Errorf(
				"not cleared: %s runs from ~/%s and could not be stopped; stop it (%ssystemctl %sdisable --now %s), then clear again",
				unit.name, unit.rel, prefix, flag, unit.name,
			)
		}
		stopped = append(stopped, unit.name)
	}
	retiredBase, err := handoverRetiredDir()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	target := filepath.Join(retiredBase, fmt.Sprintf("handover-%s-%s", name, handoverStamp()))
	var moved []string
	for _, rel := range rels {
		from := filepath.Join(home, filepath.FromSlash(rel))
		if _, err := os.Lstat(from); err != nil {
			continue
		}
		to := filepath.Join(target, filepath.FromSlash(rel))
		if err := handoverPrivateDir(filepath.Dir(to)); err != nil {
			return HandoverDeviceState{}, err
		}
		if err := os.Rename(from, to); err != nil {
			return HandoverDeviceState{}, fmt.Errorf("move ~/%s to %s (it must be on the same disk; nothing after it was moved): %w", rel, to, err)
		}
		moved = append(moved, "~/"+rel)
	}
	settings, err := handoverDropMentions(rels, nil)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	after, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	state := after.state
	stopNote := ""
	if len(stopped) > 0 {
		stopNote = fmt.Sprintf("stopped and disabled %s; ", strings.Join(stopped, ", "))
	}
	state.Result = fmt.Sprintf("%smoved %s aside to %s; delete them with lmice handover purge %s once the receiver is settled%s",
		stopNote, strings.Join(moved, ", "), target, name, handoverSettingsSaid(settings))
	state.Settings = settings
	return state, nil
}

func handoverHerePaths(paths []string) ([]string, error) {
	rels := make([]string, 0, len(paths))
	for _, p := range paths {
		rel, err := handoverRelative(p)
		if err != nil {
			return nil, err
		}
		rels = append(rels, rel)
	}
	if len(rels) == 0 {
		return nil, errors.New("give the handover's paths with --path ~/FOLDER")
	}
	return rels, nil
}

func handoverHere(action, name string, paths, skip []string, to string, extras *HandoverExtras) (HandoverDeviceState, error) {
	if err := handoverCheckName(name); err != nil {
		return HandoverDeviceState{}, err
	}
	if err := handoverCheckExtras(extras); err != nil {
		return HandoverDeviceState{}, err
	}
	rels, err := handoverHerePaths(paths)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	switch action {
	case "status":
		home, err := handoverHome()
		if err != nil {
			return HandoverDeviceState{}, err
		}
		sc, err := handoverScanLocal(name, rels, skip)
		if err != nil {
			return HandoverDeviceState{}, err
		}
		state := sc.state
		state.Extras = handoverLook(home, extras, sc.receipts.commits)
		if m, merr := handoverMentions(rels, extras.Forgejo); merr == nil {
			state.Settings = m
		}
		if state.Verdict == "nothing-here" {
			for _, ex := range state.Extras {
				if ex.State == "present" {
					state.Detail = fmt.Sprintf("none of the paths is on this device; purge still deletes the extras here: lmice handover purge %s --device %s", name, state.Device)
					break
				}
			}
		}
		return state, nil
	case "pack":
		return handoverPackHere(name, rels, skip, to)
	case "clear":
		return handoverClearHere(name, rels, skip)
	case "purge":
		return handoverPurgeHere(name, rels, skip, extras)
	default:
		return HandoverDeviceState{}, fmt.Errorf("unknown handover action %q", action)
	}
}

func handoverHereChecklist(name string, paths, skip []string, extras *HandoverExtras) (HandoverPart, error) {
	if err := handoverCheckName(name); err != nil {
		return HandoverPart{}, err
	}
	if err := handoverCheckExtras(extras); err != nil {
		return HandoverPart{}, err
	}
	rels, err := handoverHerePaths(paths)
	if err != nil {
		return HandoverPart{}, err
	}
	return handoverChecklistHere(name, rels, skip, extras)
}

// ---------------------------------------------------------------- fleet & remote transport

func handoverWords(action string, def *HandoverDefinition, to string) []string {
	words := []string{"handover", "here", action, def.Name}
	for _, p := range def.Paths {
		words = append(words, "--path", p)
	}
	for _, s := range def.Skip {
		words = append(words, "--skip", s)
	}
	if action == "status" || action == "purge" || action == "checklist" {
		extras := &def.Purge
		pairs := []struct {
			flag   string
			values []string
		}{
			{"--folder", extras.Folders},
			{"--container", extras.Containers},
			{"--volume", extras.Volumes},
			{"--forgejo", extras.Forgejo},
		}
		for _, p := range pairs {
			if action == "checklist" && p.flag != "--forgejo" {
				continue
			}
			for _, v := range p.values {
				words = append(words, p.flag, v)
			}
		}
		if len(extras.Forgejo) > 0 {
			words = append(words, "--forgejo-token-file", extras.ForgejoTokenFile)
		}
	}
	if to != "" {
		words = append(words, "--to", to)
	}
	words = append(words, "--format", "json")
	if action == "pack" || action == "clear" || action == "purge" {
		words = append(words, "--yes")
	}
	return words
}

func handoverFailed(device, name, verdict, detail string) HandoverDeviceState {
	state := HandoverDeviceState{
		SchemaVersion:  handoverDeviceSchema,
		Device:         device,
		Name:           name,
		Verdict:        verdict,
		Detail:         detail,
		Paths:          []HandoverPathState{},
		MissingSample:  []string{},
		CommitsMissing: []string{},
		Packs:          []HandoverPack{},
		Receipts:       []string{},
		Retired:        []string{},
		Extras:         []HandoverExtra{},
		JunkSample:     []string{},
		Biggest:        []HandoverFolder{},
		Settings:       []HandoverMention{},
		Found:          []HandoverFound{},
	}
	return state
}

func handoverMachine(config, device string) (Machine, string, error) {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return Machine{}, "", err
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return Machine{}, this, err
	}
	return m, this, nil
}

func handoverIsWindowsDevice(config, device string) bool {
	m, _, err := handoverMachine(config, device)
	return err == nil && m.Windows
}

// handoverExecBounded runs a command on device over the fleet's SSH with a
// caller-specified stdout limit (large for checklists and plain listings).
func handoverExecBounded(config, device string, argv []string, stdoutLimit int, timeout time.Duration) (ran, error) {
	m, this, err := handoverMachine(config, device)
	if err != nil {
		return ran{}, err
	}
	if m.Refused != "" {
		return ran{}, errors.New(m.Refused)
	}
	if why := runOnAway(m, this); why != "" {
		return ran{}, errors.New(why)
	}
	if m.ID != this && len(m.SSH) == 0 {
		return ran{}, errors.New("lmice fleet list gives no SSH command")
	}
	runOne := func() ran {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var cmd *exec.Cmd
		if m.ID == this {
			cmd = exec.CommandContext(ctx, argv[0], argv[1:]...)
		} else {
			quoted := make([]string, len(argv))
			for i, a := range argv {
				quoted[i] = shellQuote(a)
			}
			cmd = exec.CommandContext(ctx, m.SSH[0], append(append([]string{}, m.SSH[1:]...), strings.Join(quoted, " "))...)
		}
		cmd.WaitDelay = 2 * time.Second
		var stdout, stderr limitedBuffer
		stdout.limit = stdoutLimit
		stderr.limit = 1 << 20
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		var rerr error
		if m.ID == this {
			rerr = cmd.Run()
		} else {
			rerr = runSSHClient(cmd)
		}
		r := ran{
			Stdout:    stdout.String(),
			Stderr:    stderr.String(),
			Started:   cmd.Process != nil,
			Code:      -1,
			Err:       rerr,
			TimedOut:  ctx.Err() == context.DeadlineExceeded,
			Truncated: stdout.cut || stderr.cut,
		}
		if cmd.ProcessState != nil {
			r.Code = cmd.ProcessState.ExitCode()
		}
		return r
	}
	r := runOne()
	if m.ID != this && sshNeverConnected(r) {
		time.Sleep(sshRetryWait)
		r = runOne()
	}
	if r.TimedOut {
		return r, fmt.Errorf("%s: no answer within %s", device, timeout)
	}
	if !r.Started && r.Err != nil {
		return r, r.Err
	}
	return r, nil
}

// handoverPushFile copies a local file to a home-relative path on device using scp.
func handoverPushFile(config, device, localPath, remoteRel string) error {
	inv, err := readFleetInventory(config)
	if err != nil {
		return err
	}
	m, err := findMachine(inv.machinesSlice(), device)
	if err != nil {
		return err
	}
	if m.Refused != "" {
		return errors.New(m.Refused)
	}
	if why := runOnAway(m, inv.ThisDevice); why != "" {
		return errors.New(why)
	}
	var argv []string
	var target string
	if m.Kind == "server" {
		opts, err := filesServerSCPArgs(inv.AliasSSH, false)
		if err != nil {
			return err
		}
		argv = append([]string{scpBinary()}, opts...)
		target = device
	} else {
		dev, ok := deviceOfID(inv.Devices, device)
		if !ok {
			return fmt.Errorf("device %s not found in fleet inventory", device)
		}
		if err := requireFleetKey(inv.KeyPath); err != nil {
			return err
		}
		argv = append([]string(nil), fleetSSHForms(inv.KeyPath, dev)["scp"]...)
		target = dev.Target
	}
	argv = append(argv, "--", localPath, target+":"+remoteRel)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s: %s", device, msg)
	}
	return nil
}

func handoverRemoteLmiceScript(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return `l=
for p in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$p" ] && [ -x "$p" ]; then l=$p; break; fi
done
[ -n "$l" ] || { echo 'lmice is not installed on this device' >&2; exit 127; }
exec "$l" ` + strings.Join(quoted, " ")
}

func handoverOnRemote(config, device, action string, def *HandoverDefinition, to string, limit int) (string, string, *HandoverDeviceState) {
	name := def.Name
	if handoverIsWindowsDevice(config, device) {
		st := handoverFailed(device, name, "not for Windows", "handover runs on Linux and macOS devices")
		return "", "", &st
	}
	timeout := handoverStatusTimeout
	if action == "pack" {
		timeout = handoverPackTimeout
	}
	script := handoverRemoteLmiceScript(handoverWords(action, def, to))
	r, err := handoverExecBounded(config, device, []string{"sh", "-c", script}, limit, timeout)
	if err != nil {
		st := handoverFailed(device, name, "offline", err.Error())
		return "", "", &st
	}
	if r.Code == 255 {
		st := handoverFailed(device, name, "offline", strings.TrimSpace(r.Stderr))
		return "", "", &st
	}
	return r.Stdout, r.Stderr, nil
}

func handoverUnanswered(device, name, stdout, stderr string) HandoverDeviceState {
	var parsed struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	line := ""
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &parsed); err == nil && parsed.Error != nil && parsed.Error.Message != "" {
		line = parsed.Error.Message
	}
	if line == "" {
		for _, src := range []string{stdout, stderr} {
			lines := strings.Split(src, "\n")
			for i := len(lines) - 1; i >= 0; i-- {
				t := strings.TrimSpace(lines[i])
				if t != "" {
					line = t
					break
				}
			}
			if line != "" {
				break
			}
		}
		if line == "" {
			line = "no answer"
		}
	}
	runes := []rune(line)
	if len(runes) > 400 {
		line = string(runes[:400])
	}
	said := func(needle string) bool {
		return strings.Contains(stdout, needle) || strings.Contains(stderr, needle)
	}
	if said("unrecognized subcommand") ||
		said("lmice is not installed") ||
		said("unknown handover action") ||
		said("unexpected argument") {
		return handoverFailed(device, name, "endpoint-outdated", fmt.Sprintf("install a current lmice on %s (lmice tools roll lmice): %s", device, line))
	}
	return handoverFailed(device, name, "error", line)
}

func handoverOnDevice(config, device, action string, def *HandoverDefinition, to string) HandoverDeviceState {
	name := def.Name
	if device == handoverDeviceName() {
		st, err := handoverHere(action, name, def.Paths, def.Skip, to, &def.Purge)
		if err != nil {
			return handoverFailed(device, name, "error", err.Error())
		}
		return st
	}
	stdout, stderr, failedState := handoverOnRemote(config, device, action, def, to, handoverRemoteOutput)
	if failedState != nil {
		return *failedState
	}
	var state HandoverDeviceState
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &state); err == nil && state.SchemaVersion == handoverDeviceSchema {
		state.Device = device
		state.normalize()
		return state
	}
	if handoverWithoutHandover(stdout, stderr) {
		return handoverPlainAct(config, device, action, def, to)
	}
	if action == "status" {
		return handoverPlainLook(config, device, def, stdout, stderr)
	}
	return handoverUnanswered(device, name, stdout, stderr)
}

func handoverPlainScript(paths []string) string {
	var b strings.Builder
	b.WriteString("cd \"$HOME\" || exit 1\n")
	for i, p := range paths {
		rel := strings.TrimPrefix(p, "~/")
		fmt.Fprintf(&b, "p=%s\nif [ -e \"$p\" ]; then printf '%d\\t1\\t%%s\\t%%s\\n' \"$(find \"$p\" -type f 2>/dev/null | wc -l | tr -d ' ')\" \"$(du -sk \"$p\" 2>/dev/null | cut -f1)\"; else printf '%d\\t0\\t0\\t0\\n'; fi\n",
			shellQuote(rel), i, i)
	}
	return b.String()
}

func handoverPlainPaths(paths []string, said string) []HandoverPathState {
	var out []HandoverPathState
	for _, line := range strings.Split(said, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) != 4 {
			continue
		}
		idx, err := strconv.Atoi(fields[0])
		if err != nil || idx < 0 || idx >= len(paths) {
			continue
		}
		files, _ := strconv.ParseUint(fields[2], 10, 64)
		kib, _ := strconv.ParseUint(fields[3], 10, 64)
		out = append(out, HandoverPathState{
			Path:   paths[idx],
			Exists: fields[1] == "1",
			Files:  files,
			Bytes:  kib * 1024,
		})
	}
	return out
}

func handoverPlainLook(config, device string, def *HandoverDefinition, stdout, stderr string) HandoverDeviceState {
	name := def.Name
	said := handoverUnanswered(device, name, stdout, stderr)
	r, err := handoverExecBounded(config, device, []string{"sh", "-c", handoverPlainScript(def.Paths)}, handoverRemoteOutput, handoverStatusTimeout)
	if err != nil || r.Code != 0 {
		return said
	}
	paths := handoverPlainPaths(def.Paths, r.Stdout)
	if len(paths) != len(def.Paths) {
		return said
	}
	why, _, _ := strings.Cut(said.Detail, " (")
	if rs := []rune(why); len(rs) > 120 {
		why = string(rs[:120])
	}
	var held []HandoverPathState
	var totalBytes, totalFiles uint64
	for _, p := range paths {
		if p.Exists {
			held = append(held, p)
			totalBytes += p.Bytes
			totalFiles += p.Files
		}
	}
	var state HandoverDeviceState
	if len(held) == 0 {
		state = handoverFailed(device, name, "nothing-here", fmt.Sprintf("none of the paths is on this device (a plain look: %s)", why))
	} else {
		shown := make([]string, len(held))
		for i, p := range held {
			shown[i] = fmt.Sprintf("%s (%s)", p.Path, handoverHuman(p.Bytes))
		}
		state = handoverFailed(device, name, "not-received", fmt.Sprintf(
			"a plain look (%s): %d of %d paths here, %d file(s), about %s: %s; checksums, pack and clear need the whole lmice there",
			why, len(held), len(paths), totalFiles, handoverHuman(totalBytes), strings.Join(shown, ", "),
		))
	}
	state.Bytes = totalBytes
	state.Paths = paths
	return state
}

func handoverPartOnDevice(config, device string, def *HandoverDefinition) (*HandoverPart, *HandoverDeviceState) {
	name := def.Name
	if device == handoverDeviceName() {
		part, err := handoverHereChecklist(name, def.Paths, def.Skip, &def.Purge)
		if err != nil {
			st := handoverFailed(device, name, "error", err.Error())
			return nil, &st
		}
		return &part, nil
	}
	stdout, stderr, failedState := handoverOnRemote(config, device, "checklist", def, "", handoverPartOutput)
	if failedState != nil {
		return nil, failedState
	}
	var part HandoverPart
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &part); err == nil && part.SchemaVersion == handoverPartSchema {
		part.State.Device = device
		part.State.normalize()
		if part.Files == nil {
			part.Files = []HandoverListed{}
		}
		if part.Repositories == nil {
			part.Repositories = []HandoverRepository{}
		}
		if part.Forgejo == nil {
			part.Forgejo = []HandoverExtra{}
		}
		return &part, nil
	}
	if handoverWithoutHandover(stdout, stderr) {
		return handoverPlainPart(config, device, def)
	}
	st := handoverUnanswered(device, name, stdout, stderr)
	return nil, &st
}

func handoverShareReceipts(config, device, name string, has []string) (int, error) {
	stateDir, err := handoverStateDir(name)
	if err != nil {
		return 0, err
	}
	dir := filepath.Join(stateDir, "receipts")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil
	}
	sent := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		id := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		if id == "" || slices.Contains(has, id) {
			continue
		}
		remote := fmt.Sprintf(".local/state/linuxmice/handover/%s/receipts", name)
		mkdirCmd := fmt.Sprintf("mkdir -p \"$HOME/%s\" && chmod 700 \"$HOME/.local/state/linuxmice/handover/%s\" \"$HOME/%s\"", remote, name, remote)
		r, err := handoverExecBounded(config, device, []string{"sh", "-c", mkdirCmd}, 4096, time.Minute)
		if err != nil {
			return sent, err
		}
		if r.Code != 0 {
			return sent, fmt.Errorf("%s: %s", device, strings.TrimSpace(r.Stderr))
		}
		if err := handoverPushFile(config, device, filepath.Join(dir, e.Name()), fmt.Sprintf("%s/%s.txt", remote, id)); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func handoverWithFind(config, device string, def *HandoverDefinition, state HandoverDeviceState) HandoverDeviceState {
	switch state.Verdict {
	case "offline", "not for Windows", "endpoint-outdated", "error":
		return state
	}
	handoverFindApply(&state, handoverFindSearch(config, device, def))
	return state
}

func handoverReportFor(config string, def *HandoverDefinition, devices []string) HandoverItemReport {
	chosen := slices.Clone(def.Devices)
	if len(devices) > 0 {
		chosen = nil
		for _, d := range def.Devices {
			if slices.Contains(devices, d) {
				chosen = append(chosen, d)
			}
		}
	}
	hereName := handoverDeviceName()
	states := make([]HandoverDeviceState, len(chosen))
	var wg sync.WaitGroup
	for i, device := range chosen {
		wg.Add(1)
		go func(idx int, dev string) {
			defer wg.Done()
			state := handoverOnDevice(config, dev, "status", def, "")
			if dev != hereName && state.SchemaVersion == handoverDeviceSchema && state.Verdict != "offline" {
				if sent, err := handoverShareReceipts(config, dev, def.Name, state.Receipts); err == nil && sent > 0 {
					state = handoverOnDevice(config, dev, "status", def, "")
				}
			}
			state = handoverWithFind(config, dev, def, state)
			if def.Purge.hasSystem() && state.Verdict != "offline" && state.Verdict != "not for Windows" {
				state.Extras = append(state.Extras, handoverLookSystemExtras(config, dev, &def.Purge)...)
			}
			state.normalize()
			states[idx] = state
		}(i, device)
	}
	wg.Wait()
	return HandoverItemReport{
		Name:    def.Name,
		To:      def.To,
		Paths:   slices.Clone(def.Paths),
		After:   slices.Clone(def.After),
		Purge:   def.Purge.normalized(),
		Markers: slices.Clone(def.Markers),
		Keep:    slices.Clone(def.Keep),
		Devices: states,
	}
}

func handoverStatus(config, name string, devices []string) (HandoverReport, error) {
	path, defs, err := handoverLoadDefinitions()
	if err != nil {
		return HandoverReport{}, err
	}
	if name != "" {
		if err := handoverCheckName(name); err != nil {
			return HandoverReport{}, err
		}
		found := false
		for _, d := range defs {
			if d.Name == name {
				found = true
				break
			}
		}
		if !found {
			return HandoverReport{}, fmt.Errorf("no handover %q in %s; declare it there:\n%s", name, path, handoverExample)
		}
	}
	items := []HandoverItemReport{}
	for i := range defs {
		if name == "" || defs[i].Name == name {
			items = append(items, handoverReportFor(config, &defs[i], devices))
		}
	}
	return HandoverReport{
		SchemaVersion: handoverSchema,
		Settings:      path,
		Handovers:     items,
	}, nil
}

func handoverAct(config, action, name, device, to string) (HandoverDeviceState, error) {
	return handoverActWith(config, action, name, device, to, "")
}

func handoverPurge(config, name, device, sudo string) (HandoverDeviceState, error) {
	return handoverActWith(config, "purge", name, device, "", sudo)
}

func handoverActWith(config, action, name, device, to, sudo string) (HandoverDeviceState, error) {
	def, err := handoverDefinition(name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	if device == "" {
		device = handoverDeviceName()
	}
	if !slices.Contains(def.Devices, device) {
		return HandoverDeviceState{}, fmt.Errorf("%s is not one of handover %s's devices (%s)", device, name, strings.Join(def.Devices, ", "))
	}
	var before *HandoverDeviceState
	if device != handoverDeviceName() {
		st := handoverOnDevice(config, device, "status", &def, "")
		if st.SchemaVersion == handoverDeviceSchema && st.Verdict != "offline" {
			if _, err := handoverShareReceipts(config, device, name, st.Receipts); err != nil {
				return HandoverDeviceState{}, err
			}
		}
		before = &st
	}
	answered := func(st HandoverDeviceState) (HandoverDeviceState, error) {
		switch st.Verdict {
		case "error":
			return HandoverDeviceState{}, errors.New(st.Detail)
		case "offline", "endpoint-outdated", "not for Windows":
			return HandoverDeviceState{}, fmt.Errorf("%s on %s: %s (%s)", action, device, st.Verdict, st.Detail)
		default:
			return st, nil
		}
	}
	system := def.Purge.hasSystem()
	var doneFirst []HandoverExtra
	if action == "purge" && system {
		var st HandoverDeviceState
		if before != nil {
			st, err = answered(*before)
		} else {
			st, err = answered(handoverOnDevice(config, device, "status", &def, ""))
		}
		if err != nil {
			return HandoverDeviceState{}, err
		}
		for _, p := range st.Paths {
			if p.Exists {
				return HandoverDeviceState{}, fmt.Errorf("not purged: the paths are still on %s; clear them first (lmice handover clear %s --device %s)", device, name, device)
			}
		}
		found := handoverLookSystemExtras(config, device, &def.Purge)
		refused := 0
		for _, ex := range st.Extras {
			if ex.State == "refused" {
				refused++
			}
		}
		var unchecked []string
		for _, ex := range found {
			switch ex.State {
			case "refused":
				refused++
			case "unknown":
				unchecked = append(unchecked, fmt.Sprintf("%s %s: %s", ex.Kind, ex.Name, ex.Detail))
			}
		}
		if refused > 0 || len(unchecked) > 0 {
			st.Extras = append(st.Extras, found...)
			uncheckedNote := ""
			if len(unchecked) > 0 {
				uncheckedNote = fmt.Sprintf(", %d could not be checked", len(unchecked))
			}
			st.Result = fmt.Sprintf("not purged, nothing was deleted: %d extra(s) refused%s, each says why", refused, uncheckedNote)
			if refused == 0 {
				return HandoverDeviceState{}, fmt.Errorf("%s: %s", st.Result, strings.Join(unchecked, "; "))
			}
			return st, nil
		}
		anyPresent := false
		for _, ex := range found {
			if ex.State == "present" {
				anyPresent = true
				break
			}
		}
		if anyPresent {
			doneFirst, err = handoverSystemDeleteExtras(config, sudo, device, &def.Purge, found)
			if err != nil {
				return HandoverDeviceState{}, fmt.Errorf("not purged, nothing was deleted: the system extras on %s could not be deleted: %w", device, err)
			}
		} else {
			doneFirst = found
		}
		for _, ex := range doneFirst {
			if strings.HasPrefix(ex.Result, "failed") {
				st.Extras = append(st.Extras, doneFirst...)
				st.Result = "not purged: system extra(s) could not be deleted (each says why); the rest waits for the next purge"
				return st, nil
			}
		}
	}
	state, err := answered(handoverOnDevice(config, device, action, &def, to))
	if err != nil {
		return HandoverDeviceState{}, err
	}
	if action == "status" && system {
		state.Extras = append(state.Extras, handoverLookSystemExtras(config, device, &def.Purge)...)
	}
	if len(doneFirst) > 0 {
		var deleted []string
		for _, ex := range doneFirst {
			if ex.Result == "deleted" {
				deleted = append(deleted, ex.Kind+" "+ex.Name)
			}
		}
		if len(deleted) > 0 {
			state.Result = fmt.Sprintf("deleted %s; %s", strings.Join(deleted, ", "), state.Result)
		}
		state.Extras = append(doneFirst, state.Extras...)
	}
	state.normalize()
	return state, nil
}

// ---------------------------------------------------------------- checklist

type handoverPartResult struct {
	part   *HandoverPart
	failed *HandoverDeviceState
}

func handoverChecklist(config, name, to string) (HandoverChecklistReport, error) {
	def, err := handoverDefinition(name)
	if err != nil {
		return HandoverChecklistReport{}, err
	}
	hereName := handoverDeviceName()
	parts := make([]handoverPartResult, len(def.Devices))
	var wg sync.WaitGroup
	for i, device := range def.Devices {
		wg.Add(1)
		go func(idx int, dev string) {
			defer wg.Done()
			part, fail := handoverPartOnDevice(config, dev, &def)
			if part != nil && dev != hereName {
				if sent, serr := handoverShareReceipts(config, dev, def.Name, part.State.Receipts); serr == nil && sent > 0 {
					part, fail = handoverPartOnDevice(config, dev, &def)
				}
			}
			parts[idx] = handoverPartResult{part: part, failed: fail}
		}(i, device)
	}
	wg.Wait()
	allErr := true
	for _, p := range parts {
		if p.part != nil {
			allErr = false
			break
		}
	}
	if allErr {
		var why []string
		for _, p := range parts {
			if p.failed != nil {
				why = append(why, fmt.Sprintf("%s: %s (%s)", p.failed.Device, p.failed.Verdict, p.failed.Detail))
			}
		}
		return HandoverChecklistReport{}, fmt.Errorf("no device of handover %s could be listed: %s", name, strings.Join(why, "; "))
	}
	home, err := handoverHome()
	if err != nil {
		return HandoverChecklistReport{}, err
	}
	base, err := handoverFolder(home, to, name)
	if err != nil {
		return HandoverChecklistReport{}, err
	}
	if err := handoverPrivateDir(base); err != nil {
		return HandoverChecklistReport{}, err
	}
	at := handoverStamp()
	path := filepath.Join(base, fmt.Sprintf("checklist-%s-%s.txt", name, at))
	text := handoverChecklistText(&def, parts, hereName, handoverWhen())
	if err := handoverWritePrivate(path, []byte(text)); err != nil {
		return HandoverChecklistReport{}, err
	}
	devices := make([]HandoverChecklistDevice, 0, len(parts))
	for _, p := range parts {
		if p.part != nil {
			var localCommits uint64
			for _, repo := range p.part.Repositories {
				localCommits += uint64(len(repo.LocalOnly))
			}
			devices = append(devices, HandoverChecklistDevice{
				Device:            p.part.State.Device,
				Verdict:           p.part.State.Verdict,
				Detail:            p.part.State.Detail,
				Listed:            true,
				Files:             uint64(len(p.part.Files)),
				Repositories:      uint64(len(p.part.Repositories)),
				CommitsOnNoRemote: localCommits,
			})
		} else if p.failed != nil {
			devices = append(devices, HandoverChecklistDevice{
				Device:  p.failed.Device,
				Verdict: p.failed.Verdict,
				Detail:  p.failed.Detail,
				Listed:  false,
			})
		}
	}
	listedForgejo := handoverForgejoListed(&def, parts)
	forgejo := make([]HandoverExtra, 0, len(listedForgejo))
	for _, lf := range listedForgejo {
		forgejo = append(forgejo, lf.extra)
	}
	return HandoverChecklistReport{
		SchemaVersion: handoverChecklistSchema,
		Name:          name,
		File:          path,
		Bytes:         uint64(len(text)),
		Detail:        fmt.Sprintf("written to %s (%s); give it to the receiver, its top says how to check", path, handoverHuman(uint64(len(text)))),
		Devices:       devices,
		Forgejo:       forgejo,
	}, nil
}

type handoverListedForgejo struct {
	device string
	extra  HandoverExtra
}

func handoverForgejoListed(def *HandoverDefinition, parts []handoverPartResult) []handoverListedForgejo {
	rank := func(ex HandoverExtra) int {
		if len(ex.Heads) > 0 || ex.State == "present" {
			return 0
		}
		switch ex.State {
		case "refused":
			return 1
		case "unknown":
			return 2
		case "gone":
			return 3
		default:
			return 4
		}
	}
	var out []handoverListedForgejo
	for _, repo := range def.Purge.Forgejo {
		bestRank := 999
		var best *handoverListedForgejo
		for _, p := range parts {
			if p.part == nil {
				continue
			}
			for _, ex := range p.part.Forgejo {
				if ex.Name != repo {
					continue
				}
				r := rank(ex)
				if r < bestRank {
					bestRank = r
					copyEx := ex
					best = &handoverListedForgejo{device: p.part.State.Device, extra: copyEx}
				}
			}
		}
		if best != nil {
			out = append(out, *best)
		}
	}
	return out
}

func handoverChecklistText(def *HandoverDefinition, parts []handoverPartResult, here, at string) string {
	var listed []*HandoverPart
	for _, p := range parts {
		if p.part != nil {
			listed = append(listed, p.part)
		}
	}
	forgejo := handoverForgejoListed(def, parts)
	var out []string
	// Header
	var files, repositories, local int
	var totalBytes uint64
	for _, p := range listed {
		files += len(p.Files)
		for _, f := range p.Files {
			totalBytes += f.Size
		}
		repositories += len(p.Repositories)
		for _, r := range p.Repositories {
			local += len(r.LocalOnly)
		}
	}
	var missing []string
	for _, p := range parts {
		if p.failed != nil {
			missing = append(missing, fmt.Sprintf("%s (%s)", p.failed.Device, p.failed.Verdict))
		}
	}
	heads := 0
	onForgejo := 0
	for _, f := range forgejo {
		heads += len(f.extra.Heads)
		if len(f.extra.Heads) > 0 || f.extra.State == "present" {
			onForgejo++
		}
	}
	toLabel := def.To
	if toLabel == "" {
		toLabel = "the receiver"
	}
	forgejoSummary := ""
	if onForgejo > 0 {
		plural := "ies"
		if onForgejo == 1 {
			plural = "y"
		}
		forgejoSummary = fmt.Sprintf(", %d repositor%s on the sender's Forgejo with %d branch and tag head(s)", onForgejo, plural, heads)
	}
	out = append(out,
		fmt.Sprintf("HANDOVER CHECKLIST: %s", def.Name),
		fmt.Sprintf("For: %s", toLabel),
		fmt.Sprintf("Written on %s at %s by: lmice handover checklist %s", here, at, def.Name),
		"",
		"Everything the sender's devices hold of this handover, so the receiver (a",
		"person or its AI agent) can check that it holds all of it: every file by the",
		"SHA-256 of its content (where you keep it and what you call it do not",
		"matter), every repository's HEAD, and every commit that is on no remote.",
		fmt.Sprintf("In total: %d file(s), %s, %d repositories, %d commit(s) on no remote%s.", files, handoverHuman(totalBytes), repositories, local, forgejoSummary),
	)
	if len(missing) > 0 {
		out = append(out, fmt.Sprintf("Not in this list, the sender could not reach them: %s.", strings.Join(missing, ", ")))
	}
	// Instructions
	out = append(out,
		"",
		"HOW TO CHECK (Linux and WSL; on macOS use shasum -a 256 for sha256sum)",
		"1. List what you hold, over every folder that holds the handed-over data.",
		"   These are the receipt's two commands; FOLDER... are those folders:",
		"     find FOLDER... -type f -not -path '*/.git/*' -exec sha256sum {} + | cut -d' ' -f1 > have.txt",
		"     find FOLDER... -name .git -prune -exec sh -c 'git -C \"$1/..\" rev-list --all' _ {} \\; >> have.txt",
		"   With the unpacked packages among the folders, the answer is whether",
		"   anything is lost; with only the folders you work in, whether everything",
		"   is in place.",
		"2. Print what you lack (CHECKLIST.txt is this file):",
		"     awk -F'\\t' 'FILENAME==ARGV[1]{have[tolower($1)];next} /^[FHCBT]\\t/ && !($2 in have)' have.txt CHECKLIST.txt",
		"   No output means you hold everything. Otherwise each line is one thing:",
		"     F  a file whose content is in none of the folders you listed",
		"     H  a repository's HEAD; git pull --ff-only in your copy fetches it",
		"        when the repository has a remote (see REPOSITORIES)",
		"     C  a commit that is on no remote: only the sender has it",
		"     B  a branch of a repository on the sender's Forgejo: your clones lack",
		"        the commit it points at (see FORGEJO REPOSITORIES)",
		"     T  a tag of one, by the commit it points at",
		"   The third column is what the sender knows of it:",
		"     confirmed    a receipt of yours held it, so it changed or left the",
		"                  folders you listed since",
		"     sent         a file in a package with no receipt yet: unpack that package",
		"     not-sent     a file in no package yet: the sender packs it",
		"     unconfirmed  a commit no receipt held yet",
		"3. have.txt is also your receipt. Send it back; the sender keeps it with:",
		fmt.Sprintf("     lmice handover receipt %s have.txt", def.Name),
		"   It holds checksums and commit ids only, no names or contents.",
		"",
	)
	// Devices
	out = append(out, "THE SENDER'S DEVICES")
	for _, p := range parts {
		if p.part != nil {
			st := &p.part.State
			out = append(out, fmt.Sprintf("  %s: %s, %d file(s) listed, %d repositories; of its files %d confirmed, %d sent, %d neither",
				st.Device, st.Verdict, len(p.part.Files), len(p.part.Repositories), st.Received, st.Sent, st.Missing))
			if p.part.Unreadable > 0 {
				out = append(out, fmt.Sprintf("    %d file(s) or folder(s) the sender cannot read: neither listed nor packed", p.part.Unreadable))
			}
		} else if p.failed != nil {
			out = append(out, fmt.Sprintf("  %s: %s, not in this list", p.failed.Device, p.failed.Verdict))
		}
	}
	out = append(out, "")
	// Packages
	out = append(out, "PACKAGES (apply every one, oldest first)")
	for _, p := range listed {
		for _, pack := range p.State.Packs {
			out = append(out, fmt.Sprintf("  %s  %d file(s), %s, packed %s", pack.ID, pack.Files, handoverHuman(pack.Bytes), pack.At))
		}
	}
	out = append(out, "")
	// Paths
	out = append(out, "FOLDERS AND FILES (below the sender's home folder; counts include .git internals)")
	for _, p := range listed {
		for _, ps := range p.State.Paths {
			if ps.Exists {
				out = append(out, fmt.Sprintf("  %s  %s  %d file(s), %s", p.State.Device, ps.Path, ps.Files, handoverHuman(ps.Bytes)))
			}
		}
	}
	out = append(out, "")
	// Repositories
	out = append(out, "REPOSITORIES (device, path, branch, HEAD, remote, commits on no remote)")
	for _, p := range listed {
		for _, repo := range p.Repositories {
			headShort := "no commits"
			if repo.Head != "" {
				if len(repo.Head) > 12 {
					headShort = repo.Head[:12]
				} else {
					headShort = repo.Head
				}
			}
			remoteStr := "no remote"
			if repo.Remote {
				remoteStr = "remote"
			}
			errStr := ""
			if repo.Error != "" {
				errStr = fmt.Sprintf(" (git could not list them: %s)", repo.Error)
			}
			out = append(out, fmt.Sprintf("  %s  %s  %s  %s  %s  %d%s", p.State.Device, repo.Path, repo.Branch, headShort, remoteStr, len(repo.LocalOnly), errStr))
		}
	}
	// Forgejo
	if len(def.Purge.Forgejo) > 0 {
		out = append(out, "",
			"FORGEJO REPOSITORIES (on the sender's Forgejo, in no folder above; purge deletes one only once a receipt holds the commit of each of its branches and tags, the B and T lines below)")
		for _, repo := range def.Purge.Forgejo {
			var found *handoverListedForgejo
			for i := range forgejo {
				if forgejo[i].extra.Name == repo {
					found = &forgejo[i]
					break
				}
			}
			if found == nil {
				out = append(out, fmt.Sprintf("  %s  not listed: no device that answered read it from Forgejo", repo))
				continue
			}
			ex := found.extra
			if len(ex.Heads) == 0 && ex.State != "present" {
				label := "not listed"
				switch ex.State {
				case "gone":
					label = "not on the sender's Forgejo"
				case "refused":
					label = "stays on the sender's Forgejo"
				}
				out = append(out, fmt.Sprintf("  %s  %s: %s", repo, label, ex.Detail))
				continue
			}
			lacking := 0
			for _, h := range ex.Heads {
				if !h.Confirmed {
					lacking++
				}
			}
			out = append(out, fmt.Sprintf("  %s  %s, %d not in a receipt yet; read on %s", repo, handoverHeadsCount(ex.Heads), lacking, found.device))
			if ex.URL != "" {
				out = append(out, "    clone: "+ex.URL)
			}
		}
		out = append(out,
			"  To hold one, clone it with every branch and tag into one of the folders of",
			"  step 1, so its commits are in have.txt and step 2 prints any B or T line",
			"  your clones lack:",
			"     git clone URL CLONE && git -C CLONE fetch origin --tags",
			"  To check one clone by itself (no output means it holds every head):",
			"     awk -F'\\t' '/^[BT]\\t/ && $6 == \"OWNER/NAME\" {print $2}' CHECKLIST.txt | while read -r c; do git -C CLONE cat-file -e \"$c^{commit}\" 2>/dev/null || echo \"lacks $c\"; done",
		)
	}
	// Exclusions
	out = append(out, "",
		"LEFT OUT ON PURPOSE (rebuildable: in no package and not listed)",
		fmt.Sprintf("  on a device with an integration that answers %s: what it calls junk (each folder with its rule in that device's status); elsewhere:", handoverJunkCapability),
		fmt.Sprintf("  folders named %s", strings.Join(handoverSkipDirs, ", ")),
		"  any folder holding CACHEDIR.TAG (a cache) or pyvenv.cfg (a Python virtualenv)",
		fmt.Sprintf("  %s when the repository's .gitignore excludes them", strings.Join(handoverBuildDirs, ", ")),
	)
	if len(def.Skip) > 0 {
		out = append(out, fmt.Sprintf("  for this handover, folders named %s", strings.Join(def.Skip, ", ")))
	}
	out = append(out,
		"  not listed: .git internals (history counts by commit), links and empty files",
		"",
	)
	// The list
	out = append(out, "THE LIST (tab-separated: kind, SHA-256 or commit, what the sender knows, size in bytes, branch or tag, device, path or Forgejo repository)")
	for _, p := range listed {
		dev := p.State.Device
		for _, f := range p.Files {
			out = append(out, fmt.Sprintf("F\t%s\t%s\t%d\t%s\t%s", f.SHA, f.Status, f.Size, dev, f.Path))
		}
		for _, repo := range p.Repositories {
			if repo.Head != "" {
				st := "unconfirmed"
				if repo.HeadConfirmed {
					st = "confirmed"
				}
				out = append(out, fmt.Sprintf("H\t%s\t%s\t%s\t%s\t%s", repo.Head, st, repo.Branch, dev, repo.Path))
			}
			for _, c := range repo.LocalOnly {
				st := "unconfirmed"
				if c.Confirmed {
					st = "confirmed"
				}
				out = append(out, fmt.Sprintf("C\t%s\t%s\t-\t%s\t%s", c.ID, st, dev, repo.Path))
			}
		}
	}
	for _, f := range forgejo {
		for _, h := range f.extra.Heads {
			kind := "B"
			if h.Kind == "tag" {
				kind = "T"
			}
			st := "unconfirmed"
			if h.Confirmed {
				st = "confirmed"
			}
			out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s", kind, h.Commit, st, h.Name, f.device, f.extra.Name))
		}
	}
	out = append(out, "")
	return strings.Join(out, "\n")
}

// ---------------------------------------------------------------- receipt

func handoverReadReceipt(name, file string) (HandoverDefinition, []string, []string, error) {
	def, err := handoverDefinition(name)
	if err != nil {
		return HandoverDefinition{}, nil, nil, err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return HandoverDefinition{}, nil, nil, fmt.Errorf("read %s: %w", file, err)
	}
	var text string
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		units := make([]uint16, (len(raw)-2)/2)
		for i := range units {
			units[i] = uint16(raw[2+2*i]) | uint16(raw[2+2*i+1])<<8
		}
		text = string(utf16.Decode(units))
	} else {
		text = string(raw)
	}
	files, commits := handoverParseReceipt(text)
	if len(files) == 0 && len(commits) == 0 {
		return HandoverDefinition{}, nil, nil, fmt.Errorf("%s holds no SHA-256 checksums or commit ids; the package's README.txt says how the receiver makes one", file)
	}
	return def, files, commits, nil
}

func handoverStoreReceipt(name, id string, files, commits []string) (string, error) {
	stateDir, err := handoverStateDir(name)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(stateDir, "receipts")
	if err := handoverPrivateDir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, id+".txt")
	var b strings.Builder
	for _, f := range files {
		b.WriteString(f)
		b.WriteByte('\n')
	}
	for _, c := range commits {
		b.WriteString(c)
		b.WriteByte('\n')
	}
	if err := handoverWritePrivate(path, []byte(b.String())); err != nil {
		return "", err
	}
	return path, nil
}

func handoverReceipt(config, name, file string) (HandoverReceiptReport, error) {
	def, files, commits, err := handoverReadReceipt(name, file)
	if err != nil {
		return HandoverReceiptReport{}, err
	}
	stateDir, err := handoverStateDir(name)
	if err != nil {
		return HandoverReceiptReport{}, err
	}
	others := handoverLoadReceipts(stateDir).ids
	at := "receipt-" + handoverStamp()
	id := at
	for n := 2; slices.Contains(others, id); n++ {
		id = fmt.Sprintf("%s-%d", at, n)
	}
	if _, err := handoverStoreReceipt(name, id, files, commits); err != nil {
		return HandoverReceiptReport{}, err
	}
	hereName := handoverDeviceName()
	devices := [][2]string{{hereName, "stored"}}
	for _, device := range def.Devices {
		if device == hereName {
			continue
		}
		var outcome string
		if handoverIsWindowsDevice(config, device) {
			outcome = "not for Windows"
		} else if _, serr := handoverShareReceipts(config, device, name, others); serr != nil {
			outcome = fmt.Sprintf("not reached, sent on the next lmice handover status: %v", serr)
		} else {
			outcome = "stored"
		}
		devices = append(devices, [2]string{device, outcome})
	}
	return HandoverReceiptReport{
		SchemaVersion: handoverReceiptSchema,
		Name:          name,
		ID:            id,
		FileHashes:    uint64(len(files)),
		Commits:       uint64(len(commits)),
		Devices:       devices,
	}, nil
}

// ---------------------------------------------------------------- text formatting

func handoverStateLines(state *HandoverDeviceState) []string {
	lines := []string{fmt.Sprintf("  %-14s %-15s %s", state.Device, state.Verdict, state.Detail)}
	for i, hit := range state.Found {
		if i >= 10 {
			break
		}
		lines = append(lines, fmt.Sprintf("                 found %s %s", hit.Kind, hit.Path))
	}
	if len(state.Found) > 10 {
		lines = append(lines, fmt.Sprintf("                 and %d more (lmice handover find %s -d %s)", len(state.Found)-10, state.Name, state.Device))
	}
	if state.Files > 0 {
		plural := "ies"
		if state.Repositories == 1 {
			plural = "y"
		}
		lines = append(lines, fmt.Sprintf("                 %d file(s), %s: %d received, %d packed but not confirmed, %d neither; %d repositor%s",
			state.Files, handoverHuman(state.Bytes), state.Received, state.Sent, state.Missing, state.Repositories, plural))
	}
	if state.JunkBy != "" {
		extra := ""
		if state.JunkLeftOut > 0 {
			limit := min(len(state.JunkSample), 3)
			extra = fmt.Sprintf(": %d folder(s) and file(s), such as %s", state.JunkLeftOut, strings.Join(state.JunkSample[:limit], ", "))
		}
		lines = append(lines, fmt.Sprintf("                 rebuildable junk left out by %s%s", state.JunkBy, extra))
	}
	if len(state.Biggest) > 0 {
		parts := make([]string, len(state.Biggest))
		for i, f := range state.Biggest {
			parts[i] = fmt.Sprintf("%s (%d)", f.Path, f.Files)
		}
		lines = append(lines, "                 most files: "+strings.Join(parts, ", "))
	}
	for i, s := range state.MissingSample {
		if i >= 5 {
			break
		}
		lines = append(lines, "                 not with the receiver: "+s)
	}
	for i, c := range state.CommitsMissing {
		if i >= 5 {
			break
		}
		lines = append(lines, "                 commit not with the receiver: "+c)
	}
	if len(state.Packs) > 0 {
		lines = append(lines, fmt.Sprintf("                 %d package(s), newest %s", len(state.Packs), state.Packs[len(state.Packs)-1].Dir))
	}
	for _, ex := range state.Extras {
		var line string
		if ex.Result != "" {
			line = fmt.Sprintf("%s %s: %s", ex.Kind, ex.Name, ex.Result)
		} else {
			switch ex.State {
			case "present":
				line = fmt.Sprintf("purge deletes %s %s (%s)", ex.Kind, ex.Name, ex.Detail)
			case "refused":
				line = fmt.Sprintf("purge refuses %s %s: %s", ex.Kind, ex.Name, ex.Detail)
			case "unknown":
				line = fmt.Sprintf("purge cannot check %s %s: %s", ex.Kind, ex.Name, ex.Detail)
			default:
				continue
			}
		}
		lines = append(lines, "                 "+line)
	}
	for _, m := range state.Settings {
		action := m.Result
		if action == "" {
			if strings.HasPrefix(m.Repository, "~/") {
				action = "clear and purge remove it"
			} else {
				action = "purge removes it"
			}
		}
		lines = append(lines, fmt.Sprintf("                 settings %s:%d `%s` names %s: %s", m.File, m.Line, m.Text, m.Repository, action))
	}
	if state.Result != "" {
		lines = append(lines, "                 done: "+state.Result)
	}
	return lines
}

func handoverExtrasLine(extras *HandoverExtras) string {
	groups := []struct {
		what   string
		values []string
	}{
		{"folders", extras.Folders},
		{"containers", extras.Containers},
		{"volumes", extras.Volumes},
		{"forgejo", extras.Forgejo},
		{"units", extras.Units},
		{"files", extras.Files},
		{"images", extras.Images},
	}
	var parts []string
	for _, g := range groups {
		if len(g.values) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", g.what, strings.Join(g.values, ", ")))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "  purge also deletes, where it is: " + strings.Join(parts, "; ")
}

func handoverMentionLines(state *HandoverDeviceState, clearOnly bool) []string {
	var out []string
	for _, m := range state.Settings {
		if clearOnly && !strings.HasPrefix(m.Repository, "~/") {
			continue
		}
		out = append(out, fmt.Sprintf("  the line `%s` in %s (line %d, names %s), the file kept first as .bak-DATE",
			m.Text, m.File, m.Line, m.Repository))
	}
	return out
}

func handoverTextClearPlan(state *HandoverDeviceState) string {
	if state.Verdict != "ready-to-clear" {
		lines := []string{fmt.Sprintf("Clear of handover %s on %s would refuse: %s (%s)", state.Name, state.Device, state.Verdict, state.Detail)}
		sl := handoverStateLines(state)
		if len(sl) > 1 {
			lines = append(lines, sl[1:]...)
		}
		return strings.Join(lines, "\n")
	}
	lines := []string{fmt.Sprintf("Clear of handover %s on %s would move aside, to ~/.local/share/linuxmice/retired/handover-%s-DATE-TIME there (only a later purge deletes them):", state.Name, state.Device, state.Name)}
	for _, p := range state.Paths {
		if p.Exists {
			lines = append(lines, fmt.Sprintf("  %s (%d file(s), %s)", p.Path, p.Files, handoverHuman(p.Bytes)))
		}
	}
	lines = append(lines, handoverMentionLines(state, true)...)
	lines = append(lines, "  "+state.Detail)
	return strings.Join(lines, "\n")
}

func handoverTextPurgePlan(state *HandoverDeviceState) string {
	for _, p := range state.Paths {
		if p.Exists {
			return fmt.Sprintf("Purge of handover %s on %s would refuse: the paths are still here; clear them first: lmice handover clear %s --device %s",
				state.Name, state.Device, state.Name, state.Device)
		}
	}
	refused := 0
	for _, ex := range state.Extras {
		if ex.State == "refused" {
			refused++
		}
	}
	var lines []string
	if refused > 0 {
		lines = append(lines, fmt.Sprintf("Purge of handover %s on %s would delete nothing: %d extra(s) refused (below). Without them it would delete:", state.Name, state.Device, refused))
	} else {
		lines = append(lines, fmt.Sprintf("Purge of handover %s on %s would delete:", state.Name, state.Device))
	}
	for _, c := range state.Retired {
		lines = append(lines, "  moved-aside copy "+c)
	}
	for _, pack := range state.Packs {
		if !pack.Present {
			continue
		}
		if pack.Tar {
			lines = append(lines, fmt.Sprintf("  package %s and %s.tar, the same package in one file", pack.Dir, pack.Dir))
		} else {
			lines = append(lines, "  package "+pack.Dir)
		}
	}
	lines = append(lines, "  the handover's state folder, if there is one (receipts, what was sent, the hash cache)")
	lines = append(lines, handoverMentionLines(state, false)...)
	of := func(st string) []HandoverExtra {
		var out []HandoverExtra
		for _, ex := range state.Extras {
			if ex.State == st {
				out = append(out, ex)
			}
		}
		return out
	}
	for _, ex := range of("present") {
		lines = append(lines, fmt.Sprintf("  %s %s (%s)", ex.Kind, ex.Name, ex.Detail))
	}
	for _, grp := range []struct {
		st      string
		heading string
	}{
		{"refused", "Refused, so purge deletes nothing while one is (each says why):"},
		{"unknown", "Could not be checked, so purge leaves them and says so:"},
	} {
		found := of(grp.st)
		if len(found) > 0 {
			lines = append(lines, grp.heading)
			for _, ex := range found {
				lines = append(lines, fmt.Sprintf("  %s %s: %s", ex.Kind, ex.Name, ex.Detail))
			}
		}
	}
	if elsewhere := of("elsewhere"); len(elsewhere) > 0 {
		names := make([]string, len(elsewhere))
		for i, ex := range elsewhere {
			names[i] = ex.Kind + " " + ex.Name
		}
		lines = append(lines, fmt.Sprintf("Left to another device: %s (%s)", strings.Join(names, ", "), elsewhere[0].Detail))
	}
	if gone := of("gone"); len(gone) > 0 {
		names := make([]string, len(gone))
		for i, ex := range gone {
			names[i] = ex.Kind + " " + ex.Name
		}
		lines = append(lines, "Not on this device: "+strings.Join(names, ", "))
	}
	return strings.Join(lines, "\n")
}

func handoverTextStatus(report *HandoverReport) string {
	if len(report.Handovers) == 0 {
		return fmt.Sprintf("No handover declared. Name one in %s:\n%s", report.Settings, handoverExample)
	}
	var lines []string
	for i := range report.Handovers {
		h := &report.Handovers[i]
		to := h.To
		if to == "" {
			to = "a device outside the fleet"
		}
		lines = append(lines, fmt.Sprintf("Handover %s -> %s", h.Name, to))
		lines = append(lines, "  paths: "+strings.Join(h.Paths, ", "))
		if exLine := handoverExtrasLine(&h.Purge); exLine != "" {
			lines = append(lines, exLine)
		}
		for j := range h.Devices {
			lines = append(lines, handoverStateLines(&h.Devices[j])...)
		}
		if len(h.After) > 0 {
			lines = append(lines, "  by hand, once a device is cleared:")
			for _, step := range h.After {
				lines = append(lines, "    - "+step)
			}
		}
		lines = append(lines, "")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func handoverTextDevice(state *HandoverDeviceState) string {
	lines := []string{fmt.Sprintf("Handover %s on %s", state.Name, state.Device)}
	lines = append(lines, handoverStateLines(state)...)
	return strings.Join(lines, "\n")
}

func handoverTextChecklist(report *HandoverChecklistReport) string {
	lines := []string{fmt.Sprintf("Checklist for handover %s: %s", report.Name, report.Detail)}
	for _, d := range report.Devices {
		if d.Listed {
			lines = append(lines, fmt.Sprintf("  %-12s %d file(s), %d repositories, %d commit(s) on no remote (%s)",
				d.Device, d.Files, d.Repositories, d.CommitsOnNoRemote, d.Verdict))
		} else {
			lines = append(lines, fmt.Sprintf("  %-12s not listed, %s: %s", d.Device, d.Verdict, d.Detail))
		}
	}
	for _, ex := range report.Forgejo {
		if len(ex.Heads) == 0 {
			lines = append(lines, fmt.Sprintf("  forgejo %s  %s: %s", ex.Name, ex.State, ex.Detail))
		} else {
			lacking := 0
			for _, h := range ex.Heads {
				if !h.Confirmed {
					lacking++
				}
			}
			lines = append(lines, fmt.Sprintf("  forgejo %s  %s, %d not in a receipt yet", ex.Name, handoverHeadsCount(ex.Heads), lacking))
		}
	}
	return strings.Join(lines, "\n")
}

func handoverTextPart(part *HandoverPart) string {
	return fmt.Sprintf("%s: %d file(s), %d repositories listed for handover %s",
		part.State.Device, len(part.Files), len(part.Repositories), part.State.Name)
}

func handoverTextReceipt(report *HandoverReceiptReport) string {
	lines := []string{fmt.Sprintf("Receipt %s for handover %s: %d file checksum(s), %d commit(s)",
		report.ID, report.Name, report.FileHashes, report.Commits)}
	for _, d := range report.Devices {
		lines = append(lines, fmt.Sprintf("  %-14s %s", d[0], d[1]))
	}
	lines = append(lines, "Next: lmice handover status "+report.Name)
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------- CLI

func handoverEmit(opts cli.Options, out io.Writer, v any, text func() string) error {
	if opts.JSON {
		return cli.WriteJSON(out, v)
	}
	s := text()
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	_, err := io.WriteString(out, s)
	return err
}

// handoverCheckBoundary enforces the local data boundary when a shows command
// runs over SSH on a device marked data = "local", or targets a local device.
func handoverCheckBoundary(opts cli.Options, data string) error {
	if data != dataShows && data != dataMoves {
		return nil
	}
	this := handoverDeviceName()
	// "here" accepts options before the action. Recheck the parsed action
	// because the initial command classification can see a flag value first.
	if data == dataMoves && (dataMarkedHere() || os.Getenv(linkVar) != "") {
		return errors.New(dataRefusal(dataMoves, "handover", this, false))
	}
	if data == dataShows && dataMarkedHere() && overSSH() {
		return errors.New(dataRefusal(dataShows, "handover", this, true))
	}
	if _, machines, err := loadMachinesFrom(opts.Config); err == nil {
		for _, m := range machines {
			if m.ID == this && m.Data == dataLocal {
				if why := boundary(data, "handover", m, this, overSSH()); why != "" {
					return errors.New(why)
				}
			}
			if slices.Contains(opts.Devices, m.ID) && m.Refused != "" {
				return errors.New(m.Refused)
			}
		}
	}
	return nil
}

func runHandover(opts cli.Options, out io.Writer) error {
	here := handoverDeviceName()
	rest := opts.Rest
	if len(rest) == 0 {
		if err := handoverCheckBoundary(opts, dataShows); err != nil {
			return err
		}
		report, err := handoverStatus(opts.Config, "", opts.Devices)
		if err != nil {
			return err
		}
		return handoverEmit(opts, out, report, func() string { return handoverTextStatus(&report) })
	}
	verb := rest[0]
	args := rest[1:]
	switch verb {
	case "status":
		if err := handoverCheckBoundary(opts, dataShows); err != nil {
			return err
		}
		name := ""
		if len(args) > 1 {
			return cli.UsageError("usage: lmice handover status [NAME] [-d DEVICE]... [-o json]")
		}
		if len(args) == 1 {
			if strings.HasPrefix(args[0], "-") {
				return cli.UsageError(fmt.Sprintf("lmice handover status: unexpected %q", args[0]))
			}
			name = args[0]
		}
		report, err := handoverStatus(opts.Config, name, opts.Devices)
		if err != nil {
			return err
		}
		return handoverEmit(opts, out, report, func() string { return handoverTextStatus(&report) })

	case "find":
		if err := handoverCheckBoundary(opts, dataShows); err != nil {
			return err
		}
		name := ""
		var budget time.Duration
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--budget-seconds":
				if i+1 >= len(args) {
					return cli.UsageError("--budget-seconds needs a number")
				}
				i++
				n, err := strconv.Atoi(args[i])
				if err != nil || n < 0 {
					return cli.UsageError(fmt.Sprintf("invalid --budget-seconds %q", args[i]))
				}
				budget = time.Duration(n) * time.Second
			case strings.HasPrefix(a, "--budget-seconds="):
				n, err := strconv.Atoi(strings.TrimPrefix(a, "--budget-seconds="))
				if err != nil || n < 0 {
					return cli.UsageError(fmt.Sprintf("invalid %q", a))
				}
				budget = time.Duration(n) * time.Second
			case strings.HasPrefix(a, "-"):
				return cli.UsageError(fmt.Sprintf("lmice handover find: unexpected %q", a))
			case name == "":
				name = a
			default:
				return cli.UsageError("usage: lmice handover find [NAME] [-d DEVICE]... [-o json]")
			}
		}
		var deadline time.Time
		if budget > 0 {
			deadline = time.Now().Add(budget)
		}
		report, err := handoverFindWithin(opts.Config, name, opts.Devices, deadline)
		if err != nil {
			return err
		}
		if err := handoverEmit(opts, out, report, func() string { return handoverTextFind(&report) }); err != nil {
			return err
		}
		if report.found() {
			return cli.ErrFound
		}
		if report.unsearched() {
			return cli.Answered{Err: errors.New("one or more devices could not be searched")}
		}
		return nil

	case "pack":
		if err := handoverCheckBoundary(opts, dataMoves); err != nil {
			return err
		}
		name, to, err := handoverParseNameTo(args, "usage: lmice handover pack NAME [--to FOLDER] [-d DEVICE]")
		if err != nil {
			return err
		}
		device := ""
		if len(opts.Devices) > 0 {
			device = opts.Devices[len(opts.Devices)-1]
		}
		shownDev := device
		if shownDev == "" {
			shownDev = here
		}
		shownTo := to
		if shownTo == "" {
			shownTo = "~/handover"
		}
		question := fmt.Sprintf("Pack what the receiver does not have yet of handover %s on %s into %s?", name, shownDev, shownTo)
		// Writes a new package only: logged, not asked; -n stops after plan.
		packOpts := opts
		packOpts.Yes = true
		if err := cli.Approve(packOpts, question); err != nil {
			return err
		}
		var runErr error
		defer func() { changes.RecordApproved("handover.pack", question, runErr) }()
		state, err := handoverAct(opts.Config, "pack", name, device, to)
		if err != nil {
			runErr = err
			return err
		}
		runErr = handoverEmit(opts, out, state, func() string { return handoverTextDevice(&state) })
		return runErr

	case "receipt":
		if len(args) != 2 || strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
			return cli.UsageError("usage: lmice handover receipt NAME FILE")
		}
		name, file := args[0], args[1]
		// Checked before the plan: a file that does not read is no plan.
		if _, _, _, err := handoverReadReceipt(name, file); err != nil {
			return err
		}
		question := fmt.Sprintf("Keep %s as handover %s's receipt here and copy it to the handover's devices? It decides what may be cleared.", file, name)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		var runErr error
		defer func() { changes.RecordApproved("handover.receipt", question, runErr) }()
		report, err := handoverReceipt(opts.Config, name, file)
		if err != nil {
			runErr = err
			return err
		}
		runErr = handoverEmit(opts, out, report, func() string { return handoverTextReceipt(&report) })
		return runErr

	case "checklist":
		if err := handoverCheckBoundary(opts, dataShows); err != nil {
			return err
		}
		name, to, err := handoverParseNameTo(args, "usage: lmice handover checklist NAME [--to FOLDER]")
		if err != nil {
			return err
		}
		shownTo := to
		if shownTo == "" {
			shownTo = "the receiver"
		}
		question := fmt.Sprintf("Read handover %s's part on each of its devices, share the receipts kept here with them, and say what %s still has to check?", name, shownTo)
		checkOpts := opts
		checkOpts.Yes = true
		if err := cli.Approve(checkOpts, question); err != nil {
			return err
		}
		var runErr error
		defer func() { changes.RecordApproved("handover.checklist", question, runErr) }()
		report, err := handoverChecklist(opts.Config, name, to)
		if err != nil {
			runErr = err
			return err
		}
		runErr = handoverEmit(opts, out, report, func() string { return handoverTextChecklist(&report) })
		return runErr

	case "clear":
		if len(args) != 1 || strings.HasPrefix(args[0], "-") {
			return cli.UsageError("usage: lmice handover clear NAME [-d DEVICE] [-n|-y]")
		}
		name := args[0]
		device := ""
		if len(opts.Devices) > 0 {
			device = opts.Devices[len(opts.Devices)-1]
		}
		shownDev := device
		if shownDev == "" {
			shownDev = here
		}
		if opts.DryRun {
			st, err := handoverAct(opts.Config, "status", name, device, "")
			if err != nil {
				return err
			}
			if err := handoverEmit(opts, out, st, func() string { return handoverTextClearPlan(&st) }); err != nil {
				return err
			}
		}
		question := fmt.Sprintf("Move handover %s's paths aside on %s (only goes ahead when the receiver has everything)?", name, shownDev)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		var runErr error
		defer func() { changes.RecordApproved("handover.clear", question, runErr) }()
		state, err := handoverAct(opts.Config, "clear", name, device, "")
		if err != nil {
			runErr = err
			return err
		}
		runErr = handoverEmit(opts, out, state, func() string { return handoverTextDevice(&state) })
		return runErr

	case "purge":
		name := ""
		sudo := ""
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--sudo":
				if i+1 >= len(args) {
					return cli.UsageError("--sudo needs VAULT/NAME")
				}
				i++
				sudo = args[i]
			case strings.HasPrefix(a, "--sudo="):
				sudo = strings.TrimPrefix(a, "--sudo=")
			case strings.HasPrefix(a, "-"):
				return cli.UsageError(fmt.Sprintf("lmice handover purge: unexpected %q", a))
			case name == "":
				name = a
			default:
				return cli.UsageError("usage: lmice handover purge NAME [--sudo VAULT/NAME] [-d DEVICE] [-n|-y]")
			}
		}
		if name == "" {
			return cli.UsageError("usage: lmice handover purge NAME [--sudo VAULT/NAME] [-d DEVICE] [-n|-y]")
		}
		device := ""
		if len(opts.Devices) > 0 {
			device = opts.Devices[len(opts.Devices)-1]
		}
		shownDev := device
		if shownDev == "" {
			shownDev = here
		}
		var looked *HandoverDeviceState
		if opts.DryRun {
			st, err := handoverAct(opts.Config, "status", name, device, "")
			if err != nil {
				return err
			}
			if err := handoverEmit(opts, out, st, func() string { return handoverTextPurgePlan(&st) }); err != nil {
				return err
			}
			looked = &st
		}
		question := handoverPurgeQuestion(name, shownDev, looked)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		var runErr error
		defer func() { changes.RecordApproved("handover.purge", question, runErr) }()
		state, err := handoverPurge(opts.Config, name, device, sudo)
		if err != nil {
			runErr = err
			return err
		}
		if err := handoverEmit(opts, out, state, func() string { return handoverTextDevice(&state) }); err != nil {
			runErr = err
			return err
		}
		if problem := handoverPurgeProblem(&state); problem != "" {
			runErr = errors.New(problem)
			return cli.Answered{Err: runErr}
		}
		return nil

	case "here":
		return runHandoverHere(opts, args, here, out)

	default:
		return cli.UsageError(fmt.Sprintf("lmice handover: unknown subcommand %q (status, find, pack, receipt, checklist, clear, purge)", verb))
	}
}

// Only an omitted --to selects the default package directory.
func handoverDestination(args []string, i int, current string) (string, int, error) {
	if current != "" {
		return "", i, cli.UsageError("--to may only be given once")
	}
	value, inline := strings.CutPrefix(args[i], "--to=")
	if !inline && i+1 < len(args) {
		i++
		value = args[i]
	} else if !inline {
		value = ""
	}
	if value == "" {
		return "", i, cli.UsageError("--to needs a folder")
	}
	return value, i, nil
}

func handoverParseNameTo(args []string, usage string) (name, to string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--to" || strings.HasPrefix(a, "--to="):
			to, i, err = handoverDestination(args, i, to)
			if err != nil {
				return "", "", err
			}
		case strings.HasPrefix(a, "-"):
			return "", "", cli.UsageError(fmt.Sprintf("unexpected %q: %s", a, usage))
		case name == "":
			name = a
		default:
			return "", "", cli.UsageError(usage)
		}
	}
	if name == "" {
		return "", "", cli.UsageError(usage)
	}
	return name, to, nil
}

func runHandoverHere(opts cli.Options, args []string, here string, out io.Writer) error {
	var positional []string
	var paths, skip []string
	var to string
	extras := HandoverExtras{}.normalized()
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func() (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(a + " needs a value")
			}
			i++
			return args[i], nil
		}
		switch {
		case a == "--path":
			v, err := val()
			if err != nil {
				return err
			}
			paths = append(paths, v)
		case strings.HasPrefix(a, "--path="):
			paths = append(paths, strings.TrimPrefix(a, "--path="))
		case a == "--skip":
			v, err := val()
			if err != nil {
				return err
			}
			skip = append(skip, v)
		case strings.HasPrefix(a, "--skip="):
			skip = append(skip, strings.TrimPrefix(a, "--skip="))
		case a == "--to" || strings.HasPrefix(a, "--to="):
			var err error
			to, i, err = handoverDestination(args, i, to)
			if err != nil {
				return err
			}
		case a == "--folder":
			v, err := val()
			if err != nil {
				return err
			}
			extras.Folders = append(extras.Folders, v)
		case strings.HasPrefix(a, "--folder="):
			extras.Folders = append(extras.Folders, strings.TrimPrefix(a, "--folder="))
		case a == "--container":
			v, err := val()
			if err != nil {
				return err
			}
			extras.Containers = append(extras.Containers, v)
		case strings.HasPrefix(a, "--container="):
			extras.Containers = append(extras.Containers, strings.TrimPrefix(a, "--container="))
		case a == "--volume":
			v, err := val()
			if err != nil {
				return err
			}
			extras.Volumes = append(extras.Volumes, v)
		case strings.HasPrefix(a, "--volume="):
			extras.Volumes = append(extras.Volumes, strings.TrimPrefix(a, "--volume="))
		case a == "--forgejo":
			v, err := val()
			if err != nil {
				return err
			}
			extras.Forgejo = append(extras.Forgejo, v)
		case strings.HasPrefix(a, "--forgejo="):
			extras.Forgejo = append(extras.Forgejo, strings.TrimPrefix(a, "--forgejo="))
		case a == "--forgejo-token-file":
			v, err := val()
			if err != nil {
				return err
			}
			extras.ForgejoTokenFile = v
		case strings.HasPrefix(a, "--forgejo-token-file="):
			extras.ForgejoTokenFile = strings.TrimPrefix(a, "--forgejo-token-file=")
		case strings.HasPrefix(a, "-"):
			return cli.UsageError(fmt.Sprintf("lmice handover here: unexpected %q", a))
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) != 2 {
		return cli.UsageError("usage: lmice handover here ACTION NAME --path ~/FOLDER ...")
	}
	action, name := positional[0], positional[1]
	if action == "checklist" {
		if err := handoverCheckBoundary(opts, dataShows); err != nil {
			return err
		}
		part, err := handoverHereChecklist(name, paths, skip, &extras)
		if err != nil {
			return err
		}
		return handoverEmit(opts, out, part, func() string { return handoverTextPart(&part) })
	}
	if action == "status" || action == "pack" {
		data := dataShows
		if action == "pack" {
			data = dataMoves
		}
		if err := handoverCheckBoundary(opts, data); err != nil {
			return err
		}
	}
	question := ""
	switch action {
	case "pack":
		if opts.DryRun {
			return cli.Approve(opts, fmt.Sprintf("Pack handover %s on %s?", name, here))
		}
	case "clear":
		question = fmt.Sprintf("Move handover %s's paths aside on %s?", name, here)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
	case "purge":
		question = fmt.Sprintf("Delete for good what handover %s left on %s?", name, here)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
	}
	var runErr error
	if question != "" {
		defer func() { changes.RecordApproved("handover.here."+action, question, runErr) }()
	}
	state, err := handoverHere(action, name, paths, skip, to, &extras)
	if err != nil {
		runErr = err
		return err
	}
	if err := handoverEmit(opts, out, state, func() string { return handoverTextDevice(&state) }); err != nil {
		runErr = err
		return err
	}
	if action == "purge" {
		if problem := handoverPurgeProblem(&state); problem != "" {
			runErr = errors.New(problem)
			return cli.Answered{Err: runErr}
		}
	}
	return nil
}
