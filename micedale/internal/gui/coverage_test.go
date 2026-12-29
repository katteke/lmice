package gui

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Every lmice command and verb has its place in the GUI, or a reason it has
// none (the rule: a new lmice feature gets its GUI page in the same change,
// so everything can be done in the GUI). The commands are read from their
// sources, so a new one fails this test until it is given a route, a job, a
// handler, a reason or a to-do line: the Go commands and their verbs from
// lmicego's Command literals (each cmdNAME beside its run function, with its
// examples), and the integrations' words from components/*.toml
// ([bridge.words.NAME] and its examples).

// lmiceCommandSources reads every visible command path ("fleet code") from
// the repository's sources; ok is false when the sources are not beside this
// package (micedale built on its own).
func lmiceCommandSources(t *testing.T) (map[string]bool, map[string]bool, bool) {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	goFiles, _ := filepath.Glob(filepath.Join(root, "lmicego", "*.go"))
	var goMain []byte
	for _, file := range goFiles {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, false
		}
		goMain = append(goMain, data...)
	}
	if len(goMain) == 0 {
		return nil, nil, false
	}
	visible, hidden := map[string]bool{}, map[string]bool{}
	for path := range goCommands(string(goMain)) {
		visible[path] = true
	}
	components, _ := filepath.Glob(filepath.Join(root, "components", "*.toml"))
	for _, file := range components {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for path := range bridgeWords(string(data)) {
			visible[path] = true
		}
	}
	return visible, hidden, true
}

var (
	goCommandName    = regexp.MustCompile(`\n\t+Name:\s*"([a-z][a-z0-9-]*)"`)
	goCommandExample = regexp.MustCompile(`\n\t+Example:\s*"((?:[^"\\]|\\.)*)"`)
	tomlWordsHeader  = regexp.MustCompile(`(?m)^\[bridge\.words\.([a-z][a-z0-9-]*)\]\s*$`)
	tomlExample      = regexp.MustCompile(`(?m)^example\s*=\s*"((?:[^"\\]|\\.)*)"`)
	// A verb in an example: a lower-case word after the command's name, no
	// digits (a device such as server1 is not a verb), never a flag.
	exampleVerb = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// goCommands reads lmicego's command table: each Name, and the verbs its
// Example shows ("lmice hold off -d D").
func goCommands(src string) map[string]bool {
	paths := map[string]bool{}
	for rest := src; ; {
		start := strings.Index(rest, " = Command{\n")
		if start < 0 {
			return paths
		}
		block := rest[start:]
		end := strings.Index(block, "\n}\n")
		if end < 0 {
			return paths
		}
		goCommandBlock(block[:end], paths)
		rest = block[end:]
	}
}

// goCommandBlock adds one Command literal's Name and its Example's verbs.
func goCommandBlock(block string, paths map[string]bool) {
	names := goCommandName.FindAllStringSubmatchIndex(block, -1)
	for i, at := range names {
		name := block[at[2]:at[3]]
		paths[name] = true
		end := len(block)
		if i+1 < len(names) {
			end = names[i+1][0]
		}
		if ex := goCommandExample.FindStringSubmatch(block[at[1]:end]); ex != nil {
			for path := range exampleVerbs(name, ex[1]) {
				paths[path] = true
			}
		}
	}
}

// bridgeWords reads an integration's words: each [bridge.words.NAME] and the
// verbs its example shows.
func bridgeWords(src string) map[string]bool {
	paths := map[string]bool{}
	heads := tomlWordsHeader.FindAllStringSubmatchIndex(src, -1)
	for i, at := range heads {
		name := src[at[2]:at[3]]
		paths[name] = true
		end := len(src)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		block := src[at[1]:end]
		if next := strings.Index(block, "\n["); next >= 0 && !strings.HasPrefix(block[next+1:], "[bridge.words."+name+".") {
			block = block[:next]
		}
		if ex := tomlExample.FindStringSubmatch(block); ex != nil {
			for path := range exampleVerbs(name, ex[1]) {
				paths[path] = true
			}
		}
	}
	return paths
}

func exampleVerbs(name, example string) map[string]bool {
	paths := map[string]bool{}
	words := strings.Fields(strings.NewReplacer(";", " ; ", ":", " ").Replace(example))
	for i := 0; i+2 < len(words); i++ {
		if words[i] == "lmice" && words[i+1] == name && exampleVerb.MatchString(words[i+2]) {
			paths[name+" "+words[i+2]] = true
		}
	}
	return paths
}

type coverageEntry struct {
	path, kind, what, runs string
	fromAttention          bool
}

func parseGUICoverage(t *testing.T) []coverageEntry {
	t.Helper()
	var entries []coverageEntry
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(guiCoverage), "\n") {
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			t.Fatalf("coverage line %q: PATH | KIND | WHAT", line)
		}
		e := coverageEntry{path: strings.TrimSpace(parts[0]), kind: strings.TrimSpace(parts[1]), what: strings.TrimSpace(parts[2])}
		for _, extra := range parts[3:] {
			extra = strings.TrimSpace(extra)
			switch {
			case strings.HasPrefix(extra, "runs="):
				e.runs = strings.TrimPrefix(extra, "runs=")
			case extra == "page=attention":
				e.fromAttention = true
			default:
				t.Fatalf("coverage line %q: unknown %q", line, extra)
			}
		}
		if seen[e.path] {
			t.Errorf("%s is listed twice", e.path)
		}
		seen[e.path] = true
		if e.what == "" {
			t.Errorf("%s: %s needs its route, job, handler, reason or gap", e.path, e.kind)
		}
		entries = append(entries, e)
	}
	return entries
}

// Every command its sources name has a line; every line names a command
// that exists (a removed one leaves the table with it).
func TestEveryLmiceCommandHasAGUIOrAReason(t *testing.T) {
	visible, hidden, ok := lmiceCommandSources(t)
	if !ok {
		t.Skip("lmice's sources are not beside micedale")
	}
	entries := parseGUICoverage(t)
	listed := map[string]bool{}
	count := map[string]int{}
	var todo []string
	for _, e := range entries {
		listed[e.path] = true
		count[e.kind]++
		switch e.kind {
		case "view", "job", "handler", "exempt":
		case "todo":
			todo = append(todo, e.path+": "+e.what)
		default:
			t.Errorf("%s: unknown kind %q", e.path, e.kind)
		}
		top := strings.Fields(e.path)[0]
		if !visible[e.path] && !hidden[e.path] && !visible[top] {
			t.Errorf("%s is in the table but lmice has no such command", e.path)
		}
	}
	var missing []string
	for path := range visible {
		if !listed[path] {
			missing = append(missing, path)
		}
	}
	sort.Strings(missing)
	for _, path := range missing {
		t.Errorf("lmice %s has no place in the GUI: give it a route or a job (linuxmice.go, fleet.html), or a line in guiCoverage (coverage_table_test.go) with a reason, or as to do", path)
	}
	t.Logf("%d commands: %d with a GUI route, %d with a job, %d through another handler, %d exempt, %d to do",
		len(entries), count["view"], count["job"], count["handler"], count["exempt"], count["todo"])
	t.Logf("to do:\n%s", strings.Join(todo, "\n"))
}

// A line's route, job or handler is real: the route runs lmice with the
// command's words, the job turns into them, the handler holds them, and the
// page calls each.
func TestEveryGUICoverageLineIsReal(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + argsFile + "\nprintf '{}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	server := linuxmiceTestServer(t)
	sources := map[string]string{"fleet.html": fleetHTML}
	for _, e := range parseGUICoverage(t) {
		words := strings.Fields(e.path)
		if e.runs != "" {
			words = strings.Fields(e.runs)
		}
		switch e.kind {
		case "view":
			_ = os.Remove(argsFile)
			code, _ := getLinuxMice(t, server, e.what+coverageRefresh(e.what))
			args, _ := os.ReadFile(argsFile)
			matched := false
			for _, line := range strings.Split(strings.TrimSpace(string(args)), "\n") {
				if containsWords(strings.Fields(line), words) {
					matched = true
					break
				}
			}
			if code != http.StatusOK || !matched {
				t.Errorf("%s: GET %s answered %d running lmice %q, not %q", e.path, e.what, code, strings.TrimSpace(string(args)), strings.Join(words, " "))
			}
			name := strings.TrimPrefix(strings.SplitN(e.what, "?", 2)[0], "/v1/linuxmice/")
			if !pageReadsView(name) {
				t.Errorf("%s: the page never reads the view %q", e.path, name)
			}
		case "job":
			req := coverageJob(t, e.what)
			args, _, err := linuxmiceJobArgs(req)
			if err != nil || !containsWords(args, words) {
				t.Errorf("%s: job %q gives %q (%v), not %q", e.path, e.what, args, err, strings.Join(words, " "))
			}
			if !e.fromAttention && !pageStartsJob(req.Kind) {
				t.Errorf("%s: the page never starts the job %q", e.path, req.Kind)
			}
		case "handler":
			file, literal, ok := strings.Cut(e.what, ": ")
			if !ok {
				t.Errorf("%s: a handler line is FILE: LITERAL", e.path)
				continue
			}
			src, have := sources[file]
			if !have {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Errorf("%s: %v", e.path, err)
					continue
				}
				src = string(data)
				sources[file] = src
			}
			if !strings.Contains(src, literal) {
				t.Errorf("%s: %s does not hold %q", e.path, file, literal)
			}
		}
	}
}

// coverageRefresh asks past the view cache, so every line runs lmice.
func coverageRefresh(path string) string {
	if strings.Contains(path, "?") {
		return "&refresh=1"
	}
	return "?refresh=1"
}

func containsWords(args, words []string) bool {
	for i := 0; i+len(words) <= len(args); i++ {
		if slices.Equal(args[i:i+len(words)], words) {
			return true
		}
	}
	return false
}

// pageReadsView: the page asks /v1/linuxmice/NAME itself, or loads NAME as
// a page's view (its tab, a device page's view, or a tab mapped to it).
func pageReadsView(name string) bool {
	for _, end := range []string{"?", "`", `"`, "${"} {
		if strings.Contains(fleetHTML, "/v1/linuxmice/"+name+end) {
			return true
		}
	}
	if strings.Contains(fleetHTML, "\n      "+name+": [") || strings.Contains(fleetHTML, `: "`+name+`"`) || strings.Contains(fleetHTML, `data-link-ask="`+name+`"`) {
		return true
	}
	start := strings.Index(fleetHTML, "loadDeviceView(state.tab, force)")
	if start < 0 {
		return false
	}
	line := fleetHTML[strings.LastIndex(fleetHTML[:start], "\n"):start]
	return strings.Contains(line, `"`+name+`"`)
}

// pageStartsJob: the page names the kind, or builds it from a prefix
// (`display-${action}`).
func pageStartsJob(kind string) bool {
	for _, q := range []string{`"`, `'`, "`"} {
		if strings.Contains(fleetHTML, q+kind+q) {
			return true
		}
	}
	for i := strings.LastIndex(kind, "-"); i > 0; i = strings.LastIndex(kind[:i], "-") {
		if strings.Contains(fleetHTML, "`"+kind[:i+1]+"${") {
			return true
		}
	}
	return false
}

func coverageJob(t *testing.T, what string) LinuxMiceJobRequest {
	t.Helper()
	fields := strings.Fields(what)
	req := LinuxMiceJobRequest{Kind: fields[0]}
	for _, f := range fields[1:] {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "id":
			req.ID = v
		case "device":
			req.Device = v
		case "a":
			req.A = v
		case "b":
			req.B = v
		case "items":
			req.Items = strings.Split(v, ",")
		default:
			t.Fatalf("job %q: unknown field %q", what, k)
		}
	}
	return req
}
