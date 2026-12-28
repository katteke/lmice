//go:build linux

package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// servicesFacts lists this Linux machine's services as services-probe.sh
// does and returns the same facts in the same order: note= when systemd is
// not running, svc=KIND|NAME|STATE|DETAIL for each system and user unit file
// the person added, each failed unit and each container. It asks what the
// shell probe asks, systemctl and docker, but every unit in one systemctl
// call and every call at once, where the shell probe asks two per unit file
// one after another (most of a second on a machine with fifty). WSL keeps
// the shell probe for now. After them, used=KIND|NAME|WHEN for each unit and
// container (servicesScan.lastUsed): the shell probe has no such lines, so
// a machine it answers for shows no last use.
func servicesFacts(limit time.Duration) ([]string, error) {
	if kernelIsWSL() {
		return nil, noGoProbe{"services", "WSL"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	s := servicesScan{ctx: ctx, etc: "/etc/systemd/system", home: os.Getenv("HOME"), systemd: "/run/systemd/system", used: true}
	return s.facts(), nil
}

// servicesScan is one listing; the folders are fields so a test can point
// them elsewhere.
type servicesScan struct {
	ctx                context.Context
	etc, home, systemd string
	// used adds the used= lines; the comparison with the shell probe
	// leaves them out.
	used bool
}

// servicesAtOnce is how many systemctl calls run at the same time when
// each unit has to be asked on its own.
const servicesAtOnce = 8

// servicesUsedAtOnce is how many journalctl or docker logs calls run at
// the same time for the used= lines: each mostly waits, and 16 was the
// quickest on a busy server with 80 units (8: 1.4 s, 16: 0.9 s, 32: 1.2 s).
const servicesUsedAtOnce = 16

func (s servicesScan) facts() []string {
	env := probeEnv()
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		// The shell probe's ${XDG_RUNTIME_DIR:-/run/user/$(id -u)}: over
		// SSH there may be no session to set it, and systemctl --user
		// needs it.
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Geteuid()))
	}
	var facts []string
	if info, err := os.Stat(s.systemd); err != nil || !info.IsDir() {
		facts = append(facts, "note=systemd is not running here (a container?), so its units cannot be listed")
	}
	var containers, containersUsed, unitsUsed []string
	var wg sync.WaitGroup
	if _, err := exec.LookPath("docker"); err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var docker []string
			containers, docker = s.containers(env)
			if s.used {
				containersUsed = s.containersUsed(env, docker, containers)
			}
		}()
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		units := s.units(env)
		facts = append(facts, units...)
		if _, err := exec.LookPath("journalctl"); err == nil && s.used {
			unitsUsed = s.unitsUsed(env, units)
		}
	}
	wg.Wait()
	facts = append(facts, containers...)
	facts = append(facts, unitsUsed...)
	facts = append(facts, containersUsed...)
	if s.ctx.Err() != nil {
		// What had not answered by then is unknown or left out; say so.
		facts = append(facts, "note=the probe stopped at its time limit, so a state may be unknown or a container missing")
	}
	return facts
}

// units are the shell probe's systemctl lines: each unit file in
// /etc/systemd/system that is a file of its own (not a link), then each in
// the user's ~/.config/systemd/user, services before timers, with its
// is-active and is-enabled answers; then the failed units, system and user.
func (s servicesScan) units(env []string) []string {
	names := [2][]string{unitFiles(s.etc, false), unitFiles(s.home+"/.config/systemd/user", true)}
	scopes := [2][]string{{"systemctl"}, {"systemctl", "--user"}}
	var active, enabled [2][]string
	var failed [2]string
	slots := make(chan struct{}, servicesAtOnce)
	var wg sync.WaitGroup
	for i := range scopes {
		wg.Add(3)
		go func() { defer wg.Done(); active[i] = s.states(env, slots, scopes[i], "is-active", names[i]) }()
		go func() { defer wg.Done(); enabled[i] = s.states(env, slots, scopes[i], "is-enabled", names[i]) }()
		go func() {
			defer wg.Done()
			argv := append(append([]string{}, scopes[i]...), "--failed", "--no-legend", "--plain")
			failed[i] = commandOutput(s.ctx, env, argv[0], argv[1:]...)
		}()
	}
	wg.Wait()
	var facts []string
	for i, kind := range []string{"system", "user"} {
		for j, name := range names[i] {
			facts = append(facts, "svc="+kind+"|"+name+"|"+active[i][j]+"|"+enabled[i][j])
		}
	}
	for i, kind := range []string{"system", "user"} {
		for _, first := range awkFirstFields(failed[i]) {
			facts = append(facts, "svc="+kind+"|"+first+"|failed|")
		}
	}
	return facts
}

// states is systemctl's answer to verb (is-active, is-enabled) for each
// unit, as the shell probe's $(systemctl VERB UNIT) gives it one by one.
// All units are asked in one call, which answers one line per unit; where it
// does not (a systemctl that stops at the first unit it cannot read), each
// is asked on its own, servicesAtOnce at a time.
func (s servicesScan) states(env []string, slots chan struct{}, scope []string, verb string, units []string) []string {
	if len(units) == 0 {
		return nil
	}
	argv := append(append(append([]string{}, scope...), verb), units...)
	out := commandOutput(s.ctx, env, argv[0], argv[1:]...)
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); out != "" && len(lines) == len(units) {
		return lines
	}
	answers := make([]string, len(units))
	var wg sync.WaitGroup
	for i, unit := range units {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			argv := append(append(append([]string{}, scope...), verb), unit)
			// $(...) drops the trailing newlines.
			answers[i] = strings.TrimRight(commandOutput(s.ctx, env, argv[0], argv[1:]...), "\n")
		}()
	}
	wg.Wait()
	return answers
}

// unitFiles are the *.service files in dir, then the *.timer ones, each in
// name order, as the shell's globs list them: files only (a link to a file
// counts where links do), no hidden names.
func unitFiles(dir string, links bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, suffix := range []string{".service", ".timer"} {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, suffix) {
				continue
			}
			path := dir + "/" + name
			// [ -f "$f" ] follows a link; [ ! -L "$f" ] refuses one.
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				continue
			}
			if !links {
				if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink != 0 {
					continue
				}
			}
			names = append(names, name)
		}
	}
	return names
}

// containers are the shell probe's docker lines: every container, running
// or not, with its state and its image without the digest, through sudo -n
// when docker refuses this user and sudo lets it in without a password.
// `docker ps -a` is asked first: the shell probe's `docker ps` check
// answers what it answers, so one call is saved. docker is the command
// that answered (docker, or sudo -n docker), nil when neither did.
func (s servicesScan) containers(env []string) (lines, docker []string) {
	args := []string{"ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Image}}"}
	cmd := exec.CommandContext(s.ctx, "docker", args...)
	cmd.Env = env
	out, err := cmd.Output()
	docker = []string{"docker"}
	if err != nil {
		out, docker = nil, nil
		if exec.CommandContext(s.ctx, "sudo", "-n", "true").Run() == nil {
			docker = []string{"sudo", "-n", "docker"}
			out = []byte(commandOutput(s.ctx, env, "sudo", append([]string{"-n", "docker"}, args...)...))
		}
	}
	text := strings.TrimSuffix(string(out), "\n")
	if text == "" {
		return nil, docker
	}
	lines = strings.Split(text, "\n")
	for i, line := range lines {
		// sed 's/@sha256:[^|]*//': the first digest, up to the next |.
		if at := strings.Index(line, "@sha256:"); at >= 0 {
			end := strings.IndexByte(line[at:], '|')
			if end < 0 {
				end = len(line) - at
			}
			line = line[:at] + line[at+end:]
		}
		lines[i] = "svc=container|" + line
	}
	return lines, docker
}

// unitsUsed is used=KIND|NAME|WHEN for each unit in the svc= lines: WHEN
// is the time (Unix seconds) of the newest journal line about the unit,
// for a timer also about the service of the same name (what it starts),
// "none since SECONDS" when the journal has none (SECONDS: its oldest
// line, as far back as it reaches, which may be days), and no line when
// the journal could not be read (a user outside the adm and
// systemd-journal groups sees no system unit's lines; journalctl then
// says so). One journalctl -n1 call
// per unit, servicesUsedAtOnce at a time: journalctl finds a unit's newest
// line from the end of the journal, where one call for all units would
// read the whole journal for a unit that never logged.
func (s servicesScan) unitsUsed(env []string, units []string) []string {
	type unit struct{ kind, name string }
	var list []unit
	seen := map[unit]bool{}
	for _, line := range units {
		parts := strings.SplitN(strings.TrimPrefix(line, "svc="), "|", 3)
		if len(parts) < 3 || parts[1] == "" || seen[unit{parts[0], parts[1]}] {
			continue
		}
		seen[unit{parts[0], parts[1]}] = true
		list = append(list, unit{parts[0], parts[1]})
	}
	answers := make([]string, len(list))
	slots := make(chan struct{}, servicesUsedAtOnce)
	var wg sync.WaitGroup
	var starts [2]string
	for i, scope := range [][]string{nil, {"--user"}} {
		wg.Add(1)
		go func() { defer wg.Done(); starts[i] = s.journalStart(env, scope) }()
	}
	for i, u := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			args := []string{"-u", u.name}
			if base, ok := strings.CutSuffix(u.name, ".timer"); ok {
				args = append(args, "-u", base+".service")
			}
			if u.kind == "user" {
				args = append([]string{"--user"}, args...)
			}
			cmd := exec.CommandContext(s.ctx, "journalctl", append(args, "-n1", "-o", "short-unix", "--no-pager")...)
			cmd.Env = env
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			answers[i] = journalUsed(string(out), stderr.String(), err == nil)
		}()
	}
	wg.Wait()
	var facts []string
	for i, u := range list {
		when := answers[i]
		if when == "never" {
			// Nothing in the journal says only that nothing happened since
			// its oldest line.
			start := starts[0]
			if u.kind == "user" {
				start = starts[1]
			}
			when = ""
			if start != "" {
				when = "none since " + start
			}
		}
		if when != "" {
			facts = append(facts, "used="+u.kind+"|"+u.name+"|"+when)
		}
	}
	return facts
}

// journalStart is the Unix seconds of the oldest journal line this user
// can read (scope: nil for the system's, --user for the user's), "" when
// there is none: journalctl reads from the start and is stopped after its
// first line.
func (s servicesScan) journalStart(env, scope []string) string {
	cmd := exec.CommandContext(s.ctx, "journalctl", append(append([]string{}, scope...), "-q", "-o", "short-unix", "--no-pager")...)
	cmd.Env = env
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return ""
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 64*1024), 1024*1024)
	for range 3 {
		if !lines.Scan() {
			break
		}
		if seconds := journalSeconds(lines.Text()); seconds != "" {
			return seconds
		}
	}
	return ""
}

// journalSeconds is the whole seconds a short-unix journal line starts
// with, "" for a line that does not (-- No entries --, -- Boot ... --).
func journalSeconds(line string) string {
	first, _, _ := strings.Cut(line, " ")
	if seconds, _, found := strings.Cut(first, "."); found && seconds != "" && onlyBytes(seconds, func(c byte) bool { return c >= '0' && c <= '9' }) {
		return seconds
	}
	return ""
}

// journalUsed reads journalctl -n1 -o short-unix: the newest line's Unix
// seconds, "never" for -- No entries -- with nothing said on stderr (a
// journal this user cannot read says so there), "" when it does not know.
func journalUsed(stdout, stderr string, ok bool) string {
	for _, line := range strings.Split(stdout, "\n") {
		if seconds := journalSeconds(line); seconds != "" {
			return seconds
		}
	}
	if ok && strings.TrimSpace(stderr) == "" && strings.Contains(stdout, "-- No entries --") {
		return "never"
	}
	return ""
}

// containersUsed is used=container|NAME|WHEN for each container: the time
// of its newest log line (docker logs -n1 -t, with docker as it answered
// for the list), "never" when it logged nothing, no line when docker did
// not answer.
func (s servicesScan) containersUsed(env, docker, lines []string) []string {
	if docker == nil {
		return nil
	}
	answers := make([]string, len(lines))
	slots := make(chan struct{}, servicesUsedAtOnce)
	var wg sync.WaitGroup
	for i, line := range lines {
		name, _, _ := strings.Cut(strings.TrimPrefix(line, "svc=container|"), "|")
		if name == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			argv := append(append([]string{}, docker...), "logs", "-n1", "-t", name)
			cmd := exec.CommandContext(s.ctx, argv[0], argv[1:]...)
			cmd.Env = env
			cmd.WaitDelay = time.Second
			out, err := cmd.CombinedOutput()
			if when := dockerUsed(string(out), err == nil); when != "" {
				answers[i] = "used=container|" + name + "|" + when
			}
		}()
	}
	wg.Wait()
	return slices.DeleteFunc(answers, func(a string) bool { return a == "" })
}

// dockerUsed reads docker logs -n1 -t (stdout and stderr together, so up
// to one line each): the newest line's Unix seconds, "never" when there is
// none, "" when docker failed.
func dockerUsed(out string, ok bool) string {
	if !ok {
		return ""
	}
	var newest int64
	for _, line := range strings.Split(out, "\n") {
		first, _, _ := strings.Cut(line, " ")
		if at, err := time.Parse(time.RFC3339Nano, first); err == nil && at.Unix() > newest {
			newest = at.Unix()
		}
	}
	switch {
	case newest > 0:
		return strconv.FormatInt(newest, 10)
	case strings.TrimSpace(out) == "":
		return "never"
	}
	return ""
}

// awkFirstFields is awk's $1 of each line: the first word split by spaces
// and tabs, "" for an empty line.
func awkFirstFields(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, line := range lines {
		words := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
		lines[i] = ""
		if len(words) > 0 {
			lines[i] = words[0]
		}
	}
	return lines
}
