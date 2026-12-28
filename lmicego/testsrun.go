package main

// `lmice tests`: run each repository's tests nightly on this device and show
// a failure on Attention. GitHub Actions can be off by the owner's rule, so
// without this tests only ran when an agent ran them.
//
//	# ~/.config/linuxmice/tests.toml
//	[[test]]
//	name = "linuxmice"
//	repo = "~/Documents/github/linuxmice"
//	command = "cargo test -p lmice && (cd lmicego && go test ./...)"
//
// `run` fast-forwards a clean checkout first (a dirty one is tested as it
// is) and retries a failure once; a pass on the retry is recorded as flaky.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const (
	testsSchema    = "linuxmice.tests.v1"
	testsConfigRel = ".config/linuxmice/tests.toml"
	testsStateRel  = ".local/state/linuxmice/tests.json"
	testsTimer     = "lmice-tests"
	testsTimeout   = 45 * time.Minute
	testsMaxOutput = 4 * 1024 * 1024
	testsNotGit    = " (not a git checkout: run as it is, not pulled)"
)

type testsFile struct {
	Test []testsEntry `toml:"test"`
}

type testsEntry struct {
	Name    string `toml:"name"`
	Repo    string `toml:"repo"`
	Command string `toml:"command"`
}

// testsResult is one test's outcome.
type testsResult struct {
	Name    string `json:"name"`
	State   string `json:"state"` // passed, flaky, notice (exit 4) or failed
	Commit  string `json:"commit"`
	Seconds uint64 `json:"seconds"`
	Tail    string `json:"tail"`
	Output  string `json:"output"`
}

// testsReport is ~/.local/state/linuxmice/tests.json and `lmice tests -o json`.
type testsReport struct {
	SchemaVersion string        `json:"schema_version"`
	RanAt         uint64        `json:"ran_at"`
	Results       []testsResult `json:"results"`
}

// testsResetFailed clears the nightly unit's failed state after a green run;
// a variable so tests never touch systemd.
var testsResetFailed = func() {
	cmd := exec.Command("systemctl", "--user", "reset-failed", testsTimer+".service")
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	_ = cmd.Run()
}

var cmdTests = Command{
	Name:    "tests",
	About:   "Run each repository's tests nightly here; failures show on Attention",
	Details: "Runs the [[test]] entries in ~/.config/linuxmice/tests.toml (name, repo, command) on this device: a clean checkout is fast-forwarded first, a failure is retried once (a pass on the retry is recorded as flaky), and the result goes to ~/.local/state/linuxmice/tests.json, which Attention reads. GitHub Actions stay off; this is the in-house replacement.",
	Example: "lmice tests; lmice tests run; lmice tests schedule on",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -y, -n, -o json\n",
	run:     runTests,
}

type cappedWriter struct {
	buf bytes.Buffer
	max int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.buf.Len() < c.max {
		rem := c.max - c.buf.Len()
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func testsLoad() ([]testsEntry, error) {
	home := os.Getenv("HOME")
	path := filepath.Join(home, testsConfigRel)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ~/%s: %w", testsConfigRel, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse ~/%s: %w", testsConfigRel, err)
	}
	var file testsFile
	unknown, err := toml.Decode(doc, &file)
	if err != nil {
		return nil, fmt.Errorf("parse ~/%s: %w", testsConfigRel, err)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("parse ~/%s: unknown field(s): %s", testsConfigRel, strings.Join(unknown, ", "))
	}
	for _, entry := range file.Test {
		if entry.Name == "" || !testsPlainName(entry.Name) {
			return nil, fmt.Errorf("~/%s: test names are plain words", testsConfigRel)
		}
	}
	return file.Test, nil
}

func testsPlainName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return name != ""
}

func testsShell(script string) (ok bool, summaryText, tail string, code int, hasCode bool) {
	ctx, cancel := context.WithTimeout(context.Background(), testsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-lc", script)
	var stdout, stderr cappedWriter
	stdout.max = testsMaxOutput
	stderr.max = testsMaxOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	timedOut := ctx.Err() == context.DeadlineExceeded
	text := stdout.buf.String() + stderr.buf.String()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		lines = nil
	}
	start := len(lines) - 25
	if start < 0 {
		start = 0
	}
	tail = strings.Join(lines[start:], "\n")
	if timedOut {
		tail = fmt.Sprintf("timed out after %d minutes\n%s", int(testsTimeout/time.Minute), tail)
	}
	exitCode := 0
	gotCode := false
	if err == nil {
		exitCode = 0
		gotCode = true
	} else if ee, isExit := err.(*exec.ExitError); isExit {
		exitCode = ee.ExitCode()
		gotCode = true
	} else if !timedOut {
		return false, err.Error(), "", 0, false
	}
	failed := err != nil || timedOut
	summaryText = tail
	if failed && !timedOut {
		if s, found := testsSummary(text); found {
			summaryText = s
		}
	}
	return !failed, summaryText, tail, exitCode, gotCode
}

// testsSummary reads cargo's or go test's output in plain lines: "2 test(s)
// failed:" and each test with the first line of its message and where, or
// "does not compile:" and the first errors. Returns ("", false) otherwise.
func testsSummary(text string) (string, bool) {
	lines := strings.Split(text, "\n")
	type testFail struct{ name, msg string }
	var failed []testFail
	add := func(name, message string) {
		for i := range failed {
			if failed[i].name == name {
				if failed[i].msg == "" {
					failed[i].msg = message
				}
				return
			}
		}
		failed = append(failed, testFail{name: name, msg: message})
	}
	next := func(index, offset int) string {
		if index+offset < len(lines) {
			return strings.TrimSpace(lines[index+offset])
		}
		return ""
	}
	for i, line := range lines {
		// cargo: "thread 'NAME' panicked at FILE:LINE:COL:" (newer Rust puts
		// the thread's id before "panicked") and the message.
		if rest, ok := strings.CutPrefix(line, "thread '"); ok {
			if name, after, ok := strings.Cut(rest, "'"); ok {
				if _, place, ok := strings.Cut(after, " panicked at "); ok {
					place = strings.TrimSuffix(place, ":")
					add(name, fmt.Sprintf("%s (%s)", next(i, 1), place))
					continue
				}
			}
		}
		// go: "--- FAIL: TestX (0.00s)" and "    file_test.go:12: message".
		if rest, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "--- FAIL: "); ok {
			name, _, _ := strings.Cut(rest, " (")
			add(name, next(i, 1))
			continue
		}
		// cargo: a test that failed without a panic line here.
		if rest, ok := strings.CutPrefix(line, "test "); ok {
			if name, ok := strings.CutSuffix(rest, " ... FAILED"); ok {
				add(name, "")
			}
		}
	}
	if len(failed) > 0 {
		out := []string{fmt.Sprintf("%d test(s) failed:", len(failed))}
		limit := len(failed)
		if limit > 6 {
			limit = 6
		}
		for _, f := range failed[:limit] {
			if f.msg == "" {
				out = append(out, "  "+f.name)
			} else {
				out = append(out, fmt.Sprintf("  %s: %s", f.name, f.msg))
			}
		}
		if len(failed) > 6 {
			out = append(out, fmt.Sprintf("  and %d more", len(failed)-6))
		}
		return strings.Join(out, "\n"), true
	}
	// A build error: "error[E0308]: mismatched types" and " --> FILE:LINE".
	var errs []string
	for i, line := range lines {
		isErr := strings.HasPrefix(line, "error[") ||
			(strings.HasPrefix(line, "error: ") &&
				!strings.HasPrefix(line, "error: could not compile") &&
				!strings.HasPrefix(line, "error: test failed"))
		if !isErr {
			continue
		}
		place := ""
		if p, ok := strings.CutPrefix(next(i, 1), "--> "); ok {
			place = fmt.Sprintf(" (%s)", p)
		}
		errs = append(errs, fmt.Sprintf("  %s%s", line, place))
		if len(errs) >= 4 {
			break
		}
	}
	if len(errs) > 0 {
		return "does not compile:\n" + strings.Join(errs, "\n"), true
	}
	return "", false
}

func testsRunOne(entry testsEntry) testsResult {
	started := time.Now()
	repo := shellPath(entry.Repo)
	_, _, commitOut, _, _ := testsShell(fmt.Sprintf(
		`cd %s && git rev-parse -q --git-dir >/dev/null 2>&1 && { if [ -z "$(git status --porcelain)" ]; then git pull -q --ff-only >/dev/null 2>&1 || true; fi; git rev-parse --short=10 HEAD; }`,
		repo,
	))
	script := fmt.Sprintf("cd %s && %s", repo, entry.Command)
	passed, tail, output, code, hasCode := testsShell(script)
	state := "passed"
	if !passed && hasCode && code == 4 {
		// lmice's exit 4: it found something to read, not a failure.
		state = "notice"
		passed = true
		tail = "found something to read (exit 4), not a failure:\n" + tail
	} else if !passed {
		again, againTail, againOutput, _, _ := testsShell(script)
		if again {
			state = "flaky"
			tail = "failed once, passed on the retry; first failure:\n" + tail
			passed = true
		} else {
			tail, output = againTail, againOutput
		}
	}
	if !passed {
		state = "failed"
	}
	commit := strings.TrimSpace(lastLinesOf(strings.TrimSpace(commitOut), 1))
	return testsResult{
		Name:    entry.Name,
		State:   state,
		Commit:  commit,
		Seconds: uint64(time.Since(started).Seconds()),
		Tail:    tail,
		Output:  output,
	}
}

func testsPlan() (string, error) {
	entries, err := testsLoad()
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "", fmt.Errorf("no [[test]] entries in ~/%s on this device", testsConfigRel)
	}
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = fmt.Sprintf("%s (`%s` in %s)", e.Name, e.Command, e.Repo)
	}
	return fmt.Sprintf(
		"Run %d test(s): %s, each up to %d minutes and once more when it fails, and keep the result in ~/%s?",
		len(parts), strings.Join(parts, ", "), int(testsTimeout/time.Minute), testsStateRel,
	), nil
}

func testsRun() (testsReport, error) {
	entries, err := testsLoad()
	if err != nil {
		return testsReport{}, err
	}
	if len(entries) == 0 {
		return testsReport{}, fmt.Errorf("no [[test]] entries in ~/%s on this device", testsConfigRel)
	}
	results := make([]testsResult, 0, len(entries))
	anyFailed := false
	for _, e := range entries {
		r := testsRunOne(e)
		if r.State == "failed" {
			anyFailed = true
		}
		results = append(results, r)
	}
	report := testsReport{
		SchemaVersion: testsSchema,
		RanAt:         uint64(time.Now().Unix()),
		Results:       results,
	}
	path := filepath.Join(os.Getenv("HOME"), testsStateRel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return testsReport{}, err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return testsReport{}, err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return testsReport{}, err
	}
	if !anyFailed {
		testsResetFailed()
	}
	return report, nil
}

func testsLast() (*testsReport, bool) {
	raw, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), testsStateRel))
	if err != nil {
		return nil, false
	}
	var report testsReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, false
	}
	return &report, true
}

func testsUnitScript(file, body string) string {
	rawParts := strings.Split(body, "@LMICE@")
	quoted := make([]string, len(rawParts))
	for i, p := range rawParts {
		quoted[i] = shellQuote(p)
	}
	find := "lmice=\nfor l in \"$HOME/.local/bin/lmice\" \"$(command -v lmice 2>/dev/null)\" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do\n  if [ -n \"$l\" ] && [ -x \"$l\" ]; then lmice=$l; break; fi\ndone"
	return fmt.Sprintf(
		"%s\ncase $lmice in \"\" | \"$HOME/.local/bin/lmice\") unit_lmice=%%h/.local/bin/lmice ;; *) unit_lmice=$lmice ;; esac\nprintf '%%s' %s > %s\n",
		find, strings.Join(quoted, ` "$unit_lmice" `), file,
	)
}

func testsSchedule(on bool) (string, error) {
	var script string
	if on {
		service := testsUnitScript(
			`"$d/`+testsTimer+`.service"`,
			"[Unit]\nDescription=LinuxMice: run the repositories' tests (lmice tests)\n\n[Service]\nType=oneshot\nNice=10\nExecStart=@LMICE@ tests run\n",
		)
		script = fmt.Sprintf(`set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
%scat > "$d/%s.timer" <<'EOF'
[Unit]
Description=LinuxMice: run the repositories' tests nightly

[Timer]
OnCalendar=*-*-* 04:30
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now %s.timer >/dev/null
echo "tests run nightly at about 04:30 on $(hostname)"
`, service, testsTimer, testsTimer)
	} else {
		script = fmt.Sprintf(
			"export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; systemctl --user disable --now %s.timer >/dev/null 2>&1 || true; echo 'nightly tests are off'\n",
			testsTimer,
		)
	}
	ok, _, output, _, _ := testsShell(script)
	if !ok {
		return "", errors.New(output)
	}
	return strings.TrimSpace(output), nil
}

func testsAtCommit(commit string) string {
	if commit == "" {
		return ""
	}
	return " at " + commit
}

func textTests(report testsReport) string {
	nowSec := uint64(time.Now().Unix())
	age := uint64(0)
	if nowSec > report.RanAt {
		age = nowSec - report.RanAt
	}
	summaryParts := make([]string, len(report.Results))
	for i, r := range report.Results {
		summaryParts[i] = fmt.Sprintf("%s %s", r.Name, r.State)
	}
	lines := []string{fmt.Sprintf("tests ran %d h ago: %s", age/3600, strings.Join(summaryParts, ", "))}
	for _, r := range report.Results {
		at := testsNotGit
		if r.Commit != "" {
			at = testsAtCommit(r.Commit)
		}
		lines = append(lines, fmt.Sprintf("  %-7s %s%s (%d s)", r.State, r.Name, at, r.Seconds))
		if r.State != "passed" {
			tlines := strings.Split(r.Tail, "\n")
			start := len(tlines) - 8
			if start < 0 {
				start = 0
			}
			for _, line := range tlines[start:] {
				lines = append(lines, "           "+line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func runTests(opts cli.Options, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice tests runs on this device only: no -d or --fleet")
	}
	switch {
	case len(opts.Rest) == 0:
		report, ok := testsLast()
		if !ok {
			_, err = fmt.Fprintln(out, "tests have not run on this device yet: lmice tests run")
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, textTests(*report))
		return err
	case len(opts.Rest) == 1 && opts.Rest[0] == "run":
		if opts.DryRun {
			plan, perr := testsPlan()
			if perr != nil {
				return perr
			}
			return cli.Approve(opts, plan)
		}
		report, rerr := testsRun()
		if rerr != nil {
			return rerr
		}
		failed := false
		for _, r := range report.Results {
			if r.State == "failed" {
				failed = true
				break
			}
		}
		if opts.JSON {
			if jerr := cli.WriteJSON(out, report); jerr != nil {
				return jerr
			}
		} else {
			fmt.Fprintln(out, textTests(report))
		}
		if failed {
			return cli.Answered{Err: errors.New("a repository's tests fail")}
		}
		return nil
	case len(opts.Rest) == 2 && opts.Rest[0] == "schedule" && (opts.Rest[1] == "on" || opts.Rest[1] == "off"):
		on := opts.Rest[1] == "on"
		question := "Stop the nightly tests?"
		if on {
			question = "Run the tests nightly (a systemd user timer)?"
		}
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("tests.schedule", question, err) }()
		msg, serr := testsSchedule(on)
		if serr != nil {
			return serr
		}
		_, err = fmt.Fprintln(out, msg)
		return err
	default:
		return cli.UsageError(fmt.Sprintf("lmice tests: unexpected %q (use: lmice tests, lmice tests run, lmice tests schedule on|off)", strings.Join(opts.Rest, " ")))
	}
}
