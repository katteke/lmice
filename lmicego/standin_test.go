package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A stand-in is this test binary placed under the name of a program a test
// fakes (ssh, lmice, gh), on Linux, macOS and Windows alike: an sh script
// does not start on Windows, the test binary does. Started under that name,
// TestMain answers as the program from a file the test wrote beside it,
// NAME.standin, and keeps each call in NAME.calls. Nothing it does reaches
// the machine.

// standInAnswer is one answer: what it prints and its exit code, for a call
// whose words, joined by spaces, contain When ("" any call).
type standInAnswer struct {
	When   string `json:"when,omitempty"`
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit,omitempty"`
}

// standInSpec is NAME.standin. A call takes the first answer whose When
// matches; answers with that same When are a sequence, each taken once in
// turn and the last one again after: two answers without When are a first
// and a second answer, an answer without When after others a catch-all.
// Fake names a stand-in written in Go
// instead (standInFakes); Env names the variables each call keeps.
type standInSpec struct {
	Answers []standInAnswer `json:"answers,omitempty"`
	Fake    string          `json:"fake,omitempty"`
	Env     []string        `json:"env,omitempty"`
}

// standInCall is one line of NAME.calls.
type standInCall struct {
	Args   []string          `json:"args"`
	Stdin  string            `json:"stdin,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
	Answer int               `json:"answer"`
}

// standInFakes are stand-ins too rich for answers, by name, written in Go
// so they run on every system (fakeGHMain: gh over a folder of bare
// repositories).
var standInFakes = map[string]func(c standInCall, stdout, stderr io.Writer) int{}

// standIn places this test binary in bin as name (name.exe on Windows),
// answering as spec says, and returns its path. Calling it again for the
// same name changes the answers and keeps the calls.
func standIn(t *testing.T, bin, name string, spec standInSpec) string {
	t.Helper()
	name = strings.TrimSuffix(name, ".exe")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, name+".standin"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(bin, name)
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	if _, err := os.Stat(program); err == nil {
		return program
	}
	placeTestBinary(t, program)
	return program
}

// standInSays is the spec of a stand-in that answers every call the same.
func standInSays(stdout string, exit int) standInSpec {
	return standInSpec{Answers: []standInAnswer{{Stdout: stdout, Exit: exit}}}
}

// standInCalls reads the calls the stand-in name in bin has had, oldest
// first.
func standInCalls(t *testing.T, bin, name string) []standInCall {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(bin, strings.TrimSuffix(name, ".exe")+".calls"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls []standInCall
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var c standInCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("%s's calls: %v", name, err)
		}
		calls = append(calls, c)
	}
	return calls
}

// placeTestBinary puts this test binary at to: a hard link (the temporary
// folder is usually on the test binary's volume), else a copy.
func placeTestBinary(t *testing.T, to string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if os.Link(self, to) == nil {
		return
	}
	raw, err := os.ReadFile(self)
	if err == nil {
		err = os.WriteFile(to, raw, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// standInMain answers as a stand-in when this test binary was started as
// one (a NAME.standin beside it); ok is false for the tests themselves.
func standInMain() (code int, ok bool) {
	self, err := os.Executable()
	if err != nil {
		return 0, false
	}
	dir, name := filepath.Dir(self), strings.TrimSuffix(filepath.Base(self), ".exe")
	raw, err := os.ReadFile(filepath.Join(dir, name+".standin"))
	if err != nil {
		return 0, false
	}
	var spec standInSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		os.Stderr.WriteString("stand-in " + name + ": " + err.Error() + "\n")
		return 125, true
	}
	stdin, _ := io.ReadAll(os.Stdin)
	call := standInCall{Args: os.Args[1:], Stdin: string(stdin), Answer: -1}
	for _, k := range spec.Env {
		if call.Env == nil {
			call.Env = map[string]string{}
		}
		call.Env[k] = os.Getenv(k)
	}
	log := filepath.Join(dir, name+".calls")
	if fake := standInFakes[spec.Fake]; fake != nil {
		standInLog(log, call)
		return fake(call, os.Stdout, os.Stderr), true
	}
	call.Answer = standInPick(spec.Answers, strings.Join(call.Args, " "), standInTaken(log))
	standInLog(log, call)
	if call.Answer < 0 {
		os.Stderr.WriteString("stand-in " + name + ": no answer for: " + strings.Join(call.Args, " ") + "\n")
		return 127, true
	}
	a := spec.Answers[call.Answer]
	os.Stdout.WriteString(a.Stdout)
	os.Stderr.WriteString(a.Stderr)
	return a.Exit, true
}

// standInPick is the answer a call with these words takes: of the answers
// with the first matching When, the first not taken, else the last; -1 for
// none.
func standInPick(answers []standInAnswer, words string, taken map[int]bool) int {
	when, found := "", false
	for _, a := range answers {
		if strings.Contains(words, a.When) {
			when, found = a.When, true
			break
		}
	}
	last := -1
	for i, a := range answers {
		if !found || a.When != when {
			continue
		}
		if !taken[i] {
			return i
		}
		last = i
	}
	return last
}

func standInTaken(log string) map[int]bool {
	taken := map[int]bool{}
	raw, _ := os.ReadFile(log)
	for _, line := range strings.Split(string(raw), "\n") {
		var c standInCall
		if json.Unmarshal([]byte(line), &c) == nil {
			taken[c.Answer] = true
		}
	}
	return taken
}

// standInLog appends the call as one line, in one write.
func standInLog(log string, c standInCall) {
	raw, _ := json.Marshal(c)
	f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	f.Write(append(raw, '\n'))
	f.Close()
}

// The stand-in itself: answers by kind of call, a first and a second answer,
// its calls with their words, stdin and named variables.
func TestTheStandInAnswersAsItsFileSays(t *testing.T) {
	bin := t.TempDir()
	prog := standIn(t, bin, "tool", standInSpec{Env: []string{"STANDIN_X"}, Answers: []standInAnswer{
		{When: "list", Stdout: "a\nb\n"},
		{When: "change", Stdout: "before\n"},
		{When: "change", Stdout: "after\n", Stderr: "warned\n", Exit: 3},
	}})
	t.Setenv("STANDIN_X", "x y")
	for _, c := range []struct {
		args       []string
		out, err   string
		exit       int
		stdinGiven string
	}{
		{[]string{"list", "--all"}, "a\nb\n", "", 0, "in put\n"},
		{[]string{"change"}, "before\n", "", 0, ""},
		{[]string{"change"}, "after\n", "warned\n", 3, ""},
		{[]string{"change", "again"}, "after\n", "warned\n", 3, ""},
		{[]string{"list"}, "a\nb\n", "", 0, ""},
		{[]string{"other"}, "", "stand-in tool: no answer for: other\n", 127, ""},
	} {
		var out, errs strings.Builder
		code, err := runStandIn(prog, c.args, c.stdinGiven, &out, &errs)
		if err != nil || code != c.exit || out.String() != c.out || errs.String() != c.err {
			t.Fatalf("%v: exit %d %v, out %q, err %q", c.args, code, err, out.String(), errs.String())
		}
	}
	// A catch-all after an answer by kind: the kind keeps its answer.
	net := standIn(t, bin, "net", standInSpec{Answers: []standInAnswer{{When: "pc1", Stdout: "ok\n"}, {Stderr: "no\n", Exit: 255}}})
	for _, args := range [][]string{{"u@pc1"}, {"u@pc1"}, {"u@pc2"}} {
		var out, errs strings.Builder
		code, _ := runStandIn(net, args, "", &out, &errs)
		if want := args[0] == "u@pc1"; want != (code == 0 && out.String() == "ok\n") {
			t.Fatalf("%v: exit %d, out %q", args, code, out.String())
		}
	}
	calls := standInCalls(t, bin, "tool")
	if len(calls) != 6 || strings.Join(calls[0].Args, "|") != "list|--all" || calls[0].Stdin != "in put\n" || calls[0].Env["STANDIN_X"] != "x y" {
		t.Fatalf("calls %+v", calls)
	}
}

func runStandIn(prog string, args []string, stdin string, out, errs io.Writer) (int, error) {
	cmd := exec.Command(prog, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), out, errs
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// jsonText is s as a JSON string, for a stand-in's answer that names a path
// (a Windows path's backslashes).
func jsonText(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
