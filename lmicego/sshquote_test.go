package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRunOnNeverPassesUnquotedShC guards against passing []string{"sh", "-c", script}
// directly to runOn or commandOn: OpenSSH joins remote argv with spaces and runs
// the result through the remote login shell, breaking scripts that contain spaces,
// newlines, pipes, or shell variables. Pass []string{"sh", "-s"} with script on stdin.
func TestRunOnNeverPassesUnquotedShC(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok || (ident.Name != "runOn" && ident.Name != "commandOn") {
				return true
			}
			if len(call.Args) < 3 {
				return true
			}
			lit, ok := call.Args[2].(*ast.CompositeLit)
			if !ok || len(lit.Elts) < 2 {
				return true
			}
			if litString(lit.Elts[0]) == "sh" && litString(lit.Elts[1]) == "-c" {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: %s passes unquoted []string{\"sh\", \"-c\", ...} (breaks over SSH); use []string{\"sh\", \"-s\"} with script on stdin", pos.Filename, pos.Line, ident.Name)
			}
			return true
		})
	}
}

func litString(expr ast.Expr) string {
	b, ok := expr.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return ""
	}
	return strings.Trim(b.Value, "\"`")
}

// TestTailnetAndFlowsProbeOverSSHJoin simulates OpenSSH's remote command joining
// (joining argv with spaces and handing it to sh -c) so a multiline probe with
// subshells and quotes is proven to execute intact over SSH.
func TestTailnetAndFlowsProbeOverSSHJoin(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	fakeSSH := filepath.Join(dir, "fake-ssh")
	// OpenSSH concatenates remote argv with spaces and evaluates through the remote shell.
	if err := os.WriteFile(fakeSSH, []byte("#!/bin/sh\nexec sh -c \"$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := Machine{
		ID:  "remote-mac",
		SSH: []string{fakeSSH},
	}

	// Tailnet probe over simulated SSH must execute cleanly (no syntax error from splitting).
	out, err := tailnetProbeDevice(m, "controller")
	if err != nil {
		t.Fatalf("tailnetProbeDevice over simulated SSH failed: %v", err)
	}
	if !strings.Contains(out, "tailscale=absent") && !strings.Contains(out, "version=") {
		t.Fatalf("unexpected tailnet probe output: %q", out)
	}

	// Flows probe over simulated SSH must execute a multiline quoted script intact.
	fp := flowsProbeDevice(m, "controller", "x=$(printf 'hello world')\necho \"agent=$x\"\n")
	if fp.reached != nil && !*fp.reached {
		t.Fatalf("flowsProbeDevice failed over simulated SSH: %s", fp.detail)
	}

	// runOn with sh -s and stdin preserves exit codes over simulated SSH.
	r := runOn(m, "controller", []string{"sh", "-s"}, "v='a b'\n[ \"$v\" = 'a b' ] && exit 7\n", 5*time.Second)
	if r.Code != 7 {
		t.Fatalf("expected exit 7 over simulated SSH, got code=%d stdout=%q stderr=%q err=%v", r.Code, r.Stdout, r.Stderr, r.Err)
	}
}
